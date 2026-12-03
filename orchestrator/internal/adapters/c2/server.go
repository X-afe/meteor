// SPDX-License-Identifier: MPL-2.0

package c2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
	"github.com/X-afe/meteor/orchestrator/pkg/c2v1"
)

const outboundQueueCap = 64

type agentSession struct {
	info   ports.AgentInfo
	sendCh chan *c2v1.CoreCommand
}

// Server implements c2v1.AgentServiceServer over TLS 1.3 mTLS and satisfies ports.AgentC2Port.
type Server struct {
	c2v1.UnimplementedAgentServiceServer

	mu          sync.RWMutex
	agents      map[string]*agentSession
	waiters     map[string][]chan ports.AgentInfo
	subscribers map[uint64]chan ports.AgentEvent
	nextSubID   uint64

	grpcServer *grpc.Server
	listener   net.Listener
}

// NewServer constructs an AgentC2Port server instance.
func NewServer() *Server {
	return &Server{
		agents:      make(map[string]*agentSession),
		waiters:     make(map[string][]chan ports.AgentInfo),
		subscribers: make(map[uint64]chan ports.AgentEvent),
	}
}

// Start binds listenAddr with strict mTLS credentials and serves AgentService in the background.
func (s *Server) Start(listenAddr string, tlsCfg *tls.Config) (string, error) {
	if tlsCfg == nil {
		return "", fmt.Errorf("c2: tlsCfg must not be nil")
	}

	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("c2: listen %q: %w", listenAddr, err)
	}

	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))
	c2v1.RegisterAgentServiceServer(srv, s)

	s.mu.Lock()
	s.listener = lis
	s.grpcServer = srv
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(lis)
	}()

	return lis.Addr().String(), nil
}

// Stop gracefully stops the gRPC C2 server and closes active agent send channels.
func (s *Server) Stop() {
	s.mu.Lock()
	srv := s.grpcServer
	s.grpcServer = nil
	s.mu.Unlock()

	if srv != nil {
		srv.GracefulStop()
	}
}

// Register records a meteor-bot agent's host metadata prior to opening ControlStream.
func (s *Server) Register(_ context.Context, req *c2v1.RegisterRequest) (*c2v1.RegisterResponse, error) {
	agentID := strings.TrimSpace(req.GetAgentId())
	if agentID == "" {
		return &c2v1.RegisterResponse{
			Accepted: false,
			Reason:   "agent_id must not be empty",
		}, nil
	}

	info := ports.AgentInfo{
		AgentID:        agentID,
		Hostname:       req.GetHostname(),
		OS:             req.GetOs(),
		Arch:           req.GetArch(),
		IPAddresses:    append([]string(nil), req.GetIpAddresses()...),
		PrivilegeLevel: req.GetPrivilegeLevel(),
		ProtoVersion:   req.GetProtoVersion(),
		Connected:      false,
	}

	s.mu.Lock()
	sess, ok := s.agents[agentID]
	if !ok {
		sess = &agentSession{
			info:   info,
			sendCh: make(chan *c2v1.CoreCommand, outboundQueueCap),
		}
		s.agents[agentID] = sess
	} else {
		info.Connected = sess.info.Connected
		sess.info = info
	}
	s.mu.Unlock()

	return &c2v1.RegisterResponse{Accepted: true}, nil
}

// ControlStream handles bidirectional CoreCommand and AgentEvent streaming for a single agent.
func (s *Server) ControlStream(stream grpc.BidiStreamingServer[c2v1.AgentEvent, c2v1.CoreCommand]) error {
	ctx := stream.Context()
	// Flush HTTP/2 response headers immediately so tonic's client.control_stream().await
	// returns without waiting for the first server-to-client CoreCommand.
	if err := stream.SendHeader(metadata.MD{}); err != nil {
		return err
	}

	first, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}

	agentID := strings.TrimSpace(first.GetAgentId())
	if agentID == "" {
		return status.Error(codes.InvalidArgument, "first AgentEvent must carry agent_id")
	}

	sendCh, info := s.attachStream(agentID)
	defer s.detachStream(agentID, sendCh)

	s.notifyWaiters(agentID, info)
	s.publishEvent(protoEventToPort(first))

	sendErrCh := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				sendErrCh <- ctx.Err()
				return
			case cmd, ok := <-sendCh:
				if !ok {
					sendErrCh <- nil
					return
				}
				if err := stream.Send(cmd); err != nil {
					sendErrCh <- err
					return
				}
			}
		}
	}()

	recvErrCh := make(chan error, 1)
	go func() {
		for {
			evt, err := stream.Recv()
			if err != nil {
				if errors.Is(err, io.EOF) {
					recvErrCh <- nil
					return
				}
				recvErrCh <- err
				return
			}
			s.publishEvent(protoEventToPort(evt))
		}
	}()

	select {
	case err := <-recvErrCh:
		return err
	case err := <-sendErrCh:
		return err
	}
}

func (s *Server) attachStream(agentID string) (chan *c2v1.CoreCommand, ports.AgentInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sendCh := make(chan *c2v1.CoreCommand, outboundQueueCap)
	sess, ok := s.agents[agentID]
	if !ok {
		sess = &agentSession{
			info: ports.AgentInfo{
				AgentID:   agentID,
				Connected: true,
			},
			sendCh: sendCh,
		}
		s.agents[agentID] = sess
	} else {
		if sess.sendCh != nil {
			close(sess.sendCh)
		}
		sess.sendCh = sendCh
		sess.info.Connected = true
	}
	return sendCh, sess.info
}

func (s *Server) detachStream(agentID string, sendCh chan *c2v1.CoreCommand) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.agents[agentID]
	if ok && sess.sendCh == sendCh {
		close(sess.sendCh)
		sess.sendCh = nil
		sess.info.Connected = false
	}
}

func (s *Server) notifyWaiters(agentID string, info ports.AgentInfo) {
	s.mu.Lock()
	waiters := s.waiters[agentID]
	delete(s.waiters, agentID)
	s.mu.Unlock()

	for _, ch := range waiters {
		select {
		case ch <- info:
		default:
		}
	}
}

// WaitForAgent blocks until agentID has an active ControlStream or ctx expires.
func (s *Server) WaitForAgent(ctx context.Context, agentID string) (ports.AgentInfo, error) {
	s.mu.Lock()
	if sess, ok := s.agents[agentID]; ok && sess.info.Connected {
		info := sess.info
		s.mu.Unlock()
		return info, nil
	}
	ch := make(chan ports.AgentInfo, 1)
	s.waiters[agentID] = append(s.waiters[agentID], ch)
	s.mu.Unlock()

	select {
	case <-ctx.Done():
		return ports.AgentInfo{}, fmt.Errorf("c2: waiting for agent %q: %w", agentID, ctx.Err())
	case info := <-ch:
		return info, nil
	}
}

// ListAgents returns a snapshot of all registered agents.
func (s *Server) ListAgents() []ports.AgentInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]ports.AgentInfo, 0, len(s.agents))
	for _, sess := range s.agents {
		out = append(out, sess.info)
	}
	return out
}

// DispatchTask queues an ExecuteTask CoreCommand for the connected agentID.
func (s *Server) DispatchTask(ctx context.Context, agentID string, task ports.TaskDispatch) error {
	cmd := &c2v1.CoreCommand{
		Kind: &c2v1.CoreCommand_ExecuteTask{
			ExecuteTask: &c2v1.ExecuteTask{
				TaskId:           task.TaskID,
				MitreTechniqueId: task.MitreTechniqueID,
				TargetHost:       task.TargetHost,
				Executor:         mapExecutorType(task.Executor),
				Payload:          task.Payload,
				TimeoutSec:       int32(task.TimeoutSec),
				Priority:         int32(task.Priority),
			},
		},
	}
	return s.sendCommand(ctx, agentID, cmd)
}

// SendControl queues a Pause, Resume, Prioritize, or Abort CoreCommand for agentID.
func (s *Server) SendControl(ctx context.Context, agentID string, directive ports.ControlDirective) error {
	cmd := &c2v1.CoreCommand{
		Kind: &c2v1.CoreCommand_ControlAction{
			ControlAction: &c2v1.ControlAction{
				Action:           mapControlAction(directive.Action),
				TaskId:           directive.TaskID,
				GlobalKillSwitch: directive.GlobalKillSwitch,
			},
		},
	}
	return s.sendCommand(ctx, agentID, cmd)
}

func (s *Server) sendCommand(ctx context.Context, agentID string, cmd *c2v1.CoreCommand) error {
	s.mu.RLock()
	sess, ok := s.agents[agentID]
	var sendCh chan *c2v1.CoreCommand
	if ok && sess.info.Connected {
		sendCh = sess.sendCh
	}
	s.mu.RUnlock()

	if sendCh == nil {
		return fmt.Errorf("c2: agent %q is not connected", agentID)
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case sendCh <- cmd:
		return nil
	}
}

// SubscribeEvents registers a buffered subscriber for incoming AgentEvents and returns a cancel hook.
func (s *Server) SubscribeEvents(ctx context.Context) (<-chan ports.AgentEvent, func()) {
	ch := make(chan ports.AgentEvent, 256)

	s.mu.Lock()
	id := s.nextSubID
	s.nextSubID++
	s.subscribers[id] = ch
	s.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subscribers, id)
			close(ch)
			s.mu.Unlock()
		})
	}

	go func() {
		<-ctx.Done()
		cancel()
	}()

	return ch, cancel
}

func (s *Server) publishEvent(evt ports.AgentEvent) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, ch := range s.subscribers {
		select {
		case ch <- evt:
		default:
		}
	}
}

func mapExecutorType(raw string) c2v1.ExecutorType {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "powershell", "pwsh":
		return c2v1.ExecutorType_EXECUTOR_TYPE_POWERSHELL
	case "bash", "sh":
		return c2v1.ExecutorType_EXECUTOR_TYPE_BASH
	case "python", "python3":
		return c2v1.ExecutorType_EXECUTOR_TYPE_PYTHON
	default:
		return c2v1.ExecutorType_EXECUTOR_TYPE_UNSPECIFIED
	}
}

func mapControlAction(action ports.ControlActionType) c2v1.ControlActionType {
	switch action {
	case ports.ControlActionPause:
		return c2v1.ControlActionType_CONTROL_ACTION_TYPE_PAUSE
	case ports.ControlActionResume:
		return c2v1.ControlActionType_CONTROL_ACTION_TYPE_RESUME
	case ports.ControlActionPrioritize:
		return c2v1.ControlActionType_CONTROL_ACTION_TYPE_PRIORITIZE
	case ports.ControlActionAbort:
		return c2v1.ControlActionType_CONTROL_ACTION_TYPE_ABORT
	default:
		return c2v1.ControlActionType_CONTROL_ACTION_TYPE_UNSPECIFIED
	}
}

func protoEventToPort(evt *c2v1.AgentEvent) ports.AgentEvent {
	out := ports.AgentEvent{
		AgentID: evt.GetAgentId(),
	}
	switch k := evt.GetKind().(type) {
	case *c2v1.AgentEvent_Heartbeat:
		out.Kind = ports.EventHeartbeat
		out.CPUPct = k.Heartbeat.GetCpuPct()
		out.MemoryMB = k.Heartbeat.GetMemoryMb()
		out.ActiveWorkers = k.Heartbeat.GetActiveWorkers()
		out.QueueDepth = k.Heartbeat.GetQueueDepth()
	case *c2v1.AgentEvent_TaskStarted:
		out.Kind = ports.EventTaskStarted
		out.TaskID = k.TaskStarted.GetTaskId()
		out.TargetHost = k.TaskStarted.GetTargetHost()
		out.MitreTechniqueID = k.TaskStarted.GetMitreTechniqueId()
		out.ProcessCmdHash = k.TaskStarted.GetProcessCmdHash()
		if ts, err := time.Parse(time.RFC3339Nano, k.TaskStarted.GetStartedAtRfc3339()); err == nil {
			out.StartedAt = ts
		} else {
			out.StartedAt = time.Now().UTC()
		}
	case *c2v1.AgentEvent_TaskLog:
		out.Kind = ports.EventTaskLog
		out.TaskID = k.TaskLog.GetTaskId()
		out.Stream = k.TaskLog.GetStream()
		out.Chunk = k.TaskLog.GetChunk()
	case *c2v1.AgentEvent_TaskCompleted:
		out.Kind = ports.EventTaskCompleted
		out.TaskID = k.TaskCompleted.GetTaskId()
		out.ExitCode = k.TaskCompleted.GetExitCode()
		out.ErrorMessage = k.TaskCompleted.GetErrorMessage()
		if ts, err := time.Parse(time.RFC3339Nano, k.TaskCompleted.GetFinishedAtRfc3339()); err == nil {
			out.FinishedAt = ts
		} else {
			out.FinishedAt = time.Now().UTC()
		}
	}
	return out
}
