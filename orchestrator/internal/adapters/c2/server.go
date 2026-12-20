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
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
	"github.com/X-afe/meteor/orchestrator/pkg/c2v1"
)

var _ ports.AgentC2Port = (*Server)(nil)

const outboundQueueCap = 64

const (
	// EventTaskQueued is published when DispatchTask enqueues an ExecuteTask command for an agent.
	EventTaskQueued ports.AgentEventKind = "task_queued"
	// EventAgentDisconnected is published when an agent's ControlStream detaches or stops.
	EventAgentDisconnected ports.AgentEventKind = "agent_disconnected"
)

type streamSender struct {
	ch     chan *c2v1.CoreCommand
	closed chan struct{}
	once   sync.Once
}

func newStreamSender() *streamSender {
	return &streamSender{
		ch:     make(chan *c2v1.CoreCommand, outboundQueueCap),
		closed: make(chan struct{}),
	}
}

func (ss *streamSender) close() {
	if ss == nil {
		return
	}
	ss.once.Do(func() {
		close(ss.closed)
	})
}

func (ss *streamSender) send(ctx context.Context, cmd *c2v1.CoreCommand) error {
	select {
	case <-ss.closed:
		return fmt.Errorf("c2: agent stream closed")
	default:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ss.closed:
		return fmt.Errorf("c2: agent stream closed")
	case ss.ch <- cmd:
		return nil
	}
}

type agentSession struct {
	info   ports.AgentInfo
	sender *streamSender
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

// Start binds listenAddr with strict TLS 1.3 mTLS credentials and serves AgentService in the background.
func (s *Server) Start(listenAddr string, tlsCfg *tls.Config) (string, error) {
	if tlsCfg == nil {
		return "", fmt.Errorf("c2: tlsCfg must not be nil")
	}
	if tlsCfg.MinVersion < tls.VersionTLS13 {
		return "", fmt.Errorf("c2: tlsCfg.MinVersion must enforce TLS 1.3 (0x%x)", tls.VersionTLS13)
	}
	if tlsCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		return "", fmt.Errorf("c2: tlsCfg.ClientAuth must require and verify client certificates")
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
	var disconnected []string
	for id, sess := range s.agents {
		if sess.sender != nil {
			sess.sender.close()
			sess.sender = nil
		}
		if sess.info.Connected {
			sess.info.Connected = false
			disconnected = append(disconnected, id)
		}
	}
	s.mu.Unlock()

	for _, id := range disconnected {
		s.publishEvent(ports.AgentEvent{
			AgentID: id,
			Kind:    EventAgentDisconnected,
		})
	}

	if srv != nil {
		done := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(done)
		}()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			srv.Stop()
		}
	}
}

// Register records a meteor-bot agent's host metadata prior to opening ControlStream.
func (s *Server) Register(ctx context.Context, req *c2v1.RegisterRequest) (*c2v1.RegisterResponse, error) {
	agentID := strings.TrimSpace(req.GetAgentId())
	if agentID == "" {
		return &c2v1.RegisterResponse{
			Accepted: false,
			Reason:   "agent_id must not be empty",
		}, nil
	}
	if err := verifyPeerAgentID(ctx, agentID); err != nil {
		return nil, err
	}

	protoVer := strings.TrimSpace(req.GetProtoVersion())
	if !isSupportedProtoVersion(protoVer) {
		return &c2v1.RegisterResponse{
			Accepted: false,
			Reason:   fmt.Sprintf("unsupported proto_version %q (expected v1 or meteor.c2.v1)", protoVer),
		}, nil
	}

	info := ports.AgentInfo{
		AgentID:        agentID,
		Hostname:       req.GetHostname(),
		OS:             req.GetOs(),
		Arch:           req.GetArch(),
		IPAddresses:    append([]string(nil), req.GetIpAddresses()...),
		PrivilegeLevel: req.GetPrivilegeLevel(),
		ProtoVersion:   protoVer,
		Connected:      false,
	}

	s.mu.Lock()
	sess, ok := s.agents[agentID]
	if !ok {
		sess = &agentSession{
			info: info,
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
	if err := verifyPeerAgentID(ctx, agentID); err != nil {
		return err
	}

	sender, info, err := s.attachStream(agentID)
	if err != nil {
		return err
	}
	defer s.detachStream(agentID, sender)

	s.notifyWaiters(agentID, info)
	s.publishEvent(protoEventToPort(first, agentID))

	sendErrCh := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				sendErrCh <- ctx.Err()
				return
			case <-sender.closed:
				sendErrCh <- nil
				return
			case cmd := <-sender.ch:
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
			if evtID := strings.TrimSpace(evt.GetAgentId()); evtID != "" && evtID != agentID {
				recvErrCh <- status.Errorf(codes.PermissionDenied, "agent_id %q does not match authenticated stream identity %q", evtID, agentID)
				return
			}
			s.publishEvent(protoEventToPort(evt, agentID))
		}
	}()

	select {
	case err := <-recvErrCh:
		return err
	case err := <-sendErrCh:
		return err
	}
}

func (s *Server) attachStream(agentID string) (*streamSender, ports.AgentInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.agents[agentID]
	if !ok || !isSupportedProtoVersion(sess.info.ProtoVersion) {
		return nil, ports.AgentInfo{}, status.Errorf(codes.FailedPrecondition, "agent %q must register with a supported proto_version before opening ControlStream", agentID)
	}

	sender := newStreamSender()
	sess.sender.close()
	sess.sender = sender
	sess.info.Connected = true
	return sender, sess.info, nil
}

func (s *Server) detachStream(agentID string, sender *streamSender) {
	s.mu.Lock()
	detached := false
	sess, ok := s.agents[agentID]
	if ok && sess.sender == sender {
		sess.sender.close()
		sess.sender = nil
		if sess.info.Connected {
			sess.info.Connected = false
			detached = true
		}
	}
	s.mu.Unlock()

	if detached {
		s.publishEvent(ports.AgentEvent{
			AgentID: agentID,
			Kind:    EventAgentDisconnected,
		})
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
		s.removeWaiter(agentID, ch)
		return ports.AgentInfo{}, fmt.Errorf("c2: waiting for agent %q: %w", agentID, ctx.Err())
	case info := <-ch:
		return info, nil
	}
}

func (s *Server) removeWaiter(agentID string, target chan ports.AgentInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()

	list := s.waiters[agentID]
	if len(list) == 0 {
		return
	}
	filtered := list[:0]
	for _, ch := range list {
		if ch != target {
			filtered = append(filtered, ch)
		}
	}
	if len(filtered) == 0 {
		delete(s.waiters, agentID)
	} else {
		s.waiters[agentID] = filtered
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
				ArtTest:          task.ArtTest,
			},
		},
	}
	if err := s.sendCommand(ctx, agentID, cmd); err != nil {
		return err
	}
	s.publishEvent(ports.AgentEvent{
		AgentID:          agentID,
		Kind:             EventTaskQueued,
		TaskID:           task.TaskID,
		TargetHost:       task.TargetHost,
		MitreTechniqueID: task.MitreTechniqueID,
	})
	return nil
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

// Ping requests an immediate heartbeat from the connected agentID.
func (s *Server) Ping(ctx context.Context, agentID string) error {
	cmd := &c2v1.CoreCommand{
		Kind: &c2v1.CoreCommand_Ping{
			Ping: &c2v1.Ping{
				TimestampUnixMs: time.Now().UTC().UnixMilli(),
			},
		},
	}
	return s.sendCommand(ctx, agentID, cmd)
}

func (s *Server) sendCommand(ctx context.Context, agentID string, cmd *c2v1.CoreCommand) error {
	s.mu.RLock()
	sess, ok := s.agents[agentID]
	var sender *streamSender
	if ok && sess.info.Connected {
		sender = sess.sender
	}
	s.mu.RUnlock()

	if sender == nil {
		return fmt.Errorf("c2: agent %q is not connected", agentID)
	}

	return sender.send(ctx, cmd)
}

func verifyPeerAgentID(ctx context.Context, agentID string) error {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return status.Error(codes.Unauthenticated, "missing mTLS peer authentication info")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return status.Error(codes.Unauthenticated, "missing verified mTLS client certificate")
	}
	leaf := tlsInfo.State.VerifiedChains[0][0]
	if strings.EqualFold(strings.TrimSpace(leaf.Subject.CommonName), agentID) {
		return nil
	}
	for _, dns := range leaf.DNSNames {
		if strings.EqualFold(strings.TrimSpace(dns), agentID) {
			return nil
		}
	}
	return status.Errorf(codes.PermissionDenied, "client certificate identity %q does not match agent_id %q", leaf.Subject.CommonName, agentID)
}

func isSupportedProtoVersion(ver string) bool {
	switch strings.ToLower(strings.TrimSpace(ver)) {
	case "v1", "meteor.c2.v1":
		return true
	default:
		return false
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
	case "command_prompt", "cmd":
		return c2v1.ExecutorType_EXECUTOR_TYPE_COMMAND_PROMPT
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

func protoEventToPort(evt *c2v1.AgentEvent, streamAgentID string) ports.AgentEvent {
	resolvedID := strings.TrimSpace(evt.GetAgentId())
	if resolvedID == "" {
		resolvedID = streamAgentID
	}
	out := ports.AgentEvent{
		AgentID: resolvedID,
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
