// SPDX-License-Identifier: MPL-2.0

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	maxJSONBodyBytes = 1 << 20 // 1 MiB
	defaultLogLimit  = 200
	maxLogLimit      = 2000
)

// RangeSummary represents a compact range descriptor returned by GET /api/v1/ranges.
type RangeSummary struct {
	RangeID      string            `json:"range_id"`
	Name         string            `json:"name"`
	Status       string            `json:"status"`
	OwnerID      string            `json:"owner_id,omitempty"`
	NodeCount    int               `json:"node_count"`
	NetworkCount int               `json:"network_count"`
	Handles      []domain.VMHandle `json:"handles,omitempty"`
	CreatedAt    time.Time         `json:"created_at,omitempty"`
	UpdatedAt    time.Time         `json:"updated_at,omitempty"`
}

// AgentStatus combines live C2 connection state with recent heartbeat telemetry.
type AgentStatus struct {
	AgentID        string     `json:"agent_id"`
	Hostname       string     `json:"hostname,omitempty"`
	OS             string     `json:"os,omitempty"`
	Arch           string     `json:"arch,omitempty"`
	IPAddresses    []string   `json:"ip_addresses,omitempty"`
	PrivilegeLevel string     `json:"privilege_level,omitempty"`
	Connected      bool       `json:"connected"`
	CPUPct         float64    `json:"cpu_pct"`
	MemoryMB       uint64     `json:"memory_mb"`
	ActiveWorkers  uint32     `json:"active_workers"`
	QueueDepth     uint32     `json:"queue_depth"`
	LastHeartbeat  *time.Time `json:"last_heartbeat,omitempty"`
}

// PurpleScorecardSummary summarizes MTTD, MTTT, and MTTC metrics across a range's MTTD records.
type PurpleScorecardSummary struct {
	TotalSteps         int     `json:"total_steps"`
	DetectedSteps      int     `json:"detected_steps"`
	TriagedSteps       int     `json:"triaged_steps"`
	ContainedSteps     int     `json:"contained_steps"`
	DetectionRatePct   float64 `json:"detection_rate_pct"`
	TriageRatePct      float64 `json:"triage_rate_pct"`
	ContainmentRatePct float64 `json:"containment_rate_pct"`
	MinMTTDSec         float64 `json:"min_mttd_sec"`
	MeanMTTDSec        float64 `json:"mean_mttd_sec"`
	MaxMTTDSec         float64 `json:"max_mttd_sec"`
	MinMTTTSec         float64 `json:"min_mttt_sec"`
	MeanMTTTSec        float64 `json:"mean_mttt_sec"`
	MaxMTTTSec         float64 `json:"max_mttt_sec"`
	MinMTTCSec         float64 `json:"min_mttc_sec"`
	MeanMTTCSec        float64 `json:"mean_mttc_sec"`
	MaxMTTCSec         float64 `json:"max_mttc_sec"`
}

// ComputePurpleScorecard computes MTTD, MTTT, and MTTC aggregates from persisted MTTD records.
func ComputePurpleScorecard(records []domain.MTTDRecord) PurpleScorecardSummary {
	sc := PurpleScorecardSummary{
		TotalSteps: len(records),
	}
	if len(records) == 0 {
		return sc
	}

	var sumMTTD, sumMTTT, sumMTTC float64
	for _, rec := range records {
		if d, ok := rec.TimeToAlert(); ok {
			sec := d.Seconds()
			sc.DetectedSteps++
			sumMTTD += sec
			if sc.DetectedSteps == 1 || sec < sc.MinMTTDSec {
				sc.MinMTTDSec = sec
			}
			if sec > sc.MaxMTTDSec {
				sc.MaxMTTDSec = sec
			}
		}
		if d, ok := rec.TimeToTriage(); ok {
			sec := d.Seconds()
			sc.TriagedSteps++
			sumMTTT += sec
			if sc.TriagedSteps == 1 || sec < sc.MinMTTTSec {
				sc.MinMTTTSec = sec
			}
			if sec > sc.MaxMTTTSec {
				sc.MaxMTTTSec = sec
			}
		}
		if d, ok := rec.TimeToContain(); ok {
			sec := d.Seconds()
			sc.ContainedSteps++
			sumMTTC += sec
			if sc.ContainedSteps == 1 || sec < sc.MinMTTCSec {
				sc.MinMTTCSec = sec
			}
			if sec > sc.MaxMTTCSec {
				sc.MaxMTTCSec = sec
			}
		}
	}

	total := float64(sc.TotalSteps)
	sc.DetectionRatePct = (float64(sc.DetectedSteps) / total) * 100.0
	sc.TriageRatePct = (float64(sc.TriagedSteps) / total) * 100.0
	sc.ContainmentRatePct = (float64(sc.ContainedSteps) / total) * 100.0
	if sc.DetectedSteps > 0 {
		sc.MeanMTTDSec = sumMTTD / float64(sc.DetectedSteps)
	}
	if sc.TriagedSteps > 0 {
		sc.MeanMTTTSec = sumMTTT / float64(sc.TriagedSteps)
	}
	if sc.ContainedSteps > 0 {
		sc.MeanMTTCSec = sumMTTC / float64(sc.ContainedSteps)
	}
	return sc
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"mode":          state.StoreMode(s.store),
		"auth_required": s.cfg.AuthRequired,
	})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	user, ok := authUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       user.ID,
		"username": user.Username,
		"role":     user.Role,
	})
}

type createTokenRequest struct {
	Username       string          `json:"username"`
	Role           domain.UserRole `json:"role"`
	Label          string          `json:"label"`
	ExpiresInHours int             `json:"expires_in_hours"`
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	caller, ok := authUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}

	var req createTokenRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" {
		username = caller.Username
	}
	role := req.Role
	if role == "" {
		role = domain.RoleViewer
	}
	if !role.Valid() {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid role %q (expected admin, operator, or viewer)", role))
		return
	}

	targetUser, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil {
		if !errors.Is(err, ports.ErrNotFound) {
			writeJSONError(w, http.StatusInternalServerError, "lookup user failed")
			return
		}
		targetUser = &domain.UserRecord{
			Username: username,
			Role:     role,
		}
		if err := s.store.UpsertUser(r.Context(), targetUser); err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("create user failed: %v", err))
			return
		}
	} else {
		if targetUser.Disabled {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("cannot create token for disabled user %q", targetUser.Username))
			return
		}
		if roleRank(role) > roleRank(targetUser.Role) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("requested token role %q exceeds user %q role %q", role, targetUser.Username, targetUser.Role))
			return
		}
	}

	plaintext, tokenHash, err := GenerateToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "generate token failed")
		return
	}

	var expiresAt *time.Time
	if req.ExpiresInHours > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInHours) * time.Hour)
		expiresAt = &t
	}

	tokRec := &domain.APITokenRecord{
		UserID:    targetUser.ID,
		Label:     strings.TrimSpace(req.Label),
		TokenHash: tokenHash,
		Role:      role,
		ExpiresAt: expiresAt,
	}
	if err := s.store.CreateAPIToken(r.Context(), tokRec); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("persist token failed: %v", err))
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         tokRec.ID,
		"token":      plaintext,
		"role":       tokRec.Role,
		"user_id":    targetUser.ID,
		"username":   targetUser.Username,
		"label":      tokRec.Label,
		"expires_at": tokRec.ExpiresAt,
	})
}

func (s *Server) handleListRanges(w http.ResponseWriter, r *http.Request) {
	user, ok := authUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}

	var (
		ranges []ports.RangeState
		err    error
	)
	if !s.cfg.AuthRequired || user.Role == domain.RoleAdmin {
		ranges, err = s.store.ListRanges(r.Context())
	} else {
		ranges, err = s.store.ListRangesByOwner(r.Context(), user.ID)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list ranges: %v", err))
		return
	}

	summaries := make([]RangeSummary, 0, len(ranges))
	for _, rs := range ranges {
		summaries = append(summaries, summarizeRange(rs, false))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ranges": summaries,
	})
}

type setRangeOwnerRequest struct {
	OwnerID  string `json:"owner_id"`
	Username string `json:"username"`
}

func (s *Server) handleSetRangeOwner(w http.ResponseWriter, r *http.Request) {
	rangeID := r.PathValue("id")

	var req setRangeOwnerRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ownerID := strings.TrimSpace(req.OwnerID)
	username := strings.TrimSpace(req.Username)
	if ownerID == "" && username == "" {
		writeJSONError(w, http.StatusBadRequest, "owner_id or username is required")
		return
	}

	var (
		targetUser *domain.UserRecord
		err        error
	)
	if ownerID != "" {
		targetUser, err = s.store.GetUserByID(r.Context(), ownerID)
		if err != nil {
			if errors.Is(err, ports.ErrNotFound) {
				writeJSONError(w, http.StatusNotFound, fmt.Sprintf("user %q not found", ownerID))
				return
			}
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("lookup user %q: %v", ownerID, err))
			return
		}
		if username != "" && targetUser.Username != username {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("owner_id %q does not match username %q", ownerID, username))
			return
		}
	} else {
		targetUser, err = s.store.GetUserByUsername(r.Context(), username)
		if err != nil {
			if errors.Is(err, ports.ErrNotFound) {
				writeJSONError(w, http.StatusNotFound, fmt.Sprintf("user %q not found", username))
				return
			}
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("lookup user %q: %v", username, err))
			return
		}
	}

	if targetUser.Disabled {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("cannot assign disabled user %q as range owner", targetUser.Username))
		return
	}

	updated, err := s.store.SetRangeOwner(r.Context(), rangeID, targetUser.ID)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("range %q not found", rangeID))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("update range owner: %v", err))
		return
	}

	s.invalidateRangeAccessCache(rangeID)

	summary := summarizeRange(updated, false)
	s.hub.Publish(EventFrame{
		Type:    EventRangeUpdated,
		RangeID: rangeID,
		Payload: map[string]any{
			"range": summary,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"range": summary,
		"owner": map[string]any{
			"id":       targetUser.ID,
			"username": targetUser.Username,
			"role":     targetUser.Role,
		},
	})
}

func (s *Server) handleGetRange(w http.ResponseWriter, r *http.Request) {
	user, _ := authUserFromContext(r.Context())
	rangeID := r.PathValue("id")
	rs, status, err := s.authorizeRangeAccess(r.Context(), user, rangeID)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	records, err := s.store.ListMTTD(r.Context(), rangeID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list mttd: %v", err))
		return
	}
	if records == nil {
		records = []domain.MTTDRecord{}
	}

	logs, err := s.store.ListExecutionLogs(r.Context(), rangeID, defaultLogLimit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list logs: %v", err))
		return
	}
	if logs == nil {
		logs = []domain.ExecutionLog{}
	}

	hbs, err := s.store.ListAgentHeartbeats(r.Context(), rangeID, defaultLogLimit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list heartbeats: %v", err))
		return
	}

	agents := buildAgentStatuses(s.resolveC2(r.Context(), rangeID), hbs)

	writeJSON(w, http.StatusOK, map[string]any{
		"range":     summarizeRange(rs, true),
		"topology":  rs.Topology,
		"agents":    agents,
		"scorecard": ComputePurpleScorecard(records),
		"records":   records,
		"logs":      logs,
	})
}

func (s *Server) handleGetTopology(w http.ResponseWriter, r *http.Request) {
	user, _ := authUserFromContext(r.Context())
	rangeID := r.PathValue("id")
	rs, status, err := s.authorizeRangeAccess(r.Context(), user, rangeID)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	networks := rs.Topology.Networks
	if networks == nil {
		networks = []domain.Network{}
	}
	nodes := rs.Topology.Nodes
	if nodes == nil {
		nodes = []domain.Node{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"range_id": rs.RangeID,
		"networks": networks,
		"nodes":    nodes,
	})
}

func (s *Server) handleGetMTTD(w http.ResponseWriter, r *http.Request) {
	user, _ := authUserFromContext(r.Context())
	rangeID := r.PathValue("id")
	if _, status, err := s.authorizeRangeAccess(r.Context(), user, rangeID); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	records, err := s.store.ListMTTD(r.Context(), rangeID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list mttd: %v", err))
		return
	}
	if records == nil {
		records = []domain.MTTDRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scorecard": ComputePurpleScorecard(records),
		"records":   records,
	})
}

type triageRequest struct {
	TaskID    string     `json:"task_id"`
	Analyst   string     `json:"analyst"`
	Notes     string     `json:"notes"`
	TriagedAt *time.Time `json:"triaged_at,omitempty"`
}

func (s *Server) handleRecordTriage(w http.ResponseWriter, r *http.Request) {
	user, _ := authUserFromContext(r.Context())
	rangeID := r.PathValue("id")
	if _, status, err := s.authorizeRangeAccess(r.Context(), user, rangeID); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	var req triageRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.TaskID) == "" {
		writeJSONError(w, http.StatusBadRequest, "task_id is required")
		return
	}
	analyst := strings.TrimSpace(req.Analyst)
	if analyst == "" && user != nil {
		analyst = user.Username
	}
	ts := time.Now().UTC()
	if req.TriagedAt != nil && !req.TriagedAt.IsZero() {
		ts = req.TriagedAt.UTC()
	}

	rec, err := s.store.RecordTriage(r.Context(), rangeID, req.TaskID, analyst, req.Notes, ts)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	records, err := s.store.ListMTTD(r.Context(), rangeID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list mttd after triage: %v", err))
		return
	}
	scorecard := ComputePurpleScorecard(records)

	s.hub.Publish(EventFrame{
		Type:      EventTriageUpdated,
		RangeID:   rangeID,
		Timestamp: ts,
		Payload: map[string]any{
			"record":    rec,
			"scorecard": scorecard,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"record":    rec,
		"scorecard": scorecard,
	})
}

type containRequest struct {
	TaskID      string     `json:"task_id"`
	Analyst     string     `json:"analyst"`
	Action      string     `json:"action"`
	ContainedAt *time.Time `json:"contained_at,omitempty"`
}

func (s *Server) handleRecordContain(w http.ResponseWriter, r *http.Request) {
	user, _ := authUserFromContext(r.Context())
	rangeID := r.PathValue("id")
	if _, status, err := s.authorizeRangeAccess(r.Context(), user, rangeID); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	var req containRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.TaskID) == "" {
		writeJSONError(w, http.StatusBadRequest, "task_id is required")
		return
	}
	if strings.TrimSpace(req.Action) == "" {
		writeJSONError(w, http.StatusBadRequest, "action is required")
		return
	}
	analyst := strings.TrimSpace(req.Analyst)
	if analyst == "" && user != nil {
		analyst = user.Username
	}
	ts := time.Now().UTC()
	if req.ContainedAt != nil && !req.ContainedAt.IsZero() {
		ts = req.ContainedAt.UTC()
	}

	rec, err := s.store.RecordContainment(r.Context(), rangeID, req.TaskID, analyst, req.Action, ts)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	records, err := s.store.ListMTTD(r.Context(), rangeID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list mttd after containment: %v", err))
		return
	}
	scorecard := ComputePurpleScorecard(records)

	s.hub.Publish(EventFrame{
		Type:      EventContainmentUpdated,
		RangeID:   rangeID,
		Timestamp: ts,
		Payload: map[string]any{
			"record":    rec,
			"scorecard": scorecard,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"record":    rec,
		"scorecard": scorecard,
	})
}

type c2ControlRequest struct {
	AgentID string `json:"agent_id"`
	Action  string `json:"action"`
	TaskID  string `json:"task_id"`
}

func (s *Server) handleC2Control(w http.ResponseWriter, r *http.Request) {
	user, _ := authUserFromContext(r.Context())
	rangeID := r.PathValue("id")
	if _, status, err := s.authorizeRangeAccess(r.Context(), user, rangeID); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	var req c2ControlRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	directive, err := buildControlDirective(req.Action, req.TaskID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	c2Port := s.resolveC2(r.Context(), rangeID)
	if c2Port == nil {
		writeJSONError(w, http.StatusServiceUnavailable, fmt.Sprintf("no live C2 session attached for range %q", rangeID))
		return
	}

	targetAgent := strings.TrimSpace(req.AgentID)
	var targets []string
	if targetAgent == "" || targetAgent == "*" || strings.EqualFold(targetAgent, "all") {
		for _, ag := range c2Port.ListAgents() {
			if ag.Connected && strings.TrimSpace(ag.AgentID) != "" {
				targets = append(targets, ag.AgentID)
			}
		}
		if len(targets) == 0 {
			writeJSONError(w, http.StatusConflict, "no connected meteor-bot agents available")
			return
		}
	} else {
		targets = []string{targetAgent}
	}

	dispatched := 0
	var errs []string
	for _, agentID := range targets {
		if err := c2Port.SendControl(r.Context(), agentID, directive); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", agentID, err))
			continue
		}
		dispatched++
	}
	if dispatched == 0 {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("c2 dispatch failed: %s", strings.Join(errs, "; ")))
		return
	}

	s.hub.Publish(EventFrame{
		Type:    EventRangeUpdated,
		RangeID: rangeID,
		Payload: map[string]any{
			"control_action": strings.ToLower(strings.TrimSpace(req.Action)),
			"agent_id":       targetAgent,
			"task_id":        req.TaskID,
			"dispatched":     dispatched,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "dispatched",
		"dispatched": dispatched,
	})
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	user, _ := authUserFromContext(r.Context())
	rangeID := r.PathValue("id")
	if _, status, err := s.authorizeRangeAccess(r.Context(), user, rangeID); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	limit := defaultLogLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		if parsed > maxLogLimit {
			parsed = maxLogLimit
		}
		limit = parsed
	}

	logs, err := s.store.ListExecutionLogs(r.Context(), rangeID, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list logs: %v", err))
		return
	}
	if logs == nil {
		logs = []domain.ExecutionLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": logs,
	})
}

func buildControlDirective(action, taskID string) (ports.ControlDirective, error) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "pause":
		return ports.ControlDirective{Action: ports.ControlActionPause, TaskID: strings.TrimSpace(taskID)}, nil
	case "resume":
		return ports.ControlDirective{Action: ports.ControlActionResume, TaskID: strings.TrimSpace(taskID)}, nil
	case "prioritize":
		if strings.TrimSpace(taskID) == "" {
			return ports.ControlDirective{}, errors.New("task_id is required for prioritize action")
		}
		return ports.ControlDirective{Action: ports.ControlActionPrioritize, TaskID: strings.TrimSpace(taskID)}, nil
	case "abort":
		return ports.ControlDirective{Action: ports.ControlActionAbort, TaskID: strings.TrimSpace(taskID)}, nil
	case "kill_switch":
		return ports.ControlDirective{Action: ports.ControlActionAbort, GlobalKillSwitch: true}, nil
	default:
		return ports.ControlDirective{}, fmt.Errorf("unsupported C2 control action %q", action)
	}
}

func summarizeRange(rs ports.RangeState, includeHandles bool) RangeSummary {
	summary := RangeSummary{
		RangeID:      rs.RangeID,
		Name:         rs.Name,
		Status:       rs.Status,
		OwnerID:      rs.OwnerID,
		NodeCount:    len(rs.Topology.Nodes),
		NetworkCount: len(rs.Topology.Networks),
		CreatedAt:    rs.CreatedAt,
		UpdatedAt:    rs.UpdatedAt,
	}
	if includeHandles {
		if rs.Handles == nil {
			summary.Handles = []domain.VMHandle{}
		} else {
			summary.Handles = rs.Handles
		}
	}
	return summary
}

func buildAgentStatuses(c2Port ports.AgentC2Port, hbs []domain.AgentHeartbeat) []AgentStatus {
	latestHB := make(map[string]domain.AgentHeartbeat)
	for _, hb := range hbs {
		if prev, ok := latestHB[hb.AgentID]; !ok || !hb.Timestamp.Before(prev.Timestamp) {
			latestHB[hb.AgentID] = hb
		}
	}

	seen := make(map[string]bool)
	out := make([]AgentStatus, 0)
	if c2Port != nil {
		for _, info := range c2Port.ListAgents() {
			st := AgentStatus{
				AgentID:        info.AgentID,
				Hostname:       info.Hostname,
				OS:             info.OS,
				Arch:           info.Arch,
				IPAddresses:    info.IPAddresses,
				PrivilegeLevel: info.PrivilegeLevel,
				Connected:      info.Connected,
			}
			if hb, ok := latestHB[info.AgentID]; ok {
				ts := hb.Timestamp.UTC()
				st.CPUPct = hb.CPUPct
				st.MemoryMB = hb.MemoryMB
				st.ActiveWorkers = hb.ActiveWorkers
				st.QueueDepth = hb.QueueDepth
				st.LastHeartbeat = &ts
			}
			seen[info.AgentID] = true
			out = append(out, st)
		}
	}
	for agentID, hb := range latestHB {
		if seen[agentID] {
			continue
		}
		ts := hb.Timestamp.UTC()
		out = append(out, AgentStatus{
			AgentID:       agentID,
			Connected:     false,
			CPUPct:        hb.CPUPct,
			MemoryMB:      hb.MemoryMB,
			ActiveWorkers: hb.ActiveWorkers,
			QueueDepth:    hb.QueueDepth,
			LastHeartbeat: &ts,
		})
	}
	return out
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return errors.New("Content-Type must be application/json")
	}
	limited := http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("request body must not be empty")
		}
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"error": msg,
	})
}
