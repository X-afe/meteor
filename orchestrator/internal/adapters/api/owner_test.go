// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestAPIAdminSetRangeOwnerAndNonAdminIsolation(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	admin, err := BootstrapAdmin(ctx, store, "admin", "adm-tok")
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	_ = admin

	viewer := &domain.UserRecord{Username: "alice", Role: domain.RoleViewer}
	operator := &domain.UserRecord{Username: "bob", Role: domain.RoleOperator}
	disabled := &domain.UserRecord{Username: "charlie", Role: domain.RoleViewer, Disabled: true}
	for _, u := range []*domain.UserRecord{viewer, operator, disabled} {
		if err := store.UpsertUser(ctx, u); err != nil {
			t.Fatalf("UpsertUser(%s): %v", u.Username, err)
		}
	}

	viewerTok, viewerHash, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken(viewer): %v", err)
	}
	opTok, opHash, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken(op): %v", err)
	}
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID: viewer.ID, Label: "v", TokenHash: viewerHash, Role: domain.RoleViewer,
	}); err != nil {
		t.Fatalf("CreateAPIToken(viewer): %v", err)
	}
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID: operator.ID, Label: "o", TokenHash: opHash, Role: domain.RoleOperator,
	}); err != nil {
		t.Fatalf("CreateAPIToken(op): %v", err)
	}

	// Range initially has no owner.
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "shared-lab",
		Name:    "Shared Lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	srv, err := NewServer(store, Config{
		ListenAddr:         "127.0.0.1:0",
		AuthRequired:       true,
		CORSAllowedOrigins: []string{"https://dashboard.example"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Host = "127.0.0.1:8080"
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// Verify CORS preflight advertises PATCH.
	preReq := httptest.NewRequest(http.MethodOptions, "/api/v1/ranges/shared-lab/owner", nil)
	preReq.Host = "127.0.0.1:8080"
	preReq.Header.Set("Origin", "https://dashboard.example")
	preRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(preRR, preReq)
	if preRR.Code != http.StatusNoContent || !strings.Contains(preRR.Header().Get("Access-Control-Allow-Methods"), "PATCH") {
		t.Fatalf("expected CORS preflight to allow PATCH, got status=%d methods=%q", preRR.Code, preRR.Header().Get("Access-Control-Allow-Methods"))
	}

	// Unowned range is invisible to non-admins.
	if rr := doReq(http.MethodGet, "/api/v1/ranges", viewerTok, ""); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "shared-lab") {
		t.Fatalf("expected unowned range hidden from viewer, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/ranges/shared-lab", viewerTok, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on unowned range, got %d", rr.Code)
	}

	// Non-admins cannot call PATCH /owner.
	if rr := doReq(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", opTok, `{"username":"bob"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator calling PATCH /owner, got %d", rr.Code)
	}

	// Validation & error cases for admin.
	if rr := doReq(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", "adm-tok", `{}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty owner payload, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", "adm-tok", `{"owner_id":"`+viewer.ID+`","username":"bob"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on mismatched owner_id/username, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", "adm-tok", `{"username":"nobody"}`); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown username, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPatch, "/api/v1/ranges/missing/owner", "adm-tok", `{"username":"alice"}`); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing range, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", "adm-tok", `{"username":"charlie"}`); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on disabled user, got %d", rr.Code)
	}

	// Connect an admin WS subscriber to verify range_updated event emission.
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	wsConn, _, err := websocket.Dial(dialCtx, "ws://"+srv.Addr()+"/ws/events?range_id=shared-lab&token=adm-tok", nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()
	deadline := time.Now().Add(2 * time.Second)
	for srv.Hub().SubscriberCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Admin assigns ownership to alice by username.
	rr := doReq(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", "adm-tok", `{"username":"alice"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH owner by username failed: %d %s", rr.Code, rr.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode PATCH response: %v", err)
	}
	if rng := resp["range"].(map[string]any); rng["owner_id"] != viewer.ID {
		t.Fatalf("expected owner_id=%s, got %+v", viewer.ID, rng)
	}

	var frame EventFrame
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	err = wsjson.Read(readCtx, wsConn, &frame)
	readCancel()
	if err != nil || frame.Type != EventRangeUpdated || frame.RangeID != "shared-lab" {
		t.Fatalf("expected range_updated WS frame, got frame=%+v err=%v", frame, err)
	}

	// alice now sees the range; bob still gets 403.
	if rr := doReq(http.MethodGet, "/api/v1/ranges", viewerTok, ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "shared-lab") {
		t.Fatalf("expected shared-lab visible to alice, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/ranges/shared-lab", viewerTok, ""); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for alice on shared-lab, got %d", rr.Code)
	}
	if rr := doReq(http.MethodGet, "/api/v1/ranges/shared-lab", opTok, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bob before transfer, got %d", rr.Code)
	}

	// Admin transfers ownership to bob by owner_id.
	if rr := doReq(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", "adm-tok", `{"owner_id":"`+operator.ID+`"}`); rr.Code != http.StatusOK {
		t.Fatalf("PATCH owner by owner_id failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/ranges/shared-lab", opTok, ""); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for bob after transfer, got %d", rr.Code)
	}
	if rr := doReq(http.MethodGet, "/api/v1/ranges/shared-lab", viewerTok, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for alice after transfer, got %d", rr.Code)
	}
}

func TestAPIAdminSetRangeOwnerInvalidatesHubAccessCache(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if _, err := BootstrapAdmin(ctx, store, "admin", "adm-tok"); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

	alice := &domain.UserRecord{Username: "alice", Role: domain.RoleViewer}
	bob := &domain.UserRecord{Username: "bob", Role: domain.RoleViewer}
	for _, u := range []*domain.UserRecord{alice, bob} {
		if err := store.UpsertUser(ctx, u); err != nil {
			t.Fatalf("UpsertUser(%s): %v", u.Username, err)
		}
	}

	aliceTok, aliceHash, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken(alice): %v", err)
	}
	bobTok, bobHash, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken(bob): %v", err)
	}
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID: alice.ID, Label: "alice", TokenHash: aliceHash, Role: domain.RoleViewer,
	}); err != nil {
		t.Fatalf("CreateAPIToken(alice): %v", err)
	}
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID: bob.ID, Label: "bob", TokenHash: bobHash, Role: domain.RoleViewer,
	}); err != nil {
		t.Fatalf("CreateAPIToken(bob): %v", err)
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "shared-lab",
		Name:    "Shared Lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	srv, err := NewServer(store, Config{ListenAddr: "127.0.0.1:0", AuthRequired: true})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	wsURL := "ws://" + srv.Addr() + "/ws/events"
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()

	aliceConn, _, err := websocket.Dial(dialCtx, wsURL+"?token="+aliceTok, nil)
	if err != nil {
		t.Fatalf("Dial(alice): %v", err)
	}
	defer func() { _ = aliceConn.CloseNow() }()

	bobConn, _, err := websocket.Dial(dialCtx, wsURL+"?token="+bobTok, nil)
	if err != nil {
		t.Fatalf("Dial(bob): %v", err)
	}
	defer func() { _ = bobConn.CloseNow() }()

	deadline := time.Now().Add(2 * time.Second)
	for srv.Hub().SubscriberCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Hub().SubscriberCount() < 2 {
		t.Fatalf("expected 2 active WS subscribers, got %d", srv.Hub().SubscriberCount())
	}

	patchOwner := func(body string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/ranges/shared-lab/owner", bytes.NewBufferString(body))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Authorization", "Bearer adm-tok")
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("PATCH owner failed: status=%d body=%s", rr.Code, rr.Body.String())
		}
	}

	// Assign to alice and publish a task_log frame to populate the default 5s owner cache.
	patchOwner(`{"username":"alice"}`)
	var f EventFrame
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	err = wsjson.Read(readCtx, aliceConn, &f)
	readCancel()
	if err != nil || f.Type != EventRangeUpdated || f.RangeID != "shared-lab" {
		t.Fatalf("expected alice to receive initial range_updated, got frame=%+v err=%v", f, err)
	}

	srv.Hub().Publish(EventFrame{
		Type:    EventTaskLog,
		RangeID: "shared-lab",
		Payload: map[string]any{"chunk": "before-transfer"},
	})
	readCtx, readCancel = context.WithTimeout(ctx, 2*time.Second)
	err = wsjson.Read(readCtx, aliceConn, &f)
	readCancel()
	if err != nil || f.Type != EventTaskLog || f.Payload["chunk"] != "before-transfer" {
		t.Fatalf("expected alice to receive before-transfer log, got frame=%+v err=%v", f, err)
	}

	// Transfer from alice to bob well within the default 5s TTL.
	// Invalidation must immediately grant bob access to range_updated + subsequent logs and deny alice both.
	patchOwner(`{"username":"bob"}`)
	readCtx, readCancel = context.WithTimeout(ctx, 2*time.Second)
	err = wsjson.Read(readCtx, bobConn, &f)
	readCancel()
	if err != nil || f.Type != EventRangeUpdated || f.RangeID != "shared-lab" {
		t.Fatalf("expected bob to immediately receive range_updated after transfer, got frame=%+v err=%v", f, err)
	}

	srv.Hub().Publish(EventFrame{
		Type:    EventTaskLog,
		RangeID: "shared-lab",
		Payload: map[string]any{"chunk": "after-transfer"},
	})
	readCtx, readCancel = context.WithTimeout(ctx, 2*time.Second)
	err = wsjson.Read(readCtx, bobConn, &f)
	readCancel()
	if err != nil || f.Type != EventTaskLog || f.Payload["chunk"] != "after-transfer" {
		t.Fatalf("expected bob to receive after-transfer log, got frame=%+v err=%v", f, err)
	}

	// Verify alice did not receive either the transfer range_updated or post-transfer task_log.
	readCtx, readCancel = context.WithTimeout(ctx, 150*time.Millisecond)
	err = wsjson.Read(readCtx, aliceConn, &f)
	readCancel()
	if err == nil {
		t.Fatalf("expected alice to receive no post-transfer frames after cache invalidation, got %+v", f)
	}
}
