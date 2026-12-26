// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type countingRangeStore struct {
	ports.StatePort
	getRangeCalls atomic.Int64
}

func (c *countingRangeStore) GetRange(ctx context.Context, rangeID string) (ports.RangeState, error) {
	c.getRangeCalls.Add(1)
	return c.StatePort.GetRange(ctx, rangeID)
}

func TestBridgeWithDoneClosesOnStreamEnd(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	srv, err := NewServer(store, Config{ListenAddr: "127.0.0.1:0", AuthRequired: false})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	subCh, unsub := srv.Hub().Subscribe("r1", nil)
	defer unsub()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	c2Mock := newStubC2()
	stopC2, c2Done := srv.BridgeC2EventsWithDone(ctx, "r1", c2Mock)
	defer stopC2()

	telMock := &stubTelemetry{ch: make(chan domain.AlertEvent, 4)}
	stopTel, telDone := srv.BridgeTelemetryAlertsWithDone(ctx, "r1", telMock)
	defer stopTel()

	// Verify task_queued metadata is preserved through c2EventToFrame default branch.
	c2Mock.eventsCh <- ports.AgentEvent{
		AgentID:          "bot-1",
		Kind:             ports.AgentEventKind("task_queued"),
		TaskID:           "t-1",
		TargetHost:       "10.0.0.10",
		MitreTechniqueID: "T1082",
	}
	telMock.ch <- domain.AlertEvent{AlertID: "alert-1", Provider: "wazuh", RuleID: "100001"}

	var gotQueued, gotAlert bool
	for i := 0; i < 2; i++ {
		select {
		case frame := <-subCh:
			switch frame.Type {
			case EventTaskQueued:
				if frame.Payload["target_host"] != "10.0.0.10" || frame.Payload["mitre_technique_id"] != "T1082" {
					t.Fatalf("unexpected task_queued payload: %+v", frame.Payload)
				}
				gotQueued = true
			case EventAlert:
				if frame.Payload["alert_id"] != "alert-1" {
					t.Fatalf("unexpected alert payload: %+v", frame.Payload)
				}
				gotAlert = true
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for bridged event %d", i)
		}
	}
	if !gotQueued || !gotAlert {
		t.Fatalf("expected task_queued and alert frames, got queued=%t alert=%t", gotQueued, gotAlert)
	}

	close(c2Mock.eventsCh)
	select {
	case <-c2Done:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for c2Done after channel close")
	}

	close(telMock.ch)
	select {
	case <-telDone:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for telDone after channel close")
	}
}

func TestEventHubCachesRangeOwnerForUnfilteredNonAdmin(t *testing.T) {
	baseStore, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = baseStore.Close() }()

	store := &countingRangeStore{StatePort: baseStore}
	ctx := context.Background()

	alice := &domain.UserRecord{Username: "alice", Role: domain.RoleViewer}
	bob := &domain.UserRecord{Username: "bob", Role: domain.RoleViewer}
	if err := store.UpsertUser(ctx, alice); err != nil {
		t.Fatalf("UpsertUser(alice): %v", err)
	}
	if err := store.UpsertUser(ctx, bob); err != nil {
		t.Fatalf("UpsertUser(bob): %v", err)
	}

	aliceToken, aliceHash, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken(alice): %v", err)
	}
	bobToken, bobHash, err := GenerateToken()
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
		RangeID: "alice-range", Name: "alice-range", Status: "running", OwnerID: alice.ID,
	}); err != nil {
		t.Fatalf("SaveRange(alice): %v", err)
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "bob-range", Name: "bob-range", Status: "running", OwnerID: bob.ID,
	}); err != nil {
		t.Fatalf("SaveRange(bob): %v", err)
	}

	srv, err := NewServer(store, Config{ListenAddr: "127.0.0.1:0", AuthRequired: true})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	wsURL := "ws://" + srv.Addr() + "/ws/events"
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()

	aliceConn, _, err := websocket.Dial(dialCtx, wsURL+"?token="+aliceToken, nil)
	if err != nil {
		t.Fatalf("Dial(alice): %v", err)
	}
	defer func() { _ = aliceConn.CloseNow() }()

	bobConn, _, err := websocket.Dial(dialCtx, wsURL+"?token="+bobToken, nil)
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

	store.getRangeCalls.Store(0)
	const perRange = 20
	for i := 0; i < perRange; i++ {
		srv.Hub().Publish(EventFrame{
			Type:    EventTaskLog,
			RangeID: "alice-range",
			Payload: map[string]any{"chunk": "alice-log"},
		})
		srv.Hub().Publish(EventFrame{
			Type:    EventTaskLog,
			RangeID: "bob-range",
			Payload: map[string]any{"chunk": "bob-log"},
		})
	}

	for name, tc := range map[string]struct {
		conn      *websocket.Conn
		wantRange string
		wantChunk string
	}{
		"alice": {conn: aliceConn, wantRange: "alice-range", wantChunk: "alice-log"},
		"bob":   {conn: bobConn, wantRange: "bob-range", wantChunk: "bob-log"},
	} {
		for i := 0; i < perRange; i++ {
			var frame EventFrame
			readCtx, readCancel := context.WithTimeout(ctx, 3*time.Second)
			err := wsjson.Read(readCtx, tc.conn, &frame)
			readCancel()
			if err != nil {
				t.Fatalf("%s frame %d read: %v", name, i, err)
			}
			if frame.RangeID != tc.wantRange || frame.Payload["chunk"] != tc.wantChunk {
				t.Fatalf("%s received leaked/unexpected frame: %+v", name, frame)
			}
		}
	}

	if calls := store.getRangeCalls.Load(); calls > 2 {
		t.Fatalf("expected range ownership lookups to be cached (<=2 GetRange calls), got %d", calls)
	}

	// Verify cache expiry refreshes ownership changes.
	srv.setRangeAccessCacheTTL(10 * time.Millisecond)
	srv.Hub().Publish(EventFrame{
		Type:    EventTaskLog,
		RangeID: "alice-range",
		Payload: map[string]any{"chunk": "before-transfer"},
	})
	var f EventFrame
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	err = wsjson.Read(readCtx, aliceConn, &f)
	readCancel()
	if err != nil || f.RangeID != "alice-range" {
		t.Fatalf("expected alice frame before transfer, got frame=%+v err=%v", f, err)
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "alice-range", Name: "alice-range", Status: "running", OwnerID: bob.ID,
	}); err != nil {
		t.Fatalf("SaveRange(transfer): %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	srv.Hub().Publish(EventFrame{
		Type:    EventTaskLog,
		RangeID: "alice-range",
		Payload: map[string]any{"chunk": "after-transfer"},
	})
	readCtx, readCancel = context.WithTimeout(ctx, 2*time.Second)
	err = wsjson.Read(readCtx, bobConn, &f)
	readCancel()
	if err != nil || f.RangeID != "alice-range" || f.Payload["chunk"] != "after-transfer" {
		t.Fatalf("expected bob to receive transferred range frame, got frame=%+v err=%v", f, err)
	}
}

func TestCheckHubRangeAccessUnownedAndInvalidate(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	alice := &domain.UserRecord{Username: "alice", Role: domain.RoleViewer}
	bob := &domain.UserRecord{Username: "bob", Role: domain.RoleViewer}
	if err := store.UpsertUser(ctx, alice); err != nil {
		t.Fatalf("UpsertUser(alice): %v", err)
	}
	if err := store.UpsertUser(ctx, bob); err != nil {
		t.Fatalf("UpsertUser(bob): %v", err)
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "unowned-range", Name: "unowned-range", Status: "running", OwnerID: "",
	}); err != nil {
		t.Fatalf("SaveRange(unowned): %v", err)
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "owned-range", Name: "owned-range", Status: "running", OwnerID: alice.ID,
	}); err != nil {
		t.Fatalf("SaveRange(owned): %v", err)
	}

	srv, err := NewServer(store, Config{ListenAddr: "127.0.0.1:0", AuthRequired: true})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	// Unowned range must deny a non-admin even if user.ID is empty (miss and cache hit).
	emptyIDViewer := &domain.UserRecord{ID: "", Username: "anon", Role: domain.RoleViewer}
	if srv.checkHubRangeAccess(ctx, emptyIDViewer, "unowned-range") {
		t.Fatalf("expected unowned range to deny empty-ID viewer on cache miss")
	}
	if srv.checkHubRangeAccess(ctx, emptyIDViewer, "unowned-range") {
		t.Fatalf("expected unowned range to deny empty-ID viewer on cache hit")
	}

	// Populate cache for owned-range, transfer in store, then invalidate explicitly without waiting for TTL.
	if !srv.checkHubRangeAccess(ctx, alice, "owned-range") {
		t.Fatalf("expected alice to access owned-range")
	}
	if srv.checkHubRangeAccess(ctx, bob, "owned-range") {
		t.Fatalf("expected bob denied on alice's owned-range")
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "owned-range", Name: "owned-range", Status: "running", OwnerID: bob.ID,
	}); err != nil {
		t.Fatalf("SaveRange(transfer): %v", err)
	}
	// Still cached as alice until invalidated.
	if !srv.checkHubRangeAccess(ctx, alice, "owned-range") {
		t.Fatalf("expected cached alice ownership before invalidation")
	}

	srv.invalidateRangeAccessCache("owned-range")
	if srv.checkHubRangeAccess(ctx, alice, "owned-range") {
		t.Fatalf("expected alice denied immediately after cache invalidation")
	}
	if !srv.checkHubRangeAccess(ctx, bob, "owned-range") {
		t.Fatalf("expected bob allowed immediately after cache invalidation")
	}

	// Verify cache cap prunes expired entries and resets cleanly when saturated with live entries.
	now := time.Now()
	srv.rangeAccessMu.Lock()
	clear(srv.rangeAccessCache)
	for i := 0; i < maxRangeAccessCacheEntries; i++ {
		srv.rangeAccessCache[string(rune(i))] = cachedRangeOwner{
			ownerID:   alice.ID,
			exists:    true,
			expiresAt: now.Add(-time.Second),
		}
	}
	srv.setCachedRangeOwnerLocked(now, "fresh-after-expired", cachedRangeOwner{
		ownerID:   alice.ID,
		exists:    true,
		expiresAt: now.Add(time.Minute),
	})
	gotAfterPrune := len(srv.rangeAccessCache)
	for i := 0; i < maxRangeAccessCacheEntries; i++ {
		srv.setCachedRangeOwnerLocked(now, "live-"+string(rune(i)), cachedRangeOwner{
			ownerID:   alice.ID,
			exists:    true,
			expiresAt: now.Add(time.Minute),
		})
	}
	gotAfterCap := len(srv.rangeAccessCache)
	srv.rangeAccessMu.Unlock()

	if gotAfterPrune != 1 {
		t.Fatalf("expected expired entries pruned before insert, got len=%d", gotAfterPrune)
	}
	if gotAfterCap > maxRangeAccessCacheEntries {
		t.Fatalf("expected cache bounded to <=%d entries, got %d", maxRangeAccessCacheEntries, gotAfterCap)
	}
}
