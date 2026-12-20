// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type authContextKey struct{}

var syntheticLocalAdmin = &domain.UserRecord{
	ID:       "local-admin",
	Username: "local",
	Role:     domain.RoleAdmin,
}

// HashToken computes the lowercase hex SHA-256 digest of a plaintext bearer token.
func HashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// GenerateToken creates a cryptographically random 256-bit bearer token and its SHA-256 digest.
func GenerateToken() (plaintext string, tokenHash string, err error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", fmt.Errorf("api: generate random token: %w", err)
	}
	plaintext = "mtr_" + hex.EncodeToString(buf)
	return plaintext, HashToken(plaintext), nil
}

// BootstrapAdmin idempotently ensures an initial admin user and SHA-256 hashed API token exist in StatePort.
func BootstrapAdmin(ctx context.Context, store ports.StatePort, username, plaintextToken string) (*domain.UserRecord, error) {
	if store == nil {
		return nil, fmt.Errorf("api: bootstrap admin requires non-nil StatePort")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	plaintextToken = strings.TrimSpace(plaintextToken)
	if plaintextToken == "" {
		return nil, fmt.Errorf("api: bootstrap admin token must not be empty")
	}

	user := &domain.UserRecord{
		Username: username,
		Role:     domain.RoleAdmin,
	}
	if err := store.UpsertUser(ctx, user); err != nil {
		return nil, fmt.Errorf("api: bootstrap admin user %q: %w", username, err)
	}

	tokHash := HashToken(plaintextToken)
	if existingUser, _, err := store.ValidateAPIToken(ctx, tokHash); err == nil && existingUser != nil {
		return existingUser, nil
	}

	rec := &domain.APITokenRecord{
		UserID:    user.ID,
		Label:     "bootstrap-admin",
		TokenHash: tokHash,
		Role:      domain.RoleAdmin,
	}
	if err := store.CreateAPIToken(ctx, rec); err != nil {
		return nil, fmt.Errorf("api: bootstrap admin token: %w", err)
	}
	return user, nil
}

func withAuthUser(ctx context.Context, user *domain.UserRecord) context.Context {
	return context.WithValue(ctx, authContextKey{}, user)
}

func authUserFromContext(ctx context.Context) (*domain.UserRecord, bool) {
	u, ok := ctx.Value(authContextKey{}).(*domain.UserRecord)
	return u, ok && u != nil
}

func roleRank(role domain.UserRole) int {
	switch role {
	case domain.RoleAdmin:
		return 3
	case domain.RoleOperator:
		return 2
	case domain.RoleViewer:
		return 1
	default:
		return 0
	}
}

func effectiveRole(userRole, tokenRole domain.UserRole) domain.UserRole {
	if roleRank(tokenRole) > 0 && roleRank(tokenRole) < roleRank(userRole) {
		return tokenRole
	}
	return userRole
}

func extractBearerToken(r *http.Request, allowQuery bool) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	if allowQuery {
		if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
			return q
		}
	}
	return ""
}

func (s *Server) authenticateRequest(r *http.Request, allowQueryToken bool) (*domain.UserRecord, int, error) {
	if !s.cfg.AuthRequired {
		u := *syntheticLocalAdmin
		return &u, http.StatusOK, nil
	}

	raw := extractBearerToken(r, allowQueryToken)
	if raw == "" {
		return nil, http.StatusUnauthorized, errors.New("missing bearer token")
	}

	user, tok, err := s.store.ValidateAPIToken(r.Context(), HashToken(raw))
	if err != nil {
		return nil, http.StatusUnauthorized, errors.New("invalid or expired bearer token")
	}

	effective := *user
	effective.Role = effectiveRole(user.Role, tok.Role)
	return &effective, http.StatusOK, nil
}

func (s *Server) requireRole(minRole domain.UserRole, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, status, err := s.authenticateRequest(r, false)
		if err != nil {
			writeJSONError(w, status, err.Error())
			return
		}
		if roleRank(user.Role) < roleRank(minRole) {
			writeJSONError(w, http.StatusForbidden, fmt.Sprintf("role %q requires at least %q", user.Role, minRole))
			return
		}
		next(w, r.WithContext(withAuthUser(r.Context(), user)))
	}
}

func (s *Server) authorizeRangeAccess(
	ctx context.Context,
	user *domain.UserRecord,
	rangeID string,
) (ports.RangeState, int, error) {
	rs, err := s.store.GetRange(ctx, rangeID)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return ports.RangeState{}, http.StatusNotFound, fmt.Errorf("range %q not found", rangeID)
		}
		return ports.RangeState{}, http.StatusInternalServerError, fmt.Errorf("load range %q: %w", rangeID, err)
	}
	if s.cfg.AuthRequired && user.Role != domain.RoleAdmin && rs.OwnerID != user.ID {
		return ports.RangeState{}, http.StatusForbidden, fmt.Errorf("access denied for range %q", rangeID)
	}
	return rs, http.StatusOK, nil
}
