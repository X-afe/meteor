// SPDX-License-Identifier: MPL-2.0

package ports

import (
	"context"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// SIEMNormalizer translates a vendor webhook payload into normalized AlertEvents.
type SIEMNormalizer interface {
	Normalize(payload []byte) ([]domain.AlertEvent, error)
}

// TelemetryPort ingests and streams normalized SIEM alerts into the correlation engine.
type TelemetryPort interface {
	StartListener(ctx context.Context, listenAddr string) error
	RegisterAdapter(provider string, adapter SIEMNormalizer) error
	Alerts() <-chan domain.AlertEvent
	SubscribeAlerts(ctx context.Context) (<-chan domain.AlertEvent, func())
}
