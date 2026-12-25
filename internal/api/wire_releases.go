package api

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/promotion"
)

// productReleases makes a stage's builds releases of their product.
func productReleases(store *products.Store) promotion.Publisher {
	return func(ctx context.Context, tenantID uuid.UUID, in promotion.StageContent) (string, error) {
		// A rollback does not undo a release: what was on the market stays on record,
		// with its support period. Somebody withdraws it, if that is what they mean.
		if in.Build == nil {
			return "", &promotion.PublishError{Skip: true, Reason: "No build is in the stage"}
		}
		detail, err := store.PublishBuild(ctx, tenantID, products.Build{ID: in.Build.ID, Project: in.Project, Number: in.Build.Number,
			Version: in.Build.Version, Promotion: in.Promotion, Artifacts: in.Artifacts})
		switch {
		case errors.Is(err, products.ErrNoProduct):
			return "", &promotion.PublishError{Skip: true, Reason: "This project is not part of a product yet"}
		case errors.Is(err, products.ErrInvalid):
			return "", &promotion.PublishError{Reason: strings.TrimPrefix(err.Error(), products.ErrInvalid.Error()+": ")}
		}
		return detail, err
	}
}

// deviceUpdates rolls a stage's builds out to the devices of its channel.
func deviceUpdates(svc *embedded.Service) promotion.Publisher {
	return func(ctx context.Context, tenantID uuid.UUID, in promotion.StageContent) (string, error) {
		detail, err := svc.SyncChannel(ctx, tenantID, embedded.ChannelContent{Project: in.Project, Channel: in.Channel, Promotion: in.Promotion,
			Artifacts: in.Artifacts, Withdrawn: in.Withdrawn, StartPercentage: in.StartPercentage})
		var refused *embedded.PolicyViolationError
		switch {
		case errors.Is(err, embedded.ErrNothingForDevices):
			return "", &promotion.PublishError{Skip: true, Reason: "The build has no firmware or OTA update file"}
		case errors.As(err, &refused), errors.Is(err, embedded.ErrInvalidInput):
			return "", &promotion.PublishError{Reason: err.Error()}
		}
		return detail, err
	}
}
