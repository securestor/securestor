package handlers

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/storage"
)

// What a check looks up by itself, such as the list of releases, follows the
// repository of the request, too: it stays out of the cache in the bucket.
func TestLookupsOfAConfinedRepositoryAreNotShared(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	h, _ := newSharedReplica(t, store, up, sharedTestConfig())
	confined, open := uuid.New(), uuid.New()
	h.SetZones(func(_ context.Context, _, id uuid.UUID) (scanner.Limits, error) {
		return scanner.Limits{Confined: id == confined}, nil
	})
	look := func(repo uuid.UUID, file string) {
		t.Helper()
		ctx := withProxyOwner(context.Background(), proxyOwner{repo, h.zones.confined(context.Background(), uuid.New(), repo)})
		spec := &proxySpec{artifactType: "maven", artifactPath: file, remoteURL: up.srv.URL + "/" + file, maxBytes: 1 << 20, mutable: true}
		if b, err := h.metadata(ctx, spec); err != nil || len(b) == 0 {
			t.Fatalf("%s: %q, %v", file, b, err)
		}
	}
	look(confined, "lib.jar")
	look(open, "other.jar")
	waitPublished(t, h, "maven:other.jar") // uploads go one after the other
	if _, err := store.Size(context.Background(), h.shared.refKey(h.shared.generation(), "maven:lib.jar")); err == nil {
		t.Error("the lookup for a confined repository is in the shared cache")
	}
}
