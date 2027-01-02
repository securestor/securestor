package api

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/logger"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/storage"
)

// wirePlatformAdmin builds the platform administration handler on the parts
// of the running server it reports on.
func (s *Server) wirePlatformAdmin() {
	s.nodeID = s.zones.NodeID
	sources := handlers.PlatformSources{
		NodeID:      s.nodeID,
		Storage:     s.storageState,
		Zones:       s.zones,
		MasterKey:   strings.ToLower(s.config.EncryptionMode),
		BlobBackups: s.config.BackupEnabled && s.config.BackupIncludeBlobs,
		Jobs:        s.jobStates,
		RLS:         func(ctx context.Context) (*database.RLSStatus, error) { return database.GetRLSStatus(ctx, s.db) },
		MFAMinimum:  s.config.MFAMinimumPolicy,
	}
	if s.cacheService != nil || s.config.RedisURL != "" {
		sources.Cache = s.cacheState
	}
	if s.encryptedBackupService != nil {
		sources.Backups = s.encryptedBackupService.Health
	}
	if s.scanWorkers != nil {
		sources.ScanWorkers = s.scanWorkerStates
	}
	s.platformHandler = handlers.NewPlatformHandler(repository.NewPlatformRepository(s.db), s.licenseManager,
		s.auditLogService, s.auditChain, s.healthChecker, sources)
}

// cacheState asks Redis for its version.
func (s *Server) cacheState(ctx context.Context) (string, error) {
	if s.cacheService == nil || s.cacheService.GetRedisClient() == nil {
		return "", errors.New("Redis is configured but was not reachable when this server started")
	}
	info, err := s.cacheService.GetRedisClient().GetClient().Info(ctx, "server").Result()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "redis_version:"); ok {
			return v, nil
		}
	}
	return "", nil
}

// storageState describes where artifacts are stored and the space left.
func (s *Server) storageState(ctx context.Context) handlers.PlatformStorage {
	if s.blobStorage == nil {
		return handlers.PlatformStorage{Error: "not available"}
	}
	layout := s.blobStorage.Layout()
	if layout.ObjectStore != "" {
		st := handlers.PlatformStorage{Kind: "object_store", ObjectStore: layout.ObjectStore}
		// Listing fails when the bucket is missing; asking for one object does
		// not, because S3 and GCS answer "not found" to both.
		if err := s.blobStorage.ObjectStore().List(ctx, "securestor-health-check", func(string, int64) error { return nil }); err != nil {
			slog.ErrorContext(ctx, "object store check failed", "component", "platform", "error", err)
			st.Error = "not reachable"
		}
		return st
	}
	st := handlers.PlatformStorage{Kind: "disk", DataShards: layout.DataShards, ParityShards: layout.ParityShards,
		DiskFailuresTolerated: layout.DiskFailuresTolerated, SharedDevice: len(layout.SharedDevice) > 0}
	for _, path := range layout.Volumes {
		v := handlers.PlatformVolume{Path: path}
		total, free, err := storage.Space(path)
		if err != nil {
			slog.ErrorContext(ctx, "storage volume check failed", "component", "platform", "path", path, "error", err)
			v.Error = "cannot be read"
		}
		v.TotalBytes, v.FreeBytes = total, free
		st.Volumes = append(st.Volumes, v)
	}
	return st
}

// jobStates lists the singleton jobs and whether some server runs each.
func (s *Server) jobStates(ctx context.Context) ([]handlers.PlatformJob, error) {
	names := []string{}
	for name := range s.singletonJobs() {
		names = append(names, name)
	}
	slices.Sort(names)
	held, err := s.elector.Held(ctx, names)
	if err != nil {
		return nil, err
	}
	out := make([]handlers.PlatformJob, 0, len(names))
	for _, name := range names {
		out = append(out, handlers.PlatformJob{Name: name, Running: held[name], Here: s.elector.Leading(name)})
	}
	return out, nil
}

func (s *Server) scanWorkerStates() []handlers.PlatformScanWorker {
	out := []handlers.PlatformScanWorker{}
	for _, w := range s.scanWorkers.Workers() {
		out = append(out, handlers.PlatformScanWorker{ID: w.ID, Connected: w.Connected, Ready: w.Ready,
			Slots: w.Slots, Busy: w.Busy, Isolation: w.Isolation, Seen: w.Seen.UTC().Truncate(time.Second)})
	}
	return out
}

// runHeartbeat keeps this server on the list of running servers.
func (s *Server) runHeartbeat(ctx context.Context) {
	host, _ := os.Hostname()
	repository.NewPlatformRepository(s.db).RunHeartbeat(ctx,
		repository.PlatformNode{ID: s.nodeID, Hostname: host, Version: logger.BuildVersion()},
		func(err error) {
			slog.WarnContext(ctx, "server heartbeat failed", "component", "platform", "error", err)
		})
}
