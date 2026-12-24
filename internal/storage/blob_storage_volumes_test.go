package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func volumes(t *testing.T, n int) []string {
	t.Helper()
	root := t.TempDir()
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, filepath.Join(root, fmt.Sprintf("disk%d", i)))
	}
	return out
}

func randomBlob(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// Losing whole volumes: the blob survives exactly as many as the layout promises.
func TestShardsSurviveVolumeLoss(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ data, parity, vols, tolerated int }{
		{8, 4, 4, 1},  // 3 shards per volume, 4 parity
		{8, 4, 12, 4}, // one shard per volume
		{16, 8, 6, 2}, // 4 shards per volume, 8 parity
		{16, 8, 3, 1}, // 8 shards per volume
		{6, 3, 3, 1},
	} {
		t.Run(fmt.Sprintf("%d+%d on %d volumes", c.data, c.parity, c.vols), func(t *testing.T) {
			if got := DiskFailuresTolerated(c.data, c.parity, c.vols); got != c.tolerated {
				t.Fatalf("DiskFailuresTolerated = %d, want %d", got, c.tolerated)
			}
			vols := volumes(t, c.vols)
			bs, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: c.data, ParityShards: c.parity, ShardPaths: vols})
			if err != nil {
				t.Fatal(err)
			}
			blob := randomBlob(t, 100_003)
			if err := bs.UploadArtifact(ctx, "t", "r", "a", bytes.NewReader(blob), int64(len(blob))); err != nil {
				t.Fatal(err)
			}
			// Every volume holds part of the blob
			for _, v := range vols {
				if m, _ := filepath.Glob(filepath.Join(v, "t", "r", "a", "shard-*.ec")); len(m) == 0 {
					t.Fatalf("volume %s holds no shards", v)
				}
			}
			for lost := 1; lost <= c.tolerated; lost++ {
				if err := os.RemoveAll(vols[lost-1]); err != nil {
					t.Fatal(err)
				}
				got, err := bs.DownloadArtifact(ctx, "t", "r", "a")
				if err != nil || !bytes.Equal(got, blob) {
					t.Fatalf("unreadable after losing %d volume(s): %v", lost, err)
				}
			}
			os.RemoveAll(vols[c.tolerated])
			if _, err := bs.DownloadArtifact(ctx, "t", "r", "a"); err == nil {
				t.Fatalf("readable after losing %d volumes; tolerance is understated", c.tolerated+1)
			}
		})
	}
}

func TestMetadataSurvivesBaseVolumeLoss(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	bs, err := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2, ShardPaths: volumes(t, 3)})
	if err != nil {
		t.Fatal(err)
	}
	blob := randomBlob(t, 5000)
	if err := bs.UploadArtifact(ctx, "t", "r", "a", bytes.NewReader(blob), 5000); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(base, "t"))
	got, err := bs.DownloadArtifact(ctx, "t", "r", "a")
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("unreadable without the primary metadata: %v", err)
	}
	if _, err := bs.GetMetadata(ctx, "t", "r", "a"); err != nil {
		t.Fatal(err)
	}
}

func TestCorruptShardIsRebuilt(t *testing.T) {
	ctx := context.Background()
	vols := volumes(t, 3)
	bs, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 6, ParityShards: 3, ShardPaths: vols})
	if err != nil {
		t.Fatal(err)
	}
	blob := randomBlob(t, 9000)
	bs.UploadArtifact(ctx, "t", "r", "a", bytes.NewReader(blob), 9000)
	shard := onlyMatch(t, filepath.Join(vols[1], "t", "r", "a", "shard-1-*.ec"))
	raw, _ := os.ReadFile(shard)
	raw[0] ^= 0xff
	os.WriteFile(shard, raw, 0644)

	got, err := bs.DownloadArtifact(ctx, "t", "r", "a")
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("one corrupt shard made the blob unreadable: %v", err)
	}
	ok, bad, err := bs.VerifyIntegrity(ctx, "t", "r", "a")
	if err != nil || ok || len(bad) != 1 || bad[0] != 1 {
		t.Fatalf("VerifyIntegrity = %v %v %v", ok, bad, err)
	}
}

// Changing ERASURE_SHARD_PATHS (or shard counts) keeps existing blobs readable and deletable.
func TestReconfiguredVolumesKeepOldBlobs(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	oldVols, newVols := volumes(t, 3), volumes(t, 2)
	bs, _ := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2, ShardPaths: oldVols})
	blob := randomBlob(t, 4000)
	bs.UploadArtifact(ctx, "t", "r", "a", bytes.NewReader(blob), 4000)

	bs2, err := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 8, ParityShards: 4, ShardPaths: newVols})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bs2.DownloadArtifact(ctx, "t", "r", "a"); err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("old blob unreadable after reconfiguration: %v", err)
	}
	// Re-uploading moves it to the new volumes and clears the old shards
	bs2.UploadArtifact(ctx, "t", "r", "a", bytes.NewReader(blob), 4000)
	if m, _ := filepath.Glob(filepath.Join(oldVols[0], "t", "r", "a", "*")); len(m) != 0 {
		t.Fatalf("stale shards left on old volume: %v", m)
	}
	if err := bs2.DeleteArtifact(ctx, "t", "r", "a"); err != nil {
		t.Fatal(err)
	}
	for _, v := range append(newVols, base) {
		if _, err := os.Stat(filepath.Join(v, "t", "r", "a")); !os.IsNotExist(err) {
			t.Fatalf("delete left %s", v)
		}
	}
}

func TestSingleVolumeKeepsLegacyPaths(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	bs, _ := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2})
	bs.UploadArtifact(ctx, "t", "r", "a", bytes.NewReader([]byte("hello")), 5)
	if m, _ := filepath.Glob(filepath.Join(base, "t", "r", "a", "shard-5-*.ec")); len(m) != 1 {
		t.Fatalf("single-volume layout changed: %v", m)
	}
	if l := bs.Layout(); len(l.Volumes) != 1 || l.DiskFailuresTolerated != 0 {
		t.Fatalf("layout %+v", l)
	}
}

func TestLayoutValidationAndSharedDevices(t *testing.T) {
	for _, bad := range [][2]int{{0, 3}, {6, 0}, {-1, 2}, {200, 100}} {
		if ValidateErasureLayout(bad[0], bad[1]) == nil {
			t.Errorf("%d+%d accepted", bad[0], bad[1])
		}
	}
	if _, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 0, ParityShards: 3}); err == nil {
		t.Fatal("0 data shards accepted")
	}
	same := t.TempDir()
	if _, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 4, ParityShards: 2, ShardPaths: []string{same, same + "/"}}); err == nil {
		t.Fatal("duplicate shard path accepted")
	}

	// Several directories on one filesystem protect against nothing
	vols := volumes(t, 3)
	bs, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 6, ParityShards: 3, ShardPaths: vols})
	if err != nil {
		t.Fatal(err)
	}
	l := bs.Layout()
	if _, ok := deviceID(vols[0]); ok && (len(l.SharedDevice) != 2 || l.DiskFailuresTolerated != 0) {
		t.Fatalf("same-device paths not detected: %+v", l)
	}
	// Mixed: two paths on one device, one elsewhere (simulated)
	// 6+3 on three paths, two sharing a disk: that disk holds 6 shards > 3 parity
	if got := toleratedFailures(6, 3, 3, []int{0, 0, 2}); got != 0 {
		t.Fatalf("mixed domains tolerance %d, want 0", got)
	}
	// 4+4 on four paths, two sharing a disk: that disk holds 4 shards = 4 parity
	if got := toleratedFailures(4, 4, 4, []int{0, 0, 2, 3}); got != 1 {
		t.Fatalf("mixed domains tolerance %d, want 1", got)
	}
	if got := toleratedFailures(8, 4, 4, []int{0, 0, 2, 3}); got != 0 {
		t.Fatalf("8+4 with a doubled-up device tolerance %d, want 0", got)
	}
}

func onlyMatch(t *testing.T, pattern string) string {
	t.Helper()
	m, _ := filepath.Glob(pattern)
	if len(m) != 1 {
		t.Fatalf("%s matched %v", pattern, m)
	}
	return m[0]
}
