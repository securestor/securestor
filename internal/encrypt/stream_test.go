package encrypt

import (
	"bytes"
	"io"
	"math/rand"
	"runtime"
	"strings"
	"testing"
)

func streamSvc() *EncryptionService { return NewEncryptionService(NewMockKMSClient()) }

func encryptAll(t *testing.T, s *EncryptionService, tenant string, plain []byte) ([]byte, *StreamEnvelope) {
	t.Helper()
	r, env, err := s.EncryptStreaming(tenant, bytes.NewReader(plain), "kek")
	if err != nil {
		t.Fatal(err)
	}
	ct, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return ct, env
}

func decryptAll(s *EncryptionService, env *StreamEnvelope, ct []byte) ([]byte, error) {
	d, err := s.DecryptStreaming(env, "kek", bytes.NewReader(ct), int64(len(ct)))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.NewSectionReader(d, 0, d.Size()+1))
}

func TestStreamRoundTripAtSegmentBoundaries(t *testing.T) {
	s := streamSvc()
	seg := StreamSegmentSize
	for _, n := range []int{0, 1, seg - 1, seg, seg + 1, 3 * seg, 3*seg + 17} {
		plain := make([]byte, n)
		rand.New(rand.NewSource(int64(n))).Read(plain)
		ct, env := encryptAll(t, s, "tenant-a", plain)
		if env.PlaintextSize != int64(n) || int64(len(ct)) != StreamCiphertextSize(int64(n), seg) {
			t.Fatalf("%d: size %d, ciphertext %d", n, env.PlaintextSize, len(ct))
		}
		if n > 16 && bytes.Contains(ct, plain[:16]) {
			t.Fatalf("%d: plaintext visible in ciphertext", n)
		}
		got, err := decryptAll(s, env, ct)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
}

func TestStreamRandomAccess(t *testing.T) {
	s := streamSvc()
	plain := make([]byte, 5*StreamSegmentSize+123)
	rand.New(rand.NewSource(1)).Read(plain)
	ct, env := encryptAll(t, s, "t", plain)
	d, err := s.DecryptStreaming(env, "kek", bytes.NewReader(ct), int64(len(ct)))
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 200; i++ {
		off := r.Int63n(int64(len(plain)))
		buf := make([]byte, r.Intn(3*StreamSegmentSize)+1)
		n, _ := d.ReadAt(buf, off)
		want := plain[off:min(off+int64(len(buf)), int64(len(plain)))]
		if n != len(want) || !bytes.Equal(buf[:n], want) {
			t.Fatalf("ReadAt(%d, %d) wrong", len(buf), off)
		}
	}
}

func TestStreamDetectsTampering(t *testing.T) {
	s := streamSvc()
	seg := StreamSegmentSize
	plain := bytes.Repeat([]byte("securestor"), seg) // ~10 segments
	ct, env := encryptAll(t, s, "tenant-a", plain)
	sealed := seg + streamTagSize

	fails := func(name string, env *StreamEnvelope, ct []byte) {
		t.Helper()
		if _, err := decryptAll(s, env, ct); err == nil {
			t.Errorf("%s: not detected", name)
		}
	}

	flipped := append([]byte(nil), ct...)
	flipped[3*sealed+100] ^= 1
	fails("bit flip", env, flipped)

	swapped := append([]byte(nil), ct...)
	copy(swapped[sealed:2*sealed], ct[2*sealed:3*sealed])
	copy(swapped[2*sealed:3*sealed], ct[sealed:2*sealed])
	fails("segments swapped", env, swapped)

	// Truncated at a segment boundary, with the envelope size forged to match
	cut := ct[:4*sealed]
	forged := *env
	forged.PlaintextSize = int64(4 * seg)
	fails("truncated stream", &forged, cut)
	fails("truncated stream, real envelope", env, cut)

	other := *env
	other.TenantID = "tenant-b"
	fails("other tenant", &other, ct)

	// Two artifacts never share a key or nonce: a segment from one does not open in the other
	ct2, _ := encryptAll(t, s, "tenant-a", plain)
	mixed := append(append([]byte(nil), ct[:sealed]...), ct2[sealed:]...)
	fails("segment from another artifact", env, mixed)
}

func TestStreamEncryptionMemoryIsBounded(t *testing.T) {
	s := streamSvc()
	const size = 64 << 20
	src := io.LimitReader(rand.New(rand.NewSource(3)), size)
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	r, env, err := s.EncryptStreaming("t", src, "kek")
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, r)
	runtime.ReadMemStats(&b)
	if err != nil || env.PlaintextSize != size || n != StreamCiphertextSize(size, StreamSegmentSize) {
		t.Fatalf("n=%d size=%d err=%v", n, env.PlaintextSize, err)
	}
	if alloc := b.TotalAlloc - a.TotalAlloc; alloc > 4<<20 {
		t.Fatalf("encrypting 64 MiB allocated %d MiB", alloc>>20)
	}
}

func TestStreamRejectsBadParameters(t *testing.T) {
	s := streamSvc()
	ct, env := encryptAll(t, s, "t", []byte("hello"))
	for name, mut := range map[string]func(e *StreamEnvelope){
		"algorithm":   func(e *StreamEnvelope) { e.Algorithm = "AES-256-CTR" },
		"segment":     func(e *StreamEnvelope) { e.SegmentSize = 0 },
		"prefix":      func(e *StreamEnvelope) { e.NoncePrefix = e.NoncePrefix[:3] },
		"no tenant":   func(e *StreamEnvelope) { e.TenantID = "" },
		"wrong size":  func(e *StreamEnvelope) { e.PlaintextSize = 4 },
		"wrapped dek": func(e *StreamEnvelope) { e.EncryptedDEK = []byte("garbage") },
	} {
		e := *env
		mut(&e)
		if _, err := s.DecryptStreaming(&e, "kek", bytes.NewReader(ct), int64(len(ct))); err == nil {
			if _, err := decryptAll(s, &e, ct); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
	if _, err := s.DecryptStreaming(env, "kek", bytes.NewReader(ct[:5]), 5); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("short ciphertext: %v", err)
	}
}
