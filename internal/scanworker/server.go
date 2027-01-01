package scanworker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/leaked"
	"github.com/securestor/securestor/internal/scanner"
)

var (
	errUnknownWorker = errors.New("unknown worker: say hello first")
	workerIDPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)
)

// Handler serves the worker protocol.
func (b *Board) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /worker/v1/hello", b.workerOnly(b.serveHello))
	mux.HandleFunc("POST /worker/v1/claim", b.workerOnly(b.serveClaim))
	mux.HandleFunc("GET /worker/v1/jobs/{id}/files/{n}", b.serveFile)
	mux.HandleFunc("POST /worker/v1/jobs/{id}/renew", b.serveRenew)
	mux.HandleFunc("POST /worker/v1/jobs/{id}/result", b.serveResult)
	mux.HandleFunc("POST /worker/v1/jobs/{id}/release", b.serveRelease)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

func bearer(r *http.Request) string {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token
}

// workerOnly checks the token. trusted: it is one of a worker inside the
// storage zones.
func (b *Board) workerOnly(next func(w http.ResponseWriter, r *http.Request, trusted bool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(bearer(r)))
		ok, trusted := 0, 0
		for i := range b.tokens {
			ok |= subtle.ConstantTimeCompare(sum[:], b.tokens[i][:])
		}
		for i := range b.trusted {
			trusted |= subtle.ConstantTimeCompare(sum[:], b.trusted[i][:])
		}
		if ok|trusted != 1 {
			slog.Warn("scan worker refused: wrong token", "component", "scan-worker", "remote", r.RemoteAddr)
			http.Error(w, "wrong scan worker token", http.StatusUnauthorized)
			return
		}
		next(w, r, trusted == 1)
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Minute))
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		http.Error(w, "cannot read the request: "+err.Error(), http.StatusBadRequest)
		return false
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	return true
}

func (b *Board) serveHello(w http.ResponseWriter, r *http.Request, trusted bool) {
	var h Hello
	if !readJSON(w, r, maxHelloBytes, &h) {
		return
	}
	if h.Protocol != Protocol {
		http.Error(w, fmt.Sprintf("the worker speaks protocol %d and the server %d: use the same SecureStor version for both", h.Protocol, Protocol), http.StatusUpgradeRequired)
		return
	}
	if !workerIDPattern.MatchString(h.WorkerID) || h.Status == nil || h.Slots < 1 {
		http.Error(w, "incomplete report", http.StatusBadRequest)
		return
	}
	b.hello(h, trusted)
	w.WriteHeader(http.StatusNoContent)
}

func (b *Board) serveClaim(w http.ResponseWriter, r *http.Request, trusted bool) {
	var req ClaimRequest
	if !readJSON(w, r, maxHelloBytes, &req) {
		return
	}
	offer, err := b.claim(r.Context(), req.WorkerID, trusted, time.Duration(req.WaitMS)*time.Millisecond)
	switch {
	case errors.Is(err, errUnknownWorker):
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil: // the worker left
	case offer == nil:
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(offer); err != nil {
			b.release(offer.ID, offer.Token)
		}
	}
}

const jobGone = "the job is no longer yours"

func (b *Board) serveFile(w http.ResponseWriter, r *http.Request) {
	j := b.jobFor(r.PathValue("id"), bearer(r))
	n, err := strconv.Atoi(r.PathValue("n"))
	if j == nil {
		http.Error(w, jobGone, http.StatusGone)
		return
	}
	if err != nil || n < 0 || n >= len(j.paths) {
		http.Error(w, "no such file", http.StatusNotFound)
		return
	}
	f, err := os.Open(j.paths[n])
	if err != nil {
		slog.Error("scan worker cannot get a file", "component", "scan-worker", "job", j.id, "error", err)
		http.Error(w, "the file cannot be read", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(j.files[n].Size, 10))
	_, _ = io.CopyN(w, f, j.files[n].Size) // a short file ends the connection, which the worker notices
}

func answer(w http.ResponseWriter, ok bool) {
	if !ok {
		http.Error(w, jobGone, http.StatusGone)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (b *Board) serveRenew(w http.ResponseWriter, r *http.Request) {
	answer(w, b.renew(r.PathValue("id"), bearer(r)))
}

func (b *Board) serveRelease(w http.ResponseWriter, r *http.Request) {
	answer(w, b.release(r.PathValue("id"), bearer(r)))
}

func (b *Board) serveResult(w http.ResponseWriter, r *http.Request) {
	id, token := r.PathValue("id"), bearer(r)
	if b.jobFor(id, token) == nil {
		http.Error(w, jobGone, http.StatusGone)
		return
	}
	var res scanner.JobResult
	if !readJSON(w, r, maxResultBytes, &res) {
		return
	}
	answer(w, b.finish(id, token, &res))
}

// Server is a board and the listener workers connect to.
type Server struct {
	*Board
	addr      string
	cert, key string
	http      *http.Server
}

// FromEnv returns the server for SCAN_EXECUTION=worker, or nil when scans run
// in this process ("embedded", the default).
func FromEnv() (*Server, error) {
	switch mode := strings.ToLower(strings.TrimSpace(os.Getenv("SCAN_EXECUTION"))); mode {
	case "", "embedded":
		return nil, nil
	case "worker":
	default:
		return nil, fmt.Errorf("SCAN_EXECUTION is %q; use embedded or worker", mode)
	}
	tokens, trusted, err := serverTokens()
	if err != nil {
		return nil, fmt.Errorf("SCAN_EXECUTION=worker: %w", err)
	}
	wait := defaultWait
	if v := strings.TrimSpace(os.Getenv("SCAN_WORKER_WAIT")); v != "" {
		if wait, err = time.ParseDuration(v); err != nil || wait <= 0 {
			return nil, fmt.Errorf("SCAN_WORKER_WAIT is %q; use a duration such as 10m", v)
		}
	}
	s := &Server{Board: NewBoard(tokens, wait), addr: strings.TrimSpace(os.Getenv("SCAN_WORKER_LISTEN")),
		cert: strings.TrimSpace(os.Getenv("SCAN_WORKER_TLS_CERT")), key: strings.TrimSpace(os.Getenv("SCAN_WORKER_TLS_KEY"))}
	s.Trust(trusted)
	if s.addr == "" {
		s.addr = ":8092"
	}
	if (s.cert == "") != (s.key == "") {
		return nil, errors.New("set both SCAN_WORKER_TLS_CERT and SCAN_WORKER_TLS_KEY, or neither")
	}
	return s, nil
}

// Start listens for workers.
func (s *Server) Start() error {
	l, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listen for scan workers: %w", err)
	}
	s.http = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 20 * time.Second, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if s.cert != "" {
		if err := leaked.CertificateFile(s.cert); err != nil {
			l.Close()
			return fmt.Errorf("SCAN_WORKER_TLS_CERT: %w", err)
		}
		cert, err := tls.LoadX509KeyPair(s.cert, s.key)
		if err != nil {
			l.Close()
			return fmt.Errorf("scan worker certificate: %w", err)
		}
		s.http.TLSConfig.Certificates = []tls.Certificate{cert}
		l = tls.NewListener(l, s.http.TLSConfig)
	}
	slog.Info("listening for scan workers", "component", "scan-worker", "address", l.Addr().String(), "tls", s.cert != "")
	go func() {
		if err := s.http.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("scan worker listener stopped", "component", "scan-worker", "error", err)
		}
	}()
	return nil
}

// Stop ends the listener. Call it after the scans have drained.
func (s *Server) Stop() {
	if s == nil || s.http == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if s.http.Shutdown(ctx) != nil {
		s.http.Close() // workers waiting for a job
	}
}
