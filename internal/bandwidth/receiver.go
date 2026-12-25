// Package bandwidth measures TCP throughput between two nodes.
package bandwidth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

const (
	warmup      = time.Second
	grace       = 10 * time.Second
	readBuffer  = 128 << 10
	minMeasured = 200 * time.Millisecond
)

// Receiver discards incoming data and reports how fast it arrived. It never sends data, so
// the endpoint cannot be used to make a node generate traffic.
type Receiver struct {
	cfg  config.Bandwidth
	gate *Gate

	mu      sync.Mutex
	current *session
}

func NewReceiver(cfg config.Bandwidth, gate *Gate) *Receiver { return &Receiver{cfg: cfg, gate: gate} }

func (r *Receiver) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /bandwidth/{id}/begin", r.begin)
	mux.HandleFunc("POST /bandwidth/{id}/data", r.data)
	mux.HandleFunc("POST /bandwidth/{id}/end", r.end)
}

func (r *Receiver) begin(w http.ResponseWriter, req *http.Request) {
	if !r.gate.TryAcquire() {
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	limit := r.cfg.Duration + grace
	s := &session{id: req.PathValue("id"), deadline: time.Now().Add(limit), remaining: int64(r.cfg.MaxBytes)}
	r.mu.Lock()
	r.current = s
	r.mu.Unlock()
	// A sender that dies must not block this node for good.
	time.AfterFunc(limit, func() { r.finish(s) })
	w.WriteHeader(http.StatusNoContent)
}

func (r *Receiver) data(w http.ResponseWriter, req *http.Request) {
	s := r.session(req)
	if s == nil {
		http.Error(w, "no such test", http.StatusNotFound)
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(s.deadline)
	buf := make([]byte, readBuffer)
	for {
		n, err := req.Body.Read(buf)
		if !s.add(n, time.Now()) {
			http.Error(w, "byte limit reached", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, io.EOF) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err != nil {
			return
		}
	}
}

type result struct {
	BytesPerSecond float64 `json:"bytesPerSecond"`
}

func (r *Receiver) end(w http.ResponseWriter, req *http.Request) {
	s := r.session(req)
	if s == nil || !r.finish(s) {
		http.Error(w, "no such test", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result{s.rate()})
}

func (r *Receiver) session(req *http.Request) *session {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil || r.current.id != req.PathValue("id") {
		return nil
	}
	return r.current
}

// finish releases the gate once, whether the sender ended the test or it timed out.
func (r *Receiver) finish(s *session) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != s {
		return false
	}
	r.current = nil
	r.gate.Release()
	return true
}

type session struct {
	id       string
	deadline time.Time

	mu          sync.Mutex
	remaining   int64
	first, last time.Time
	total       int64
	warm        int64
}

func (s *session) add(n int, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n == 0 {
		return true
	}
	if s.first.IsZero() {
		s.first = now
	}
	s.last = now
	s.total += int64(n)
	if now.Sub(s.first) < warmup {
		s.warm += int64(n)
	}
	s.remaining -= int64(n)
	return s.remaining >= 0
}

// rate skips TCP slow start, unless the byte limit ended the test before it was over.
func (s *session) rate() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	elapsed := s.last.Sub(s.first)
	if measured := elapsed - warmup; measured >= minMeasured {
		return float64(s.total-s.warm) / measured.Seconds()
	}
	if elapsed <= 0 {
		return 0
	}
	return float64(s.total) / elapsed.Seconds()
}
