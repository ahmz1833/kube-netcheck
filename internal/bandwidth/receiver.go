// Package bandwidth measures TCP throughput between two nodes.
package bandwidth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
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
	cfg     config.Bandwidth
	gate    *Gate
	allowed func(netip.Addr) bool

	mu      sync.Mutex
	current *session
}

// NewReceiver only serves senders that allowed accepts: anyone else could keep the gate busy.
func NewReceiver(cfg config.Bandwidth, gate *Gate, allowed func(netip.Addr) bool) *Receiver {
	return &Receiver{cfg: cfg, gate: gate, allowed: allowed}
}

func (r *Receiver) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /bandwidth/{id}/begin", r.guard(r.begin))
	mux.HandleFunc("POST /bandwidth/{id}/data", r.guard(r.data))
	mux.HandleFunc("POST /bandwidth/{id}/end", r.guard(r.end))
}

func (r *Receiver) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		from, err := netip.ParseAddrPort(req.RemoteAddr)
		if err != nil || !r.allowed(from.Addr().Unmap()) {
			http.Error(w, "not a peer", http.StatusForbidden)
			return
		}
		next(w, req)
	}
}

func (r *Receiver) begin(w http.ResponseWriter, req *http.Request) {
	if !r.gate.TryAcquire() {
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	limit := r.cfg.Duration + grace
	s := &session{
		id: req.PathValue("id"), remaining: int64(r.cfg.MaxBytes), streams: r.cfg.Streams,
	}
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
	conn := http.NewResponseController(w)
	leave, ok := s.join(func() { _ = conn.SetReadDeadline(time.Now()) })
	if !ok {
		http.Error(w, "too many streams", http.StatusTooManyRequests)
		return
	}
	defer leave()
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

// finish runs once, whether the sender ended the test or it timed out. The gate stays held
// until every stream has stopped, or the next test would share the link with leftovers.
func (r *Receiver) finish(s *session) bool {
	r.mu.Lock()
	if r.current != s {
		r.mu.Unlock()
		return false
	}
	r.current = nil
	r.mu.Unlock()

	s.stop()
	r.gate.Release()
	return true
}

type session struct {
	id     string
	active sync.WaitGroup

	mu          sync.Mutex
	streams     int
	stopped     bool
	aborts      map[*func()]struct{}
	remaining   int64
	first, last time.Time
	total       int64
	warm        int64
}

// join admits a stream until it calls leave; abort must unblock its reads.
func (s *session) join(abort func()) (leave func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || len(s.aborts) >= s.streams {
		return nil, false
	}
	if s.aborts == nil {
		s.aborts = map[*func()]struct{}{}
	}
	key := &abort
	s.aborts[key] = struct{}{}
	s.active.Add(1)
	return func() {
		s.mu.Lock()
		delete(s.aborts, key)
		s.mu.Unlock()
		s.active.Done()
	}, true
}

func (s *session) stop() {
	s.mu.Lock()
	s.stopped = true
	for abort := range s.aborts {
		(*abort)()
	}
	s.mu.Unlock()
	s.active.Wait()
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
