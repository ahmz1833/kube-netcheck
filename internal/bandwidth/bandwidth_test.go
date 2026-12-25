package bandwidth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

type node struct {
	gate   *Gate
	sender *Sender
	addr   string
}

func newNode(t *testing.T, cfg config.Bandwidth) node {
	gate := &Gate{}
	mux := http.NewServeMux()
	NewReceiver(cfg, gate).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return node{gate, NewSender(cfg, gate), strings.TrimPrefix(srv.URL, "http://")}
}

func TestMeasure(t *testing.T) {
	cfg := config.Bandwidth{Duration: 2 * time.Second, MaxBytes: 1 << 40, Streams: 4}
	a, b := newNode(t, cfg), newNode(t, cfg)

	start := time.Now()
	rate, err := a.sender.Measure(t.Context(), b.addr)
	if err != nil || rate < 1e6 {
		t.Fatalf("rate = %v, err = %v", rate, err)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("took %s, want about 2s", d)
	}
	if !a.gate.TryAcquire() || !b.gate.TryAcquire() {
		t.Error("a gate is still held after the test")
	}
}

func TestMaxBytesEndsTest(t *testing.T) {
	cfg := config.Bandwidth{Duration: 30 * time.Second, MaxBytes: 5_000_000, Streams: 3}
	a, b := newNode(t, cfg), newNode(t, cfg)
	if rate, err := a.sender.Measure(t.Context(), b.addr); err != nil || rate <= 0 {
		t.Fatalf("rate = %v, err = %v", rate, err)
	}
}

func TestTestsNeverShareANode(t *testing.T) {
	cfg := config.Bandwidth{Duration: 2 * time.Second, MaxBytes: 1 << 40, Streams: 1}
	a, b, c := newNode(t, cfg), newNode(t, cfg), newNode(t, cfg)

	done := make(chan error)
	go func() {
		_, err := a.sender.Measure(t.Context(), b.addr)
		done <- err
	}()
	time.Sleep(500 * time.Millisecond)

	for name, try := range map[string]struct{ from, to node }{
		"B to A": {b, a}, "A to C": {a, c}, "C to A": {c, a}, "B to C": {b, c}, "C to B": {c, b},
	} {
		if _, err := try.from.sender.Measure(t.Context(), try.to.addr); !errors.Is(err, ErrBusy) {
			t.Errorf("%s during A to B: err = %v, want ErrBusy", name, err)
		}
	}
	if err := <-done; err != nil {
		t.Errorf("A to B: %v", err)
	}
}

func TestRateSkipsWarmup(t *testing.T) {
	start := time.Now()
	s := &session{remaining: 1 << 40}
	s.add(10, start)
	s.add(1000, start.Add(1500*time.Millisecond))
	s.add(1000, start.Add(2*time.Second))
	if got := s.rate(); got != 2000 {
		t.Errorf("rate = %v, want 2000", got)
	}
}
