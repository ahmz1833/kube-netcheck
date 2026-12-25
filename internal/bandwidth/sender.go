package bandwidth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

// ErrBusy means either node is in another test; retry later.
var ErrBusy = errors.New("busy with another test")

var zeros = make([]byte, 128<<10)

type Sender struct {
	cfg  config.Bandwidth
	gate *Gate
}

func NewSender(cfg config.Bandwidth, gate *Gate) *Sender { return &Sender{cfg: cfg, gate: gate} }

// Measure sends to addr and returns the bytes per second the peer received.
func (s *Sender) Measure(ctx context.Context, addr string) (float64, error) {
	if !s.gate.TryAcquire() {
		return 0, ErrBusy
	}
	defer s.gate.Release()

	ctx, cancel := context.WithTimeout(ctx, s.cfg.Duration+grace)
	defer cancel()
	transport := &http.Transport{DialContext: (&net.Dialer{}).DialContext, WriteBufferSize: len(zeros)}
	defer transport.CloseIdleConnections()
	t := &test{
		client: &http.Client{Transport: transport},
		url:    fmt.Sprintf("http://%s/bandwidth/%016x/", addr, rand.Uint64()),
	}

	if err := t.begin(ctx); err != nil {
		return 0, err
	}
	sendErr := t.send(ctx, s.cfg)
	rate, err := t.end(ctx)
	if sendErr != nil {
		return 0, sendErr
	}
	return rate, err
}

type test struct {
	client *http.Client
	url    string
}

func (t *test) begin(ctx context.Context) error {
	resp, err := t.post(ctx, "begin", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil
	case http.StatusConflict:
		return ErrBusy
	}
	return fmt.Errorf("begin: %s", resp.Status)
}

func (t *test) send(ctx context.Context, cfg config.Bandwidth) error {
	source := &source{deadline: time.Now().Add(cfg.Duration)}
	source.remaining.Store(int64(cfg.MaxBytes))
	g, ctx := errgroup.WithContext(ctx)
	for range cfg.Streams {
		g.Go(func() error {
			resp, err := t.post(ctx, "data", io.NopCloser(source))
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				return fmt.Errorf("data: %s", resp.Status)
			}
			return nil
		})
	}
	return g.Wait()
}

func (t *test) end(ctx context.Context) (float64, error) {
	resp, err := t.post(ctx, "end", nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("end: %s", resp.Status)
	}
	var r result
	err = json.NewDecoder(resp.Body).Decode(&r)
	return r.BytesPerSecond, err
}

func (t *test) post(ctx context.Context, step string, body io.Reader) (*http.Response, error) {
	if body == nil {
		body = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url+step, body)
	if err != nil {
		return nil, err
	}
	return t.client.Do(req)
}

// source yields zeros to all streams until the time or byte budget is spent.
type source struct {
	deadline  time.Time
	remaining atomic.Int64
}

func (s *source) Read(p []byte) (int, error) {
	if time.Now().After(s.deadline) {
		return 0, io.EOF
	}
	n := int64(min(len(p), len(zeros)))
	if left := s.remaining.Add(-n); left < 0 {
		return 0, io.EOF
	}
	return copy(p[:n], zeros), nil
}
