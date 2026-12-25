package mesh

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

func probeTCP(ctx context.Context, _ *link, target netip.AddrPort) (time.Duration, error) {
	start := time.Now()
	conn, err := dial(ctx, "tcp", target)
	if err != nil {
		return 0, err
	}
	conn.Close()
	return time.Since(start), nil
}

func probeHTTP(ctx context.Context, _ *link, target netip.AddrPort) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target.String()+"/ping", nil)
	if err != nil {
		return 0, err
	}
	// A reused connection would hide failures to open new ones.
	transport := &http.Transport{DisableKeepAlives: true}
	start := time.Now()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("unexpected status %s", resp.Status)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return time.Since(start), err
}
