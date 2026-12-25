// Package schedule runs checks at jittered intervals.
package schedule

import (
	"context"
	"math/rand/v2"
	"time"
)

const (
	maxInitialDelay = 30 * time.Second
	jitter          = 0.1
)

// Every calls fn until ctx ends. The first call is spread over the interval so that pods
// started together do not probe together, but capped so slow checks report soon after start.
func Every(ctx context.Context, interval time.Duration, fn func(context.Context)) {
	delay := rand.N(min(interval, maxInitialDelay))
	for Sleep(ctx, delay) {
		start := time.Now()
		fn(ctx)
		delay = max(0, Jitter(interval)-time.Since(start))
	}
}

func Jitter(d time.Duration) time.Duration {
	spread := time.Duration(float64(d) * jitter)
	return d - spread + rand.N(2*spread+1)
}

// Sleep reports false if ctx ended first.
func Sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
