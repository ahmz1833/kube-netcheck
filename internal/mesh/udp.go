package mesh

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/ahmz1833/kube-netcheck/internal/echo"
	"github.com/ahmz1833/kube-netcheck/internal/schedule"
)

var errNoReply = errors.New("no reply")

// probeUDP sends a burst and returns the median round trip.
func (m *Mesh) probeUDP(ctx context.Context, l *link, target netip.AddrPort) (time.Duration, error) {
	rtts, sent, err := burst(ctx, target, m.cfg.UDP.BurstCount, m.cfg.UDP.PayloadSize, m.cfg.UDP.BurstSpacing, m.cfg.Timeout)
	if errors.Is(ctx.Err(), context.Canceled) {
		return 0, ctx.Err()
	}

	labels := []string{l.node, string(l.family)}
	m.metrics.PacketsSent.WithLabelValues(labels...).Add(float64(sent))
	m.metrics.PacketsLost.WithLabelValues(labels...).Add(float64(sent - len(rtts)))
	if len(rtts) < 2 {
		m.metrics.Jitter.DeleteLabelValues(labels...)
	} else {
		m.metrics.Jitter.WithLabelValues(labels...).Set(jitter(rtts).Seconds())
	}
	if len(rtts) == 0 {
		return 0, errors.Join(errNoReply, err)
	}
	return median(rtts), nil
}

// burst returns the round trips in sending order. Send errors such as "port unreachable"
// count as losses, because they report on an earlier packet.
func burst(ctx context.Context, target netip.AddrPort, count, size int, spacing, timeout time.Duration) ([]time.Duration, int, error) {
	conn, err := dial(ctx, "udp", target)
	if err != nil {
		return nil, count, err
	}
	defer conn.Close()
	defer closeOnDone(ctx, conn)()

	run := rand.Uint64()
	start := time.Now()
	sentAt := make([]time.Duration, count)
	_ = conn.SetReadDeadline(start.Add(time.Duration(count-1)*spacing + timeout))

	type arrival struct {
		seq uint32
		at  time.Duration
	}
	arrivals := make(chan arrival, count)
	go func() {
		defer close(arrivals)
		buf := make([]byte, max(size, echo.HeaderSize))
		seen := make([]bool, count)
		for received := 0; received < count; {
			n, err := conn.Read(buf)
			if isTimeoutOrClosed(err) {
				return
			}
			if err != nil {
				continue
			}
			seq, ok := echo.ParseReply(buf[:n], run)
			if ok && int(seq) < count && !seen[seq] {
				seen[seq] = true
				received++
				arrivals <- arrival{seq, time.Since(start)}
			}
		}
	}()

	var sendErr error
	packet := make([]byte, size)
	sent := 0
	for sent < count {
		if sent > 0 && !schedule.Sleep(ctx, spacing) {
			break
		}
		echo.Put(packet, echo.Request, uint32(sent), run)
		sentAt[sent] = time.Since(start)
		if _, err := conn.Write(packet); err != nil {
			sendErr = err
		}
		sent++
	}

	bySeq := make([]time.Duration, count)
	for a := range arrivals {
		bySeq[a.seq] = a.at
	}
	var rtts []time.Duration
	for seq, at := range bySeq {
		if at > 0 {
			rtts = append(rtts, at-sentAt[seq])
		}
	}
	return rtts, sent, sendErr
}

func median(d []time.Duration) time.Duration {
	sorted := slices.Sorted(slices.Values(d))
	return sorted[len(sorted)/2]
}

func jitter(d []time.Duration) time.Duration {
	var sum time.Duration
	for i := 1; i < len(d); i++ {
		sum += (d[i] - d[i-1]).Abs()
	}
	return sum / time.Duration(len(d)-1)
}
