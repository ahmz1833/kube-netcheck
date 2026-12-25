// Package mesh probes every other node.
package mesh

import (
	"cmp"
	"context"
	"errors"
	"hash/fnv"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ahmz1833/kube-netcheck/internal/bandwidth"
	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/discovery"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
	"github.com/ahmz1833/kube-netcheck/internal/netutil"
	"github.com/ahmz1833/kube-netcheck/internal/schedule"
)

// removalGrace bridges the gap between a pod and its replacement during a rollout.
const removalGrace = 5 * time.Minute

const (
	minBusyWait = 2 * time.Second
	maxBusyWait = 30 * time.Second
)

type PeerSource interface {
	Peers() map[string]discovery.Peer
	Changed() <-chan struct{}
}

type Mesh struct {
	cfg      config.Mesh
	families []config.Family
	self     string
	port     uint16
	peers    PeerSource
	metrics  *metrics.Metrics
	sender   *bandwidth.Sender // nil when bandwidth tests are off
	probes   []probe
	grace    time.Duration

	mu    sync.Mutex
	pairs map[pair]*link
	wg    sync.WaitGroup
}

type pair struct {
	node   string
	family config.Family
}

// link is the state of one directed pair.
type link struct {
	pair
	cancel context.CancelFunc

	mu      sync.Mutex
	addr    netip.Addr
	present bool
	missing time.Time
	routed  bool
}

type probe struct {
	protocol string
	run      func(context.Context, *link, netip.AddrPort) (time.Duration, error)
}

func New(cfg config.Mesh, families []config.Family, self string, port uint16, peers PeerSource, m *metrics.Metrics, sender *bandwidth.Sender) *Mesh {
	mesh := &Mesh{
		cfg: cfg, families: families, self: self, port: port, peers: peers,
		metrics: m, sender: sender, grace: removalGrace, pairs: map[pair]*link{},
	}
	available := map[string]probe{
		"udp":  {"udp", mesh.probeUDP},
		"tcp":  {"tcp", probeTCP},
		"http": {"http", probeHTTP},
		"icmp": {"icmp", probeICMP},
	}
	for _, name := range cfg.Protocols {
		mesh.probes = append(mesh.probes, available[name])
	}
	return mesh
}

// Run probes until ctx ends.
func (m *Mesh) Run(ctx context.Context) {
	defer m.wg.Wait()
	if m.sender != nil {
		m.wg.Go(func() { m.runBandwidth(ctx) })
	}
	sweep := time.NewTicker(m.grace / 5)
	defer sweep.Stop()
	for {
		m.sync(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.peers.Changed():
		case <-sweep.C:
		}
	}
}

func (m *Mesh) sync(ctx context.Context) {
	selected := selectPeers(m.self, m.peers.Peers(), m.cfg.MaxPeers)
	m.metrics.Peers.Set(float64(len(selected)))

	m.mu.Lock()
	defer m.mu.Unlock()

	wanted := map[pair]netip.Addr{}
	for _, p := range selected {
		for _, f := range m.families {
			if addr, ok := p.Addrs[f]; ok {
				wanted[pair{p.Node, f}] = addr
			}
		}
	}
	for key, addr := range wanted {
		if m.pairs[key] == nil {
			m.start(ctx, key)
		}
		m.pairs[key].set(addr)
	}
	for key, l := range m.pairs {
		if _, ok := wanted[key]; !ok && l.gone(m.grace) {
			l.cancel()
			delete(m.pairs, key)
		}
	}
}

func (m *Mesh) start(ctx context.Context, key pair) {
	ctx, cancel := context.WithCancel(ctx)
	l := &link{pair: key, cancel: cancel}
	m.pairs[key] = l
	m.initCounters(key)

	var loops sync.WaitGroup
	loops.Go(func() {
		schedule.Every(ctx, m.cfg.Interval, func(ctx context.Context) { m.probeAll(ctx, l) })
	})
	if m.cfg.MTU.Enabled {
		loops.Go(func() {
			schedule.Every(ctx, m.cfg.MTU.Interval, func(ctx context.Context) { m.probeMTU(ctx, l) })
		})
	}
	m.wg.Go(func() {
		loops.Wait()
		// A pair that came back already has a new link writing the same series.
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.pairs[key] == nil {
			m.metrics.DeletePair(key.node, string(key.family))
		}
	})
}

// initCounters exports zeros so that increase() sees the first failure.
func (m *Mesh) initCounters(p pair) {
	for _, probe := range m.probes {
		m.metrics.PeerFailures.WithLabelValues(p.node, string(p.family), probe.protocol)
		if probe.protocol == "udp" {
			m.metrics.PacketsSent.WithLabelValues(p.node, string(p.family))
			m.metrics.PacketsLost.WithLabelValues(p.node, string(p.family))
		}
	}
}

func (m *Mesh) probeAll(parent context.Context, l *link) {
	addr, ok := l.target()
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(parent, m.probeBudget())
	defer cancel()

	var wg sync.WaitGroup
	for _, p := range m.probes {
		wg.Go(func() {
			rtt, err := p.run(ctx, l, netip.AddrPortFrom(addr, m.port))
			if parent.Err() == nil {
				m.record(l.pair, p.protocol, rtt, err)
			}
		})
	}
	wg.Wait()
}

// probeBudget leaves the timeout to the last packet of a burst.
func (m *Mesh) probeBudget() time.Duration {
	return m.cfg.Timeout + time.Duration(m.cfg.UDP.BurstCount)*m.cfg.UDP.BurstSpacing
}

func (m *Mesh) record(p pair, protocol string, rtt time.Duration, err error) {
	labels := []string{p.node, string(p.family), protocol}
	m.metrics.PeerUp.WithLabelValues(labels...).Set(metrics.Bool(err == nil))
	if err != nil {
		m.metrics.PeerFailures.WithLabelValues(labels...).Inc()
		m.metrics.RTT.DeleteLabelValues(labels...)
		slog.Debug("mesh probe failed", "target", p.node, "family", p.family, "protocol", protocol, "error", err)
		return
	}
	m.metrics.RTT.WithLabelValues(labels...).Set(rtt.Seconds())
}

func (m *Mesh) runBandwidth(ctx context.Context) {
	schedule.Every(ctx, m.cfg.Bandwidth.Interval, func(ctx context.Context) {
		// The limit makes a daily schedule pick up new peers even if an old one stays busy.
		ctx, cancel := context.WithTimeout(ctx, min(m.cfg.Bandwidth.Interval, time.Hour))
		defer cancel()
		queue := m.links()
		wait := minBusyWait
		for len(queue) > 0 {
			l := queue[0]
			queue = queue[1:]
			addr, ok := l.target()
			if !ok {
				continue
			}
			rate, err := m.sender.Measure(ctx, netip.AddrPortFrom(addr, m.port))
			switch {
			case errors.Is(err, bandwidth.ErrBusy):
				queue = append(queue, l)
				if !schedule.Sleep(ctx, schedule.Jitter(wait)) {
					slog.Warn("bandwidth tests skipped, peers stayed busy", "count", len(queue))
					return
				}
				wait = min(wait*5/4, maxBusyWait)
			case err != nil:
				slog.Warn("bandwidth test failed", "target", l.node, "family", l.family, "error", err)
			default:
				wait = minBusyWait
				m.metrics.Bandwidth.WithLabelValues(l.node, string(l.family)).Set(rate)
				m.metrics.BandwidthSuccess.WithLabelValues(l.node, string(l.family)).SetToCurrentTime()
			}
			if ctx.Err() != nil {
				return
			}
		}
	})
}

func (m *Mesh) links() []*link {
	m.mu.Lock()
	defer m.mu.Unlock()
	links := make([]*link, 0, len(m.pairs))
	for _, l := range m.pairs {
		links = append(links, l)
	}
	return links
}

func (l *link) set(addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addr, l.present, l.missing = addr, true, time.Time{}
}

// gone reports whether the peer has been absent for longer than grace.
func (l *link) gone(grace time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.present {
		l.present, l.missing = false, time.Now()
	}
	return time.Since(l.missing) >= grace
}

// target returns the address to probe. A family this node never had a route for is skipped;
// one that lost its route is probed so that it fails.
func (l *link) target() (netip.Addr, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.present {
		return netip.Addr{}, false
	}
	l.routed = l.routed || netutil.HasRoute(l.addr)
	return l.addr, l.routed
}

// selectPeers picks limit peers by rendezvous hashing, so that one node joining or leaving
// changes at most one choice and every node is covered by different sources.
func selectPeers(self string, peers map[string]discovery.Peer, limit int) []discovery.Peer {
	type scored struct {
		discovery.Peer
		score uint64
	}
	all := make([]scored, 0, len(peers))
	for _, p := range peers {
		h := fnv.New64a()
		h.Write([]byte(strconv.Quote(self) + strconv.Quote(p.Node)))
		all = append(all, scored{p, h.Sum64()})
	}
	slices.SortFunc(all, func(a, b scored) int {
		return cmp.Or(cmp.Compare(a.score, b.score), cmp.Compare(a.Node, b.Node))
	})
	if limit > 0 && limit < len(all) {
		all = all[:limit]
	}
	selected := make([]discovery.Peer, len(all))
	for i, s := range all {
		selected[i] = s.Peer
	}
	return selected
}

// closeOnDone unblocks reads when ctx ends. Call the result to detach.
func closeOnDone(ctx context.Context, conn net.Conn) func() bool {
	return context.AfterFunc(ctx, func() { conn.Close() })
}

func dial(ctx context.Context, network string, target netip.AddrPort) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, config.FamilyOf(target.Addr()).Network(network), target.String())
}
