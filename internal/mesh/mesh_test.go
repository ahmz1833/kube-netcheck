package mesh

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/discovery"
	"github.com/ahmz1833/kube-netcheck/internal/echo"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
)

var loopback = netip.MustParseAddr("127.0.0.1")

type fakePeers struct {
	peers   map[string]discovery.Peer
	changed chan struct{}
}

func (f *fakePeers) Peers() map[string]discovery.Peer { return f.peers }
func (f *fakePeers) Changed() <-chan struct{}         { return f.changed }

func startPeer(t *testing.T) uint16 {
	t.Helper()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(http.ResponseWriter, *http.Request) {})
	go http.Serve(tcp, mux)
	go echo.Serve(t.Context(), udp)
	t.Cleanup(func() { tcp.Close() })
	return uint16(port)
}

func testConfig() config.Mesh {
	return config.Mesh{
		Interval: time.Second, Timeout: 500 * time.Millisecond,
		Protocols: []string{"udp", "tcp", "http"},
		UDP:       config.UDP{BurstCount: 5, BurstSpacing: time.Millisecond, PayloadSize: 64},
		MTU:       config.MTU{Protocol: "udp", PayloadSizes: []config.PayloadSize{0, 1392}},
	}
}

func newMesh(cfg config.Mesh, port uint16, peers PeerSource) (*Mesh, *metrics.Metrics) {
	m := metrics.New("a", "node")
	return New(cfg, []config.Family{config.IPv4}, "a", port, peers, m, nil), m
}

func liveLink() *link { return &link{pair: pair{"b", config.IPv4}, addr: loopback, present: true} }

func TestProbeAll(t *testing.T) {
	mesh, m := newMesh(testConfig(), startPeer(t), nil)
	mesh.probeAll(t.Context(), liveLink())
	for _, protocol := range []string{"udp", "tcp", "http"} {
		if up := testutil.ToFloat64(m.PeerUp.WithLabelValues("b", "ipv4", protocol)); up != 1 {
			t.Errorf("%s up = %v", protocol, up)
		}
	}
	if sent := testutil.ToFloat64(m.PacketsSent.WithLabelValues("b", "ipv4")); sent != 5 {
		t.Errorf("sent = %v, want 5", sent)
	}
	if lost := testutil.ToFloat64(m.PacketsLost.WithLabelValues("b", "ipv4")); lost != 0 {
		t.Errorf("lost = %v, want 0", lost)
	}
}

func TestProbeAllDeadPeer(t *testing.T) {
	mesh, m := newMesh(testConfig(), 1, nil)
	mesh.probeAll(t.Context(), liveLink())
	for _, protocol := range []string{"udp", "tcp", "http"} {
		if up := testutil.ToFloat64(m.PeerUp.WithLabelValues("b", "ipv4", protocol)); up != 0 {
			t.Errorf("%s up = %v", protocol, up)
		}
	}
	if n := testutil.CollectAndCount(m.RTT); n != 0 {
		t.Errorf("%d RTT series left for a dead peer", n)
	}
	if lost := testutil.ToFloat64(m.PacketsLost.WithLabelValues("b", "ipv4")); lost != 5 {
		t.Errorf("lost = %v, want 5", lost)
	}
}

func TestProbeMTU(t *testing.T) {
	mesh, m := newMesh(testConfig(), startPeer(t), nil)
	mesh.probeMTU(t.Context(), liveLink())
	for _, size := range []string{"auto", "1392"} {
		if ok := testutil.ToFloat64(m.MTUOK.WithLabelValues("b", "ipv4", size)); ok != 1 {
			t.Errorf("size %s ok = %v", size, ok)
		}
	}
}

func TestDeadPeerIsNotABlackhole(t *testing.T) {
	mesh, m := newMesh(testConfig(), 1, nil)
	mesh.probeMTU(t.Context(), liveLink())
	if v := testutil.ToFloat64(m.MTUBlackhole.WithLabelValues("b", "ipv4", "auto")); v != 0 {
		t.Errorf("blackhole = %v for a dead peer", v)
	}
}

func TestICMP(t *testing.T) {
	conn, err := dialICMP(loopback)
	if err != nil {
		t.Skip("no ICMP permission:", err)
	}
	conn.Close()
	if _, err := probeICMP(t.Context(), nil, netip.AddrPortFrom(loopback, 0)); err != nil {
		t.Error(err)
	}
}

func TestSeriesOutliveARolloutButNotARemoval(t *testing.T) {
	peers := &fakePeers{
		peers:   map[string]discovery.Peer{"b": {Node: "b", Addrs: map[config.Family]netip.Addr{config.IPv4: loopback}}},
		changed: make(chan struct{}, 1),
	}
	mesh, m := newMesh(testConfig(), startPeer(t), peers)
	mesh.grace = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	series := func() int { return testutil.CollectAndCount(m.PeerFailures) }
	mesh.sync(ctx)
	peers.peers = nil
	mesh.sync(ctx)
	if series() == 0 {
		t.Fatal("series removed before the grace period")
	}
	time.Sleep(mesh.grace)
	mesh.sync(ctx)
	mesh.wg.Wait()
	if n := series(); n != 0 {
		t.Errorf("%d series left after removal", n)
	}
}

func TestSelectPeersIsStable(t *testing.T) {
	peers := map[string]discovery.Peer{}
	for i := range 50 {
		name := fmt.Sprintf("n%d", i)
		peers[name] = discovery.Peer{Node: name}
	}
	before := selectPeers("a", peers, 10)
	if len(before) != 10 {
		t.Fatalf("selected %d", len(before))
	}
	delete(peers, before[0].Node)
	kept := map[string]bool{}
	for _, p := range selectPeers("a", peers, 10) {
		kept[p.Node] = true
	}
	for _, p := range before[1:] {
		if !kept[p.Node] {
			t.Errorf("%s was dropped although it is still a peer", p.Node)
		}
	}
}

func TestJitter(t *testing.T) {
	if got := jitter([]time.Duration{10, 14, 12}); got != 3 {
		t.Errorf("jitter = %v, want 3", got)
	}
}
