package dns

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
)

var records = map[string][]string{
	"good.":     {"good. 60 IN A 192.0.2.1"},
	"poisoned.": {"poisoned. 60 IN A 10.10.35.36"},
	"mixed.":    {"mixed. 60 IN A 192.0.2.1", "mixed. 60 IN A 198.51.100.1"},
	"empty.":    nil,
}

func startServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{PacketConn: conn, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
		resp := new(mdns.Msg).SetReply(req)
		name := req.Question[0].Name
		answers, known := records[name]
		switch {
		case name == "broken.":
			resp.Rcode = mdns.RcodeServerFailure
		case !known:
			resp.Rcode = mdns.RcodeNameError
		}
		for _, a := range answers {
			rr, _ := mdns.NewRR(a)
			resp.Answer = append(resp.Answer, rr)
		}
		_ = w.WriteMsg(resp)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return conn.LocalAddr().String()
}

func TestRun(t *testing.T) {
	server := startServer(t)
	expect := []config.Range{{Prefix: netip.MustParsePrefix("192.0.2.0/24")}}
	tests := map[string]struct {
		query                  config.Query
		up, answerOK, poisoned float64
	}{
		"good":              {config.Query{Name: "good."}, 1, 1, 0},
		"poisoned":          {config.Query{Name: "poisoned."}, 1, 0, 1},
		"poisoning ignored": {config.Query{Name: "poisoned.", CheckPoisoning: new(false)}, 1, 1, 0},
		"expected":          {config.Query{Name: "good.", Expect: expect}, 1, 1, 0},
		"one unexpected":    {config.Query{Name: "mixed.", Expect: expect}, 1, 0, 0},
		"no records":        {config.Query{Name: "empty."}, 1, 0, 0},
		"no such name":      {config.Query{Name: "missing."}, 1, 0, 0},
		"servfail":          {config.Query{Name: "broken."}, 0, 0, 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if tt.query.CheckPoisoning == nil {
				tt.query.CheckPoisoning = new(true)
			}
			tt.query.Types, tt.query.RunIn = []string{"auto"}, "both"
			m := metrics.New("a", "node")
			p := New(config.DNS{
				Timeout:       time.Second,
				PoisonedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.10.34.0/23")},
				Resolvers:     map[string]config.Resolver{"r": {Address: server, Protocol: "udp", RunIn: "both"}},
				Queries:       map[string]config.Query{"q": tt.query},
			}, config.ModeNode, config.IPv4, m)
			p.run(t.Context(), p.checks[0])

			labels := []string{"r", "q", "A"}
			for metric, got := range map[string][2]float64{
				"up":        {testutil.ToFloat64(m.DNSUp.WithLabelValues(labels...)), tt.up},
				"answer_ok": {testutil.ToFloat64(m.DNSAnswerOK.WithLabelValues(labels...)), tt.answerOK},
				"poisoned":  {testutil.ToFloat64(m.DNSPoisoned.WithLabelValues(labels...)), tt.poisoned},
				"total":     {testutil.ToFloat64(m.DNSPoisonedTotal.WithLabelValues(append(labels, "10.10.34.0/23")...)), tt.poisoned},
			} {
				if got[0] != got[1] {
					t.Errorf("%s = %v, want %v", metric, got[0], got[1])
				}
			}
		})
	}
}

func TestNewSelectsChecks(t *testing.T) {
	cfg := config.DNS{
		Resolvers: map[string]config.Resolver{"cluster": {RunIn: "both"}, "external": {RunIn: "node"}},
		Queries: map[string]config.Query{
			"all":  {Types: []string{"auto", "AAAA"}, RunIn: "both"},
			"only": {Types: []string{"A"}, RunIn: "both", Resolvers: []string{"cluster"}},
		},
	}
	if n := len(New(cfg, config.ModePod, config.IPv6, nil).checks); n != 2 {
		t.Errorf("pod mode has %d checks, want 2", n)
	}
	if n := len(New(cfg, config.ModeNode, config.IPv4, nil).checks); n != 5 {
		t.Errorf("node mode has %d checks, want 5", n)
	}
}

func TestServers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 10.96.0.10\nnameserver fd00::a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := serversFrom("", path)
	if want := []string{"10.96.0.10:53", "[fd00::a]:53"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("servers = %v, %v, want %v", got, err, want)
	}
}
