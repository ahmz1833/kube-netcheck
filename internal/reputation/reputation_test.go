package reputation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
)

func TestReverse(t *testing.T) {
	for ip, want := range map[string]string{
		"192.0.2.1":   "1.2.0.192",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2",
	} {
		if got := reverse(netip.MustParseAddr(ip)); got != want {
			t.Errorf("reverse(%s) = %s, want %s", ip, got, want)
		}
	}
}

func TestInterpret(t *testing.T) {
	list := dnsbl{zone: config.DNSBLZone{Zone: "bl.test", Categories: map[string][]netip.Prefix{
		"policy": {netip.MustParsePrefix("127.0.0.10/31")},
	}}}
	tests := map[string]struct {
		rcode          int
		answer         string
		listed, policy bool
		fails          bool
	}{
		"clean":    {rcode: mdns.RcodeNameError},
		"abuse":    {answer: "127.0.0.2", listed: true},
		"policy":   {answer: "127.0.0.11", policy: true},
		"refused":  {answer: "127.255.255.254", fails: true},
		"poisoned": {answer: "10.10.34.36", fails: true},
		"servfail": {rcode: mdns.RcodeServerFailure, fails: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			resp := &mdns.Msg{MsgHdr: mdns.MsgHdr{Rcode: tt.rcode}}
			if tt.answer != "" {
				rr, _ := mdns.NewRR("x. 60 IN A " + tt.answer)
				resp.Answer = []mdns.RR{rr}
			}
			o, err := list.interpret(resp)
			if (err != nil) != tt.fails {
				t.Fatalf("err = %v, want failure %v", err, tt.fails)
			}
			if o.listed[defaultCategory] != tt.listed || o.listed["policy"] != tt.policy {
				t.Errorf("listed = %v", o.listed)
			}
		})
	}
}

func TestHTTPProvider(t *testing.T) {
	t.Setenv("API_KEY", "secret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Key") != "secret" || r.URL.Query().Get("ip") != "192.0.2.1" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"data":{"score":75}}`)
	}))
	defer srv.Close()
	api := httpAPI{config.HTTPProvider{
		URL: srv.URL + "?ip={ip}", HeadersFromEnv: map[string]string{"Key": "API_KEY"},
		ScorePath: "data.score", ListedAbove: 50,
	}, srv.Client()}
	o, err := api.check(t.Context(), netip.MustParseAddr("192.0.2.1"))
	if err != nil || *o.score != 75 || !o.listed[defaultCategory] {
		t.Errorf("outcome = %+v, err = %v", o, err)
	}
}

type fakeProvider struct {
	calls int
	err   error
}

func (*fakeProvider) supports(f config.Family) bool { return f == config.IPv4 }
func (f *fakeProvider) check(context.Context, netip.Addr) (outcome, error) {
	f.calls++
	return outcome{listed: map[string]bool{defaultCategory: true}}, f.err
}

func TestRunRechecksWhenTheIPChanges(t *testing.T) {
	ip := "192.0.2.1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, ip) }))
	defer srv.Close()

	m := metrics.New("a", "node")
	p := New(config.Reputation{
		CheckInterval: time.Hour, Timeout: time.Second,
		IPLookupURLs: map[config.Family][]string{config.IPv4: {"http://127.0.0.1:1", srv.URL}},
		ExpectedIPs:  map[string][]config.Range{"a": {{Prefix: netip.MustParsePrefix("192.0.2.1/32")}}},
	}, []config.Family{config.IPv4}, "a", m)
	fake := &fakeProvider{}
	p.sources = []source{{"fake", "fake", fake}}
	s := p.states[0]
	expected := func() float64 { return testutil.ToFloat64(m.EgressExpected.WithLabelValues("ipv4")) }
	success := func() float64 { return testutil.ToFloat64(m.ReputationSuccess.WithLabelValues("ipv4", "fake", "fake")) }

	p.run(t.Context(), s)
	p.run(t.Context(), s)
	if fake.calls != 1 || expected() != 1 || success() == 0 {
		t.Fatalf("calls = %d, expected = %v, success = %v", fake.calls, expected(), success())
	}

	ip, fake.err = "192.0.2.9", errors.New("down")
	p.run(t.Context(), s)
	if fake.calls != 2 || expected() != 0 {
		t.Errorf("after change: calls = %d, expected = %v", fake.calls, expected())
	}
	if n := testutil.CollectAndCount(m.ReputationListed); n != 0 || success() != 0 {
		t.Error("the old IP's reputation is still reported for the new one")
	}
	fake.err = nil
	p.run(t.Context(), s)
	if fake.calls != 3 || success() == 0 {
		t.Errorf("a failed check was not retried: calls = %d, success = %v", fake.calls, success())
	}
	if n := testutil.CollectAndCount(m.EgressIP); n != 1 {
		t.Errorf("%d egress IPs exported, want 1", n)
	}
}

func TestLookupRejectsPrivateAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "10.10.34.36") }))
	defer srv.Close()
	if ip, err := fetchIP(t.Context(), srv.Client(), srv.URL); err == nil {
		t.Errorf("accepted %s", ip)
	}
}
