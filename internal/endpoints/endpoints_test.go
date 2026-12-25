package endpoints

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
)

func probe(t *testing.T, target config.Target) *metrics.Metrics {
	t.Helper()
	target.RunIn, target.Timeout = "both", 2*time.Second
	if target.TLSCheck == nil {
		target.TLSCheck = new(false)
	}
	m := metrics.New("a", "node")
	p := New(config.Endpoints{Targets: map[string]config.Target{"x": target}},
		[]config.Family{config.IPv4, config.IPv6}, config.ModeNode, m)
	p.run(t.Context(), p.targets[0])
	return m
}

func up(m *metrics.Metrics) float64 {
	return testutil.ToFloat64(m.EndpointUp.WithLabelValues("x", "ipv4"))
}

func TestEndpoints(t *testing.T) {
	handler := http.NewServeMux()
	handler.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "all healthy") })
	handler.HandleFunc("/teapot", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	handler.Handle("/moved", http.RedirectHandler("/ok", http.StatusFound))
	handler.HandleFunc("/host", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Host) })
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	t.Cleanup(plain.Close)
	t.Cleanup(secure.Close)
	address := strings.TrimPrefix(secure.URL, "https://")

	tests := map[string]struct {
		target config.Target
		want   float64
	}{
		"ok":                {config.Target{Type: "http", URL: plain.URL + "/ok"}, 1},
		"wrong status":      {config.Target{Type: "http", URL: plain.URL + "/teapot"}, 0},
		"expected status":   {config.Target{Type: "http", URL: plain.URL + "/teapot", ExpectedStatus: []int{418}}, 1},
		"body matches":      {config.Target{Type: "http", URL: plain.URL + "/ok", ExpectedBodyRegex: "healthy$"}, 1},
		"body differs":      {config.Target{Type: "http", URL: plain.URL + "/ok", ExpectedBodyRegex: "sick"}, 0},
		"redirect ignored":  {config.Target{Type: "http", URL: plain.URL + "/moved"}, 0},
		"redirect followed": {config.Target{Type: "http", URL: plain.URL + "/moved", FollowRedirects: true}, 1},
		"host header":       {config.Target{Type: "http", URL: plain.URL + "/host", Headers: map[string]string{"host": "app.test"}, ExpectedBodyRegex: "^app.test$"}, 1},
		"untrusted cert":    {config.Target{Type: "http", URL: secure.URL + "/ok", TLSCheck: new(true)}, 0},
		"cert unchecked":    {config.Target{Type: "http", URL: secure.URL + "/ok"}, 1},
		"tcp":               {config.Target{Type: "tcp", Address: address}, 1},
		"tcp untrusted":     {config.Target{Type: "tcp", Address: address, TLSCheck: new(true)}, 0},
		"tcp refused":       {config.Target{Type: "tcp", Address: "127.0.0.1:1"}, 0},
		"unresolvable":      {config.Target{Type: "tcp", Address: "does-not-exist.invalid:1"}, 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := up(probe(t, tt.target)); got != tt.want {
				t.Errorf("up = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHTTP2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Proto) }))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	if got := up(probe(t, config.Target{Type: "http", URL: srv.URL, ExpectedBodyRegex: "^HTTP/2"})); got != 1 {
		t.Error("HTTP/2 was not negotiated")
	}
}

func TestExpiryIsRecordedForUntrustedCertificates(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	m := probe(t, config.Target{Type: "http", URL: srv.URL, TLSCheck: new(true)})
	want := float64(srv.Certificate().NotAfter.Unix())
	if got := testutil.ToFloat64(m.EndpointTLSNotAfter.WithLabelValues("x", "ipv4")); got != want {
		t.Errorf("not after = %v, want %v", got, want)
	}
}
