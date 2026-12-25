package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

const valid = `
mesh:
  enabled: true
  interval: 30s
  timeout: 3s
  protocols: [udp, tcp, http, icmp]
  udp: {burstCount: 10, burstSpacing: 20ms, payloadSize: 64}
  mtu: {enabled: true, interval: 60s, protocol: udp, payloadSizes: [auto, 1392]}
  bandwidth: {enabled: true, interval: 24h, duration: 5s, maxBytes: 250M, streams: 4}
dns:
  enabled: true
  interval: 30s
  timeout: 3s
  poisonedCidrs: [10.10.34.0/23]
  resolvers:
    cluster-default: {}
  queries:
    public: {name: example.com., expect: [192.0.2.1, 198.51.100.0/24]}
endpoints:
  enabled: true
  interval: 30s
  timeout: 5s
  targets:
    web: {type: http, url: "https://example.com"}
    db: {type: tcp, address: "db:5432"}
`

func TestLoadAppliesDefaults(t *testing.T) {
	c, err := load(t, valid)
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasFamily(IPv4) || !c.HasFamily(IPv6) {
		t.Error("both families should be on by default")
	}
	if c.Mesh.Bandwidth.MaxBytes != 250_000_000 || c.Mesh.Bandwidth.RunIn != "node" {
		t.Errorf("bandwidth = %+v", c.Mesh.Bandwidth)
	}
	if got := c.Mesh.MTU.PayloadSizes; got[0].String() != "auto" || got[1].String() != "1392" {
		t.Errorf("payload sizes = %v", got)
	}
	q := c.DNS.Queries["public"]
	if !*q.CheckPoisoning || q.Types[0] != "auto" || !q.Expect[0].Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Errorf("query = %+v", q)
	}
	if web, db := c.Endpoints.Targets["web"], c.Endpoints.Targets["db"]; !*web.TLSCheck || *db.TLSCheck || web.Timeout != 5*time.Second {
		t.Errorf("targets = %+v, %+v", web, db)
	}
}

func TestLoadRejects(t *testing.T) {
	tests := map[string]struct{ old, new, want string }{
		"unknown key":            {"timeout: 3s\n  protocols", "timeuot: 3s\n  protocols", "timeuot"},
		"interval above an hour": {"interval: 60s", "interval: 2h", "mesh.mtu.interval"},
		"bandwidth above a day":  {"interval: 24h", "interval: 25h", "mesh.bandwidth.interval"},
		"bandwidth in both":      {"bandwidth: {", "bandwidth: {runIn: both, ", "mesh.bandwidth.runIn"},
		"unknown protocol":       {"[udp, tcp,", "[sctp, tcp,", "sctp"},
		"bad cidr":               {"10.10.34.0/23", "10.10.34.0", "10.10.34.0"},
		"url without scheme":     {"https://example.com", "example.com", "endpoints.targets.web.url"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(valid, tt.old, tt.new, 1)
			if body == valid {
				t.Fatal("replacement did not apply")
			}
			if _, err := load(t, body); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want mention of %q", err, tt.want)
			}
		})
	}
}
