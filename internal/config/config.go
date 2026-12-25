// Package config loads and validates the prober configuration.
package config

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
	"k8s.io/apimachinery/pkg/api/resource"
)

type Mode string

const (
	ModeNode Mode = "node"
	ModePod  Mode = "pod"
)

// Scope selects the modes a check runs in: node, pod or both.
type Scope string

func (s Scope) Includes(m Mode) bool { return s == "both" || string(s) == string(m) }

type Family string

const (
	IPv4 Family = "ipv4"
	IPv6 Family = "ipv6"
)

func FamilyOf(a netip.Addr) Family {
	if a.Unmap().Is4() {
		return IPv4
	}
	return IPv6
}

// Network appends the family's suffix to a Go network name: "tcp" becomes "tcp4".
func (f Family) Network(base string) string {
	if f == IPv4 {
		return base + "4"
	}
	return base + "6"
}

type Config struct {
	IPFamilies []Family   `yaml:"ipFamilies"`
	Mesh       Mesh       `yaml:"mesh"`
	DNS        DNS        `yaml:"dns"`
	Endpoints  Endpoints  `yaml:"endpoints"`
	Reputation Reputation `yaml:"reputation"`
}

type Mesh struct {
	Enabled   bool          `yaml:"enabled"`
	RunIn     Scope         `yaml:"runIn"`
	Interval  time.Duration `yaml:"interval"`
	Timeout   time.Duration `yaml:"timeout"`
	Protocols []string      `yaml:"protocols"`
	MaxPeers  int           `yaml:"maxPeers"`
	UDP       UDP           `yaml:"udp"`
	MTU       MTU           `yaml:"mtu"`
	Bandwidth Bandwidth     `yaml:"bandwidth"`
}

type UDP struct {
	BurstCount   int           `yaml:"burstCount"`
	BurstSpacing time.Duration `yaml:"burstSpacing"`
	PayloadSize  int           `yaml:"payloadSize"`
}

type MTU struct {
	Enabled      bool          `yaml:"enabled"`
	Interval     time.Duration `yaml:"interval"`
	Protocol     string        `yaml:"protocol"`
	PayloadSizes []PayloadSize `yaml:"payloadSizes"`
}

// PayloadSize is a byte count, or zero for "auto".
type PayloadSize int

func (p PayloadSize) String() string {
	if p == 0 {
		return "auto"
	}
	return fmt.Sprint(int(p))
}

func (p *PayloadSize) UnmarshalYAML(n *yaml.Node) error {
	if n.Value == "auto" {
		*p = 0
		return nil
	}
	var size int
	if err := n.Decode(&size); err != nil {
		return err
	}
	if size < 1 {
		return fmt.Errorf("line %d: payload size must be auto or positive", n.Line)
	}
	*p = PayloadSize(size)
	return nil
}

type Bandwidth struct {
	Enabled  bool          `yaml:"enabled"`
	RunIn    Scope         `yaml:"runIn"`
	Interval time.Duration `yaml:"interval"`
	Duration time.Duration `yaml:"duration"`
	MaxBytes Bytes         `yaml:"maxBytes"`
	Streams  int           `yaml:"streams"`
}

// Bytes is a Kubernetes quantity such as 250M or 1Gi.
type Bytes int64

func (b *Bytes) UnmarshalYAML(n *yaml.Node) error {
	q, err := resource.ParseQuantity(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*b = Bytes(q.Value())
	return nil
}

type DNS struct {
	Enabled       bool                `yaml:"enabled"`
	Interval      time.Duration       `yaml:"interval"`
	Timeout       time.Duration       `yaml:"timeout"`
	PoisonedCIDRs []netip.Prefix      `yaml:"poisonedCidrs"`
	Resolvers     map[string]Resolver `yaml:"resolvers"`
	Queries       map[string]Query    `yaml:"queries"`
}

type Resolver struct {
	Address  string `yaml:"address"`
	Protocol string `yaml:"protocol"`
	RunIn    Scope  `yaml:"runIn"`
}

type Query struct {
	Name           string   `yaml:"name"`
	Types          []string `yaml:"types"`
	CheckPoisoning *bool    `yaml:"checkPoisoning"`
	Expect         []Range  `yaml:"expect"`
	Resolvers      []string `yaml:"resolvers"`
	RunIn          Scope    `yaml:"runIn"`
}

// Range is a CIDR; a bare IP is accepted as a single-address range.
type Range struct{ netip.Prefix }

func (r *Range) UnmarshalText(text []byte) error {
	if addr, err := netip.ParseAddr(string(text)); err == nil {
		r.Prefix = netip.PrefixFrom(addr, addr.BitLen())
		return nil
	}
	p, err := netip.ParsePrefix(string(text))
	r.Prefix = p
	return err
}

type Endpoints struct {
	Enabled  bool              `yaml:"enabled"`
	Interval time.Duration     `yaml:"interval"`
	Timeout  time.Duration     `yaml:"timeout"`
	Targets  map[string]Target `yaml:"targets"`
}

type Target struct {
	Type              string            `yaml:"type"`
	URL               string            `yaml:"url"`
	Address           string            `yaml:"address"`
	Timeout           time.Duration     `yaml:"timeout"`
	ExpectedStatus    []int             `yaml:"expectedStatus"`
	ExpectedBodyRegex string            `yaml:"expectedBodyRegex"`
	Headers           map[string]string `yaml:"headers"`
	FollowRedirects   bool              `yaml:"followRedirects"`
	TLSCheck          *bool             `yaml:"tlsCheck"`
	RunIn             Scope             `yaml:"runIn"`
}

type Reputation struct {
	Enabled          bool                `yaml:"enabled"`
	IPLookupInterval time.Duration       `yaml:"ipLookupInterval"`
	CheckInterval    time.Duration       `yaml:"checkInterval"`
	Timeout          time.Duration       `yaml:"timeout"`
	IPLookupURLs     map[Family][]string `yaml:"ipLookupUrls"`
	ExpectedIPs      map[string][]Range  `yaml:"expectedIps"`
	Providers        Providers           `yaml:"providers"`
}

type Providers struct {
	DNSBL DNSBL                   `yaml:"dnsbl"`
	HTTP  map[string]HTTPProvider `yaml:"http"`
}

type DNSBL struct {
	Enabled  bool                 `yaml:"enabled"`
	Resolver string               `yaml:"resolver"`
	Zones    map[string]DNSBLZone `yaml:"zones"`
}

type DNSBLZone struct {
	Zone       string                    `yaml:"zone"`
	IPFamilies []Family                  `yaml:"ipFamilies"`
	Categories map[string][]netip.Prefix `yaml:"categories"`
}

type HTTPProvider struct {
	Enabled        bool              `yaml:"enabled"`
	URL            string            `yaml:"url"`
	Headers        map[string]string `yaml:"headers"`
	HeadersFromEnv map[string]string `yaml:"headersFromEnv"`
	ScorePath      string            `yaml:"scorePath"`
	ListedAbove    float64           `yaml:"listedAbove"`
}

// Load reads path strictly, so a misspelled key fails instead of silently disabling a check.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var c Config
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.setDefaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) HasFamily(f Family) bool { return slices.Contains(c.IPFamilies, f) }
