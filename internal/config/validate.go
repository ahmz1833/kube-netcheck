package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxInterval          = time.Hour
	maxBandwidthInterval = 24 * time.Hour
	minUDPPayload        = 24
	maxUDPPayload        = 65507
)

func (c *Config) setDefaults() {
	if len(c.IPFamilies) == 0 {
		c.IPFamilies = []Family{IPv4, IPv6}
	}
	setScope(&c.Mesh.RunIn, "both")
	setScope(&c.Mesh.Bandwidth.RunIn, "node")
	for name, r := range c.DNS.Resolvers {
		setScope(&r.RunIn, "both")
		if r.Protocol == "" {
			r.Protocol = "udp"
		}
		c.DNS.Resolvers[name] = r
	}
	for name, q := range c.DNS.Queries {
		setScope(&q.RunIn, "both")
		if len(q.Types) == 0 {
			q.Types = []string{"auto"}
		}
		if q.CheckPoisoning == nil {
			q.CheckPoisoning = new(true)
		}
		c.DNS.Queries[name] = q
	}
	for name, t := range c.Endpoints.Targets {
		setScope(&t.RunIn, "both")
		if t.Timeout == 0 {
			t.Timeout = c.Endpoints.Timeout
		}
		if t.TLSCheck == nil {
			t.TLSCheck = new(t.Type == "http")
		}
		c.Endpoints.Targets[name] = t
	}
}

func setScope(s *Scope, fallback Scope) {
	if *s == "" {
		*s = fallback
	}
}

// problems collects every error so a user can fix a config in one pass.
type problems []error

func (p *problems) check(ok bool, format string, args ...any) {
	if !ok {
		*p = append(*p, fmt.Errorf(format, args...))
	}
}

func (p *problems) interval(name string, d, limit time.Duration) {
	p.check(d >= time.Second && d <= limit, "%s: must be between 1s and %s", name, limit)
}

func (p *problems) timeout(name string, d time.Duration) {
	p.check(d > 0 && d <= time.Minute, "%s: must be between 0 and 1m", name)
}

func (p *problems) scope(name string, s Scope) {
	p.check(slices.Contains([]Scope{"node", "pod", "both"}, s), "%s: must be node, pod or both", name)
}

func (c *Config) validate() error {
	var p problems
	for _, f := range c.IPFamilies {
		p.check(f == IPv4 || f == IPv6, "ipFamilies: unknown family %q", f)
	}
	if c.Mesh.Enabled {
		c.Mesh.validate(&p)
	}
	if c.DNS.Enabled {
		c.DNS.validate(&p)
	}
	if c.Endpoints.Enabled {
		c.Endpoints.validate(&p)
	}
	if c.Reputation.Enabled {
		c.Reputation.validate(&p)
	}
	return errors.Join(p...)
}

func (m *Mesh) validate(p *problems) {
	p.scope("mesh.runIn", m.RunIn)
	p.interval("mesh.interval", m.Interval, maxInterval)
	p.timeout("mesh.timeout", m.Timeout)
	p.check(m.MaxPeers >= 0, "mesh.maxPeers: must not be negative")
	for _, proto := range m.Protocols {
		p.check(slices.Contains([]string{"udp", "tcp", "http", "icmp"}, proto), "mesh.protocols: unknown protocol %q", proto)
	}
	if slices.Contains(m.Protocols, "udp") {
		p.check(m.UDP.BurstCount > 0 && m.UDP.BurstCount <= 1000, "mesh.udp.burstCount: must be between 1 and 1000")
		p.check(m.UDP.BurstSpacing >= 0, "mesh.udp.burstSpacing: must not be negative")
		p.check(m.UDP.PayloadSize >= minUDPPayload && m.UDP.PayloadSize <= maxUDPPayload,
			"mesh.udp.payloadSize: must be between %d and %d", minUDPPayload, maxUDPPayload)
	}
	if m.MTU.Enabled {
		p.interval("mesh.mtu.interval", m.MTU.Interval, maxInterval)
		p.check(m.MTU.Protocol == "udp" || m.MTU.Protocol == "icmp", "mesh.mtu.protocol: must be udp or icmp")
		p.check(len(m.MTU.PayloadSizes) > 0, "mesh.mtu.payloadSizes: must not be empty")
		for _, s := range m.MTU.PayloadSizes {
			p.check(s == 0 || s >= minUDPPayload && s <= maxUDPPayload,
				"mesh.mtu.payloadSizes: %d must be between %d and %d", s, minUDPPayload, maxUDPPayload)
		}
	}
	if b := m.Bandwidth; b.Enabled {
		p.check(b.RunIn == "node" || b.RunIn == "pod", "mesh.bandwidth.runIn: must be node or pod")
		p.interval("mesh.bandwidth.interval", b.Interval, maxBandwidthInterval)
		p.check(b.Duration >= 2*time.Second && b.Duration <= time.Minute, "mesh.bandwidth.duration: must be between 2s and 1m")
		p.check(b.MaxBytes >= 1_000_000, "mesh.bandwidth.maxBytes: must be at least 1M")
		p.check(b.Streams >= 1 && b.Streams <= 32, "mesh.bandwidth.streams: must be between 1 and 32")
	}
}

func (d *DNS) validate(p *problems) {
	p.interval("dns.interval", d.Interval, maxInterval)
	p.timeout("dns.timeout", d.Timeout)
	for name, r := range d.Resolvers {
		at := "dns.resolvers." + name
		p.scope(at+".runIn", r.RunIn)
		p.check(r.Protocol == "udp" || r.Protocol == "tcp", "%s.protocol: must be udp or tcp", at)
		p.check(r.Address == "" || isIPPort(r.Address), "%s.address: must be ip:port", at)
	}
	for name, q := range d.Queries {
		at := "dns.queries." + name
		p.scope(at+".runIn", q.RunIn)
		p.check(q.Name != "", "%s.name: required", at)
		for _, t := range q.Types {
			p.check(slices.Contains([]string{"auto", "A", "AAAA"}, t), "%s.types: %q must be auto, A or AAAA", at, t)
		}
		for _, r := range q.Resolvers {
			_, known := d.Resolvers[r]
			p.check(known, "%s.resolvers: unknown resolver %q", at, r)
		}
	}
}

func (e *Endpoints) validate(p *problems) {
	p.interval("endpoints.interval", e.Interval, maxInterval)
	for name, t := range e.Targets {
		at := "endpoints.targets." + name
		p.scope(at+".runIn", t.RunIn)
		p.timeout(at+".timeout", t.Timeout)
		_, err := regexp.Compile(t.ExpectedBodyRegex)
		p.check(err == nil, "%s.expectedBodyRegex: %v", at, err)
		switch t.Type {
		case "http":
			p.check(isHTTPURL(t.URL), "%s.url: must be an http or https URL", at)
		case "tcp":
			_, _, err := net.SplitHostPort(t.Address)
			p.check(err == nil, "%s.address: must be host:port", at)
		default:
			p.check(false, "%s.type: must be http or tcp", at)
		}
	}
}

func (r *Reputation) validate(p *problems) {
	p.interval("reputation.ipLookupInterval", r.IPLookupInterval, maxInterval)
	p.interval("reputation.checkInterval", r.CheckInterval, maxInterval)
	p.timeout("reputation.timeout", r.Timeout)
	for family, urls := range r.IPLookupURLs {
		p.check(family == IPv4 || family == IPv6, "reputation.ipLookupUrls: unknown family %q", family)
		for _, u := range urls {
			p.check(isHTTPURL(u), "reputation.ipLookupUrls.%s: %q is not an http or https URL", family, u)
		}
	}
	if d := r.Providers.DNSBL; d.Enabled {
		p.check(d.Resolver == "" || isIPPort(d.Resolver), "reputation.providers.dnsbl.resolver: must be ip:port")
		for name, z := range d.Zones {
			at := "reputation.providers.dnsbl.zones." + name
			p.check(z.Zone != "", "%s.zone: required", at)
			p.check(!overlaps(z.Categories), "%s.categories: ranges must not overlap", at)
		}
	}
	for name, h := range r.Providers.HTTP {
		if h.Enabled {
			at := "reputation.providers.http." + name
			p.check(isHTTPURL(h.URL) && strings.Contains(h.URL, "{ip}"), "%s.url: must be an http or https URL containing {ip}", at)
			p.check(h.ScorePath != "", "%s.scorePath: required", at)
		}
	}
}

func overlaps(categories map[string][]netip.Prefix) bool {
	var seen []netip.Prefix
	for _, prefixes := range categories {
		for _, p := range prefixes {
			if slices.ContainsFunc(seen, p.Overlaps) {
				return true
			}
			seen = append(seen, p)
		}
	}
	return false
}

func isIPPort(s string) bool {
	_, err := netip.ParseAddrPort(s)
	return err == nil
}

func isHTTPURL(s string) bool {
	u, err := url.Parse(strings.ReplaceAll(s, "{ip}", "ip"))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
