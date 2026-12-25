// Package dns checks resolvers and detects poisoned answers.
package dns

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
	"github.com/ahmz1833/kube-netcheck/internal/schedule"
)

type Prober struct {
	cfg     config.DNS
	metrics *metrics.Metrics
	checks  []check
}

type check struct {
	resolver string
	address  string
	protocol string
	query    string
	qtype    string
	config.Query
}

func (c check) labels() []string { return []string{c.resolver, c.query, c.qtype} }

// New expands resolvers, queries and types into checks. primary replaces the type "auto".
func New(cfg config.DNS, mode config.Mode, primary config.Family, m *metrics.Metrics) *Prober {
	p := &Prober{cfg: cfg, metrics: m}
	for resolver, r := range cfg.Resolvers {
		for query, q := range cfg.Queries {
			if !r.RunIn.Includes(mode) || !q.RunIn.Includes(mode) {
				continue
			}
			if len(q.Resolvers) > 0 && !slices.Contains(q.Resolvers, resolver) {
				continue
			}
			for _, qtype := range recordTypes(q.Types, primary) {
				p.checks = append(p.checks, check{resolver, r.Address, r.Protocol, query, qtype, q})
			}
		}
	}
	return p
}

func recordTypes(types []string, primary config.Family) []string {
	resolved := make([]string, 0, len(types))
	for _, t := range types {
		if t == "auto" {
			t = "A"
			if primary == config.IPv6 {
				t = "AAAA"
			}
		}
		if !slices.Contains(resolved, t) {
			resolved = append(resolved, t)
		}
	}
	return resolved
}

func (p *Prober) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, c := range p.checks {
		p.initCounters(c)
		wg.Go(func() {
			schedule.Every(ctx, p.cfg.Interval, func(ctx context.Context) { p.run(ctx, c) })
		})
	}
	wg.Wait()
}

// initCounters exports zeros so that increase() sees the first poisoned answer.
func (p *Prober) initCounters(c check) {
	if !*c.CheckPoisoning {
		return
	}
	for _, cidr := range p.cfg.PoisonedCIDRs {
		p.metrics.DNSPoisonedTotal.WithLabelValues(append(c.labels(), cidr.String())...)
	}
}

func (p *Prober) run(ctx context.Context, c check) {
	resp, rtt, err := p.exchange(ctx, c)
	if ctx.Err() != nil {
		return
	}
	labels := c.labels()
	if err != nil {
		slog.Debug("dns query failed", "resolver", c.resolver, "query", c.query, "type", c.qtype, "error", err)
		p.metrics.DNSRTT.DeleteLabelValues(labels...)
		p.report(c, verdict{})
		return
	}
	p.metrics.DNSRTT.WithLabelValues(labels...).Set(rtt.Seconds())
	p.metrics.DNSResponses.WithLabelValues(append(labels, mdns.RcodeToString[resp.Rcode])...).Inc()

	v := p.judge(c, resp)
	for cidr, addrs := range v.poisoned {
		p.metrics.DNSPoisonedTotal.WithLabelValues(append(labels, cidr.String())...).Inc()
		slog.Warn("poisoned dns answer", "resolver", c.resolver, "name", c.Name, "type", c.qtype, "cidr", cidr, "answers", addrs)
	}
	p.report(c, v)
}

func (p *Prober) exchange(ctx context.Context, c check) (*mdns.Msg, time.Duration, error) {
	servers, err := Servers(c.address)
	if err != nil {
		return nil, 0, err
	}
	return Exchange(ctx, c.protocol, servers, c.Name, mdns.StringToType[c.qtype], p.cfg.Timeout)
}

type verdict struct {
	up       bool
	answerOK bool
	poisoned map[netip.Prefix][]netip.Addr
}

func (p *Prober) report(c check, v verdict) {
	labels := c.labels()
	p.metrics.DNSUp.WithLabelValues(labels...).Set(metrics.Bool(v.up))
	p.metrics.DNSAnswerOK.WithLabelValues(labels...).Set(metrics.Bool(v.answerOK))
	p.metrics.DNSPoisoned.WithLabelValues(labels...).Set(metrics.Bool(len(v.poisoned) > 0))
}

func (p *Prober) judge(c check, resp *mdns.Msg) verdict {
	v := verdict{up: resp.Rcode != mdns.RcodeServerFailure && resp.Rcode != mdns.RcodeRefused}
	addrs, requested := addresses(resp, mdns.StringToType[c.qtype])
	if *c.CheckPoisoning {
		v.poisoned = match(addrs, p.cfg.PoisonedCIDRs)
	}
	v.answerOK = resp.Rcode == mdns.RcodeSuccess && requested && len(v.poisoned) == 0 && allExpected(addrs, c.Expect)
	return v
}

// addresses returns every A and AAAA record, because an injected answer need not match the
// requested type, and whether that type is present.
func addresses(resp *mdns.Msg, qtype uint16) (addrs []netip.Addr, requested bool) {
	for _, rr := range resp.Answer {
		var addr netip.Addr
		switch rr := rr.(type) {
		case *mdns.A:
			addr, _ = netip.AddrFromSlice(rr.A)
		case *mdns.AAAA:
			addr, _ = netip.AddrFromSlice(rr.AAAA)
		default:
			continue
		}
		addrs = append(addrs, addr.Unmap())
		requested = requested || rr.Header().Rrtype == qtype
	}
	return addrs, requested
}

func match(addrs []netip.Addr, prefixes []netip.Prefix) map[netip.Prefix][]netip.Addr {
	found := map[netip.Prefix][]netip.Addr{}
	for _, a := range addrs {
		for _, p := range prefixes {
			if p.Contains(a) {
				found[p] = append(found[p], a)
			}
		}
	}
	return found
}

func allExpected(addrs []netip.Addr, expect []config.Range) bool {
	if len(expect) == 0 {
		return true
	}
	return !slices.ContainsFunc(addrs, func(a netip.Addr) bool {
		return !slices.ContainsFunc(expect, func(r config.Range) bool { return r.Contains(a) })
	})
}
