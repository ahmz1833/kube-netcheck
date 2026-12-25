// Package reputation tracks each node's public egress IP and its standing on blocklists.
package reputation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
	"github.com/ahmz1833/kube-netcheck/internal/netutil"
	"github.com/ahmz1833/kube-netcheck/internal/schedule"
)

type outcome struct {
	listed map[string]bool // by category
	score  *float64
}

type provider interface {
	supports(config.Family) bool
	check(context.Context, netip.Addr) (outcome, error)
}

type source struct {
	name string
	list string
	provider
}

func (s source) key() string { return s.name + "/" + s.list }

type Prober struct {
	cfg     config.Reputation
	metrics *metrics.Metrics
	sources []source
	states  []*state
}

// state is what is known about one IP version.
type state struct {
	family    config.Family
	expected  []config.Range
	client    *http.Client
	available bool
	ip        netip.Addr
	checked   map[string]time.Time
}

func New(cfg config.Reputation, families []config.Family, node string, m *metrics.Metrics) *Prober {
	p := &Prober{cfg: cfg, metrics: m}
	if cfg.Providers.DNSBL.Enabled {
		for name, zone := range cfg.Providers.DNSBL.Zones {
			p.sources = append(p.sources, source{"dnsbl", name, dnsbl{zone, cfg.Providers.DNSBL.Resolver, cfg.Timeout}})
		}
	}
	for name, api := range cfg.Providers.HTTP {
		if api.Enabled {
			p.sources = append(p.sources, source{name, name, httpAPI{api, &http.Client{Timeout: cfg.Timeout}}})
		}
	}
	for _, f := range families {
		p.states = append(p.states, &state{
			family: f, client: clientFor(f, cfg.Timeout), expected: ofFamily(cfg.ExpectedIPs[node], f),
		})
	}
	return p
}

func ofFamily(ranges []config.Range, f config.Family) []config.Range {
	return slices.DeleteFunc(slices.Clone(ranges), func(r config.Range) bool { return config.FamilyOf(r.Addr()) != f })
}

func clientFor(f config.Family, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		// A kept-alive connection could hide a route change.
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, f.Network("tcp"), addr)
		},
	}}
}

func (p *Prober) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range p.states {
		wg.Go(func() {
			schedule.Every(ctx, p.cfg.IPLookupInterval, func(ctx context.Context) {
				if s.available || netutil.HasDefaultRoute(s.family) {
					p.run(ctx, s)
				}
			})
		})
	}
	wg.Wait()
}

func (p *Prober) run(ctx context.Context, s *state) {
	if !s.available {
		s.available = true
		p.markNeverChecked(s)
	}
	ip, err := p.lookup(ctx, s)
	if err != nil {
		slog.Warn("egress ip lookup failed", "family", s.family, "error", err)
		return
	}
	p.metrics.EgressSuccess.WithLabelValues(string(s.family)).SetToCurrentTime()
	if ip != s.ip {
		p.replaceIP(s, ip)
	}
	p.checkDue(ctx, s)
}

// markNeverChecked exports zeros so that alerts also cover checks that never succeed.
func (p *Prober) markNeverChecked(s *state) {
	family := string(s.family)
	p.metrics.EgressChanges.WithLabelValues(family)
	p.metrics.EgressSuccess.WithLabelValues(family).Set(0)
	p.resetReputation(s)
}

func (p *Prober) resetReputation(s *state) {
	labels := prometheus.Labels{"family": string(s.family)}
	p.metrics.ReputationListed.DeletePartialMatch(labels)
	p.metrics.ReputationScore.DeletePartialMatch(labels)
	for _, src := range p.sources {
		if src.supports(s.family) {
			p.metrics.ReputationSuccess.WithLabelValues(string(s.family), src.name, src.list).Set(0)
		}
	}
}

func (p *Prober) replaceIP(s *state, ip netip.Addr) {
	family := string(s.family)
	if s.ip.IsValid() {
		slog.Info("egress ip changed", "family", s.family, "old", s.ip, "new", ip)
		p.metrics.EgressChanges.WithLabelValues(family).Inc()
		p.metrics.EgressIP.DeletePartialMatch(prometheus.Labels{"family": family})
		p.resetReputation(s)
	}
	s.ip, s.checked = ip, map[string]time.Time{}
	p.metrics.EgressIP.WithLabelValues(family, ip.String()).Set(1)
	if len(s.expected) > 0 {
		ok := slices.ContainsFunc(s.expected, func(r config.Range) bool { return r.Contains(ip) })
		p.metrics.EgressExpected.WithLabelValues(family).Set(metrics.Bool(ok))
	}
}

// checkDue records only successes, so a failed check is retried at the next lookup.
func (p *Prober) checkDue(ctx context.Context, s *state) {
	for _, src := range p.sources {
		if !src.supports(s.family) || time.Since(s.checked[src.key()]) < p.cfg.CheckInterval {
			continue
		}
		o, err := src.check(ctx, s.ip)
		if err != nil {
			slog.Warn("reputation check failed", "family", s.family, "provider", src.name, "list", src.list, "error", err)
			continue
		}
		s.checked[src.key()] = time.Now()
		labels := []string{string(s.family), src.name, src.list}
		p.metrics.ReputationSuccess.WithLabelValues(labels...).SetToCurrentTime()
		for category, listed := range o.listed {
			p.metrics.ReputationListed.WithLabelValues(append(labels, category)...).Set(metrics.Bool(listed))
		}
		if o.score != nil {
			p.metrics.ReputationScore.WithLabelValues(labels[:2]...).Set(*o.score)
		}
	}
}

func (p *Prober) lookup(ctx context.Context, s *state) (netip.Addr, error) {
	var errs error
	for _, url := range p.cfg.IPLookupURLs[s.family] {
		ip, err := fetchIP(ctx, s.client, url)
		if err == nil && config.FamilyOf(ip) != s.family {
			err = fmt.Errorf("%s returned the wrong IP version", url)
		}
		if err == nil {
			return ip, nil
		}
		errs = errors.Join(errs, err)
	}
	if errs == nil {
		errs = errors.New("no lookup URLs configured")
	}
	return netip.Addr{}, errs
}

func fetchIP(ctx context.Context, client *http.Client, url string) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("User-Agent", "kube-netcheck")
	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("%s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return netip.Addr{}, fmt.Errorf("%s did not return a public IP", url)
	}
	return ip.Unmap(), nil
}
