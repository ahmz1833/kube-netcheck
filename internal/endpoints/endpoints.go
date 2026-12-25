// Package endpoints checks arbitrary HTTP and TCP targets.
package endpoints

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
	"github.com/ahmz1833/kube-netcheck/internal/netutil"
	"github.com/ahmz1833/kube-netcheck/internal/schedule"
)

const (
	maxBody      = 1 << 20
	maxRedirects = 10
)

type Prober struct {
	interval time.Duration
	families []config.Family
	metrics  *metrics.Metrics
	targets  []*target
}

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

type target struct {
	name string
	host string
	body *regexp.Regexp
	seen map[config.Family]bool
	config.Target
}

func New(cfg config.Endpoints, families []config.Family, mode config.Mode, m *metrics.Metrics) *Prober {
	p := &Prober{interval: cfg.Interval, families: families, metrics: m}
	for name, t := range cfg.Targets {
		if t.RunIn.Includes(mode) {
			p.targets = append(p.targets, &target{
				name: name, host: hostOf(t), body: regexp.MustCompile(t.ExpectedBodyRegex),
				seen: map[config.Family]bool{}, Target: t,
			})
		}
	}
	return p
}

func hostOf(t config.Target) string {
	if t.Type == "http" {
		u, _ := url.Parse(t.URL)
		return u.Hostname()
	}
	host, _, _ := net.SplitHostPort(t.Address)
	return host
}

func (p *Prober) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range p.targets {
		wg.Go(func() {
			schedule.Every(ctx, p.interval, func(ctx context.Context) { p.run(ctx, t) })
		})
	}
	wg.Wait()
}

func (p *Prober) run(ctx context.Context, t *target) {
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()

	addrs, err := netutil.Resolve(ctx, t.host)
	var wg sync.WaitGroup
	for _, f := range p.expectedFamilies(t, addrs) {
		addr, resolved := addrs[f]
		wg.Go(func() {
			r := result{err: err}
			if resolved {
				r = t.check(ctx, f, addr)
			} else if err == nil {
				r.err = fmt.Errorf("%s has no %s address", t.host, f)
			}
			if !errors.Is(context.Cause(ctx), context.Canceled) {
				p.report(t, f, r)
			}
		})
	}
	wg.Wait()
}

// expectedFamilies lists the families that exist on both ends, plus those that used to:
// losing one is a failure, never having it is not.
func (p *Prober) expectedFamilies(t *target, addrs map[config.Family]netip.Addr) []config.Family {
	unknown := len(t.seen) == 0
	for f, addr := range addrs {
		if slices.Contains(p.families, f) && netutil.HasRoute(addr) {
			t.seen[f] = true
		}
	}
	if len(t.seen) == 0 {
		// Nothing worked yet, but a target that never resolves must still be reported.
		return p.families[:1]
	}
	if unknown {
		p.forgetGuess(t)
	}
	var expected []config.Family
	for f := range t.seen {
		expected = append(expected, f)
	}
	return expected
}

// forgetGuess drops what was reported before any family was known to exist.
func (p *Prober) forgetGuess(t *target) {
	if guess := p.families[0]; !t.seen[guess] {
		labels := []string{t.name, string(guess)}
		p.metrics.EndpointUp.DeleteLabelValues(labels...)
		p.metrics.EndpointDuration.DeleteLabelValues(labels...)
		p.metrics.EndpointStatus.DeleteLabelValues(labels...)
	}
}

type result struct {
	err      error
	status   int
	notAfter time.Time
	took     time.Duration
}

func (p *Prober) report(t *target, f config.Family, r result) {
	labels := []string{t.name, string(f)}
	if r.err != nil {
		slog.Debug("endpoint check failed", "target", t.name, "family", f, "error", r.err)
	}
	p.metrics.EndpointUp.WithLabelValues(labels...).Set(metrics.Bool(r.err == nil))
	p.metrics.EndpointDuration.WithLabelValues(labels...).Set(r.took.Seconds())
	if t.Type == "http" {
		p.metrics.EndpointStatus.WithLabelValues(labels...).Set(float64(r.status))
	}
	// Keep the last known expiry while the endpoint is down, so its alert does not resolve.
	if !r.notAfter.IsZero() {
		p.metrics.EndpointTLSNotAfter.WithLabelValues(labels...).Set(float64(r.notAfter.Unix()))
	}
}

func (t *target) check(ctx context.Context, f config.Family, addr netip.Addr) (r result) {
	start := time.Now()
	defer func() { r.took = time.Since(start) }()
	if t.Type == "http" {
		r.err = t.checkHTTP(ctx, f, addr, &r)
	} else {
		r.err = t.checkTCP(ctx, f, addr, &r)
	}
	return r
}

func (t *target) checkTCP(ctx context.Context, f config.Family, addr netip.Addr, r *result) error {
	dial := t.dialer(f, addr)
	if *t.TLSCheck {
		dial = t.tlsDialer(dial, r)
	}
	conn, err := dial(ctx, "tcp", t.Address)
	if err != nil {
		return err
	}
	return conn.Close()
}

func (t *target) checkHTTP(ctx context.Context, f config.Family, addr netip.Addr, r *result) error {
	dial := t.dialer(f, addr)
	transport := &http.Transport{
		DialContext: dial, DialTLSContext: t.tlsDialer(dial, r, "h2", "http/1.1"),
		DisableKeepAlives: true, ForceAttemptHTTP2: true,
	}
	client := &http.Client{Transport: transport, CheckRedirect: t.redirectPolicy}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "kube-netcheck")
	for name, value := range t.Headers {
		if http.CanonicalHeaderKey(name) == "Host" {
			req.Host = value
		}
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	r.status = resp.StatusCode
	if !t.statusOK(resp.StatusCode) {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if t.ExpectedBodyRegex == "" {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if !t.body.Match(body) {
		return errors.New("body does not match expectedBodyRegex")
	}
	return nil
}

func (t *target) statusOK(code int) bool {
	if len(t.ExpectedStatus) == 0 {
		return code >= 200 && code < 300
	}
	return slices.Contains(t.ExpectedStatus, code)
}

func (t *target) redirectPolicy(_ *http.Request, via []*http.Request) error {
	if !t.FollowRedirects {
		return http.ErrUseLastResponse
	}
	if len(via) >= maxRedirects {
		return errors.New("too many redirects")
	}
	return nil
}

// dialer pins the target's host to addr. Redirects to other hosts resolve normally but stay
// in the same family.
func (t *target) dialer(f config.Family, addr netip.Addr) dialFunc {
	return func(ctx context.Context, _, hostport string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(hostport)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(host, t.host) {
			hostport = net.JoinHostPort(addr.String(), port)
		}
		return (&net.Dialer{}).DialContext(ctx, f.Network("tcp"), hostport)
	}
}

// tlsDialer verifies by hand so that the expiry is recorded even when verification fails.
func (t *target) tlsDialer(dial dialFunc, r *result, protocols ...string) dialFunc {
	return func(ctx context.Context, network, hostport string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(hostport)
		if err != nil {
			return nil, err
		}
		conn, err := dial(ctx, network, hostport)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         host,
			NextProtos:         protocols,
			InsecureSkipVerify: true, //nolint:gosec // VerifyConnection does it
			VerifyConnection: func(s tls.ConnectionState) error {
				// Redirects add hops; the certificate that expires first is the one to renew.
				if expiry := earliestExpiry(s.PeerCertificates); r.notAfter.IsZero() || expiry.Before(r.notAfter) {
					r.notAfter = expiry
				}
				if !*t.TLSCheck {
					return nil
				}
				return verify(s.PeerCertificates, host)
			},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
}

func verify(chain []*x509.Certificate, host string) error {
	opts := x509.VerifyOptions{DNSName: host, Intermediates: x509.NewCertPool()}
	for _, cert := range chain[1:] {
		opts.Intermediates.AddCert(cert)
	}
	_, err := chain[0].Verify(opts)
	return err
}

func earliestExpiry(chain []*x509.Certificate) time.Time {
	return slices.MinFunc(chain, func(a, b *x509.Certificate) int { return a.NotAfter.Compare(b.NotAfter) }).NotAfter
}
