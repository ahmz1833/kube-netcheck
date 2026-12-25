package reputation

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/dns"
)

const defaultCategory = "listed"

var (
	listings = netip.MustParsePrefix("127.0.0.0/8")
	// Spamhaus answers from here when it refuses a query, for example from a public resolver.
	refusals = netip.MustParsePrefix("127.255.255.0/24")
)

type dnsbl struct {
	zone     config.DNSBLZone
	resolver string
	timeout  time.Duration
}

func (d dnsbl) supports(f config.Family) bool {
	return len(d.zone.IPFamilies) == 0 || slices.Contains(d.zone.IPFamilies, f)
}

func (d dnsbl) check(ctx context.Context, ip netip.Addr) (outcome, error) {
	servers, err := dns.Servers(d.resolver)
	if err != nil {
		return outcome{}, err
	}
	resp, _, err := dns.Exchange(ctx, "udp", servers, reverse(ip)+"."+d.zone.Zone, mdns.TypeA, d.timeout)
	if err != nil {
		return outcome{}, err
	}
	return d.interpret(resp)
}

func (d dnsbl) interpret(resp *mdns.Msg) (outcome, error) {
	o := outcome{listed: map[string]bool{defaultCategory: false}}
	for name := range d.zone.Categories {
		o.listed[name] = false
	}
	if resp.Rcode == mdns.RcodeNameError {
		return o, nil
	}
	if resp.Rcode != mdns.RcodeSuccess {
		return outcome{}, fmt.Errorf("%s: %s", d.zone.Zone, mdns.RcodeToString[resp.Rcode])
	}
	for _, rr := range resp.Answer {
		a, ok := rr.(*mdns.A)
		if !ok {
			continue
		}
		code, _ := netip.AddrFromSlice(a.A.To4())
		if !listings.Contains(code) || refusals.Contains(code) {
			return outcome{}, fmt.Errorf("%s: %s is not a listing; the resolver may be refused or poisoned", d.zone.Zone, code)
		}
		o.listed[d.category(code)] = true
	}
	return o, nil
}

func (d dnsbl) category(code netip.Addr) string {
	for name, prefixes := range d.zone.Categories {
		if slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(code) }) {
			return name
		}
	}
	return defaultCategory
}

// reverse writes an address the way DNSBLs expect: octets for IPv4, nibbles for IPv6.
func reverse(ip netip.Addr) string {
	var parts []string
	for _, b := range ip.AsSlice() {
		if ip.Is4() {
			parts = append(parts, strconv.Itoa(int(b)))
		} else {
			parts = append(parts, strconv.FormatUint(uint64(b>>4), 16), strconv.FormatUint(uint64(b&0xf), 16))
		}
	}
	slices.Reverse(parts)
	return strings.Join(parts, ".")
}
