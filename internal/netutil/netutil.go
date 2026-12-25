// Package netutil holds address and routing helpers shared by the probes.
package netutil

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

var globalAddr = map[config.Family]netip.Addr{
	config.IPv4: netip.MustParseAddr("1.1.1.1"),
	config.IPv6: netip.MustParseAddr("2606:4700:4700::1111"),
}

// HasRoute asks the kernel for a route. Connecting a UDP socket sends no packets.
func HasRoute(a netip.Addr) bool {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func HasDefaultRoute(f config.Family) bool { return HasRoute(globalAddr[f]) }

// Resolve returns the first address of host for each family. A literal IP is returned as is.
func Resolve(ctx context.Context, host string) (map[config.Family]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	found := map[config.Family]netip.Addr{}
	for _, a := range addrs {
		a = a.Unmap()
		if _, ok := found[config.FamilyOf(a)]; !ok {
			found[config.FamilyOf(a)] = a
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%s has no addresses", host)
	}
	return found, nil
}
