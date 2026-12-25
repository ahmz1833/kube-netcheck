package mesh

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

const (
	icmpAttempts  = 3
	icmpHeader    = 8
	icmpMinData   = 16
	icmpProtoIPv4 = 1
	icmpProtoIPv6 = 58
)

func probeICMP(ctx context.Context, _ *link, target netip.AddrPort) (time.Duration, error) {
	conn, err := dialICMP(target.Addr())
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	defer closeOnDone(ctx, conn)()

	wait := time.Second
	if deadline, ok := ctx.Deadline(); ok {
		wait = time.Until(deadline) / icmpAttempts
	}
	for range icmpAttempts {
		var rtt time.Duration
		if rtt, err = ping(conn, target.Addr(), 56, wait); err == nil {
			return rtt, nil
		}
	}
	return 0, err
}

// ping sends size bytes of ICMP data and waits for the matching reply.
func ping(conn net.Conn, target netip.Addr, size int, wait time.Duration) (time.Duration, error) {
	data := make([]byte, max(size, icmpMinData))
	binary.BigEndian.PutUint64(data, rand.Uint64())
	binary.BigEndian.PutUint64(data[8:], rand.Uint64())

	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: 1, Data: data}}
	proto, replyType := icmpProtoIPv4, icmp.Type(ipv4.ICMPTypeEchoReply)
	if config.FamilyOf(target) == config.IPv6 {
		msg.Type = ipv6.ICMPTypeEchoRequest
		proto, replyType = icmpProtoIPv6, ipv6.ICMPTypeEchoReply
	}
	packet, err := msg.Marshal(nil)
	if err != nil {
		return 0, err
	}

	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(wait))
	if _, err := conn.Write(packet); err != nil {
		return 0, err
	}
	buf := make([]byte, len(packet)+128)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return 0, err
		}
		reply, err := icmp.ParseMessage(proto, stripIPv4Header(buf[:n]))
		if err != nil || reply.Type != replyType {
			continue
		}
		// The kernel rewrites the ID on unprivileged sockets, so the payload identifies the reply.
		if e, ok := reply.Body.(*icmp.Echo); ok && bytes.Equal(e.Data, data) {
			return time.Since(start), nil
		}
	}
}

// stripIPv4Header removes the header that raw IPv4 sockets include. An echo reply starts
// with a zero byte, so the version nibble tells them apart.
func stripIPv4Header(b []byte) []byte {
	if len(b) >= ipv4.HeaderLen && b[0]>>4 == ipv4.Version {
		if n := int(b[0]&0x0f) * 4; n <= len(b) {
			return b[n:]
		}
	}
	return b
}

// dialICMP prefers an unprivileged ping socket and falls back to a raw one, since node mode
// cannot set net.ipv4.ping_group_range.
func dialICMP(target netip.Addr) (net.Conn, error) {
	conn, pingErr := openICMP(target, unix.SOCK_DGRAM)
	if pingErr == nil {
		return conn, nil
	}
	conn, rawErr := openICMP(target, unix.SOCK_RAW)
	if rawErr != nil {
		return nil, errors.Join(pingErr, rawErr)
	}
	return conn, nil
}

func openICMP(target netip.Addr, kind int) (net.Conn, error) {
	var domain, proto int
	var addr unix.Sockaddr
	if config.FamilyOf(target) == config.IPv4 {
		domain, proto = unix.AF_INET, unix.IPPROTO_ICMP
		addr = &unix.SockaddrInet4{Addr: target.Unmap().As4()}
	} else {
		domain, proto = unix.AF_INET6, unix.IPPROTO_ICMPV6
		addr = &unix.SockaddrInet6{Addr: target.As16()}
	}
	fd, err := unix.Socket(domain, kind|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, proto)
	if err != nil {
		return nil, fmt.Errorf("icmp socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "icmp")
	defer f.Close()
	if err := unix.Connect(fd, addr); err != nil {
		return nil, fmt.Errorf("icmp connect: %w", err)
	}
	return net.FileConn(f)
}
