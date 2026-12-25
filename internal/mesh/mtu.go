package mesh

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/echo"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
)

const (
	mtuAttempts    = 3
	maxIPv4Packet  = 65535 // loopback MTUs exceed it
	ipv4UDPHeaders = 20 + 8
	ipv6UDPHeaders = 40 + 8
)

type verdict int

const (
	delivered verdict = iota
	// tooBig means the kernel or a router said so, which lets path MTU discovery adapt.
	tooBig
	lost
)

func (m *Mesh) probeMTU(ctx context.Context, l *link) {
	addr, ok := l.target()
	if !ok {
		return
	}
	target := netip.AddrPortFrom(addr, m.port)
	for _, size := range m.cfg.MTU.PayloadSizes {
		large, small, err := m.compareSizes(ctx, target, int(size))
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("mtu probe failed", "target", l.node, "family", l.family, "error", err)
			large, small = lost, lost
		}
		labels := []string{l.node, string(l.family), size.String()}
		m.metrics.MTUOK.WithLabelValues(labels...).Set(metrics.Bool(large == delivered))
		m.metrics.MTUBlackhole.WithLabelValues(labels...).Set(metrics.Bool(large == lost && small == delivered))
	}
}

// compareSizes sends a packet of size, or the route's maximum if zero. Only if it is lost
// does it send a small one, to tell a blackhole from a dead peer.
func (m *Mesh) compareSizes(ctx context.Context, target netip.AddrPort, size int) (large, small verdict, err error) {
	open, send := dialUDPNoFragment, sendSized
	if m.cfg.MTU.Protocol == "icmp" {
		open, send = dialICMPNoFragment, pingSized
	}
	conn, routeMTU, err := open(ctx, target)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	defer closeOnDone(ctx, conn)()

	if size == 0 {
		size = min(routeMTU, maxIPv4Packet) - headers(target.Addr())
	}
	if large = attempt(conn, target, size, m.cfg.Timeout, send); large != lost {
		return large, delivered, nil
	}
	return large, attempt(conn, target, echo.HeaderSize, m.cfg.Timeout, send), nil
}

// headers is the same for UDP and ICMP echo: both add 8 bytes to the IP header.
func headers(a netip.Addr) int {
	if config.FamilyOf(a) == config.IPv4 {
		return ipv4UDPHeaders
	}
	return ipv6UDPHeaders
}

type sizedSend func(conn net.Conn, target netip.AddrPort, size int, wait time.Duration) error

// attempt retries, so that ordinary packet loss is not mistaken for an MTU problem.
func attempt(conn net.Conn, target netip.AddrPort, size int, timeout time.Duration, send sizedSend) verdict {
	for range mtuAttempts {
		err := send(conn, target, size, timeout/mtuAttempts)
		if err == nil {
			return delivered
		}
		if errors.Is(err, syscall.EMSGSIZE) {
			return tooBig
		}
	}
	return lost
}

func sendSized(conn net.Conn, _ netip.AddrPort, size int, wait time.Duration) error {
	run := rand.Uint64()
	packet := make([]byte, size)
	echo.Put(packet, echo.SizeRequest, 0, run)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	if _, err := conn.Write(packet); err != nil {
		return err
	}
	buf := make([]byte, echo.HeaderSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		if _, ok := echo.ParseReply(buf[:n], run); ok {
			return nil
		}
	}
}

func pingSized(conn net.Conn, target netip.AddrPort, size int, wait time.Duration) error {
	_, err := ping(conn, target.Addr(), size, wait)
	return err
}

func dialUDPNoFragment(ctx context.Context, target netip.AddrPort) (net.Conn, int, error) {
	conn, err := dial(ctx, "udp", target)
	return noFragment(conn, target.Addr(), err)
}

func dialICMPNoFragment(_ context.Context, target netip.AddrPort) (net.Conn, int, error) {
	conn, err := dialICMP(target.Addr())
	return noFragment(conn, target.Addr(), err)
}

// noFragment sets DF and returns the MTU the kernel would use towards target. PROBE is used
// because DO refuses to send anything above a previously learned path MTU.
func noFragment(conn net.Conn, target netip.Addr, dialErr error) (net.Conn, int, error) {
	if dialErr != nil {
		return nil, 0, dialErr
	}
	raw, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		conn.Close()
		return nil, 0, err
	}
	var mtu int
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		level, discover, probe, get := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE, unix.IP_MTU
		if config.FamilyOf(target) == config.IPv6 {
			level, discover, probe, get = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE, unix.IPV6_MTU
		}
		if sockErr = unix.SetsockoptInt(int(fd), level, discover, probe); sockErr == nil {
			mtu, sockErr = unix.GetsockoptInt(int(fd), level, get)
		}
		// Without it, IPv6 ICMP sockets never report "packet too big" and every such path
		// would look like a blackhole.
		if sockErr == nil && level == unix.IPPROTO_IPV6 {
			sockErr = unix.SetsockoptInt(int(fd), level, unix.IPV6_RECVERR, 1)
		}
	})
	if err := errors.Join(err, sockErr); err != nil {
		conn.Close()
		return nil, 0, err
	}
	return conn, mtu, nil
}

func isTimeoutOrClosed(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed)
}
