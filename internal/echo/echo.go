// Package echo is the UDP protocol spoken between probers.
package echo

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
)

type Type byte

const (
	// Request asks for a reply of the same size.
	Request Type = iota + 1
	// SizeRequest asks for a header-only reply, so a loss can only be on the way there.
	SizeRequest
	reply
)

// HeaderSize is the smallest valid packet.
const HeaderSize = 24

const maxPacket = 65535

var magic = [4]byte{'K', 'N', 'C', '1'}

// Put writes a header into buf, which must hold at least HeaderSize bytes.
func Put(buf []byte, t Type, seq uint32, run uint64) {
	copy(buf, magic[:])
	buf[4] = byte(t)
	binary.BigEndian.PutUint32(buf[8:], seq)
	binary.BigEndian.PutUint64(buf[16:], run)
}

// ParseReply returns the sequence number if buf is a reply belonging to run.
func ParseReply(buf []byte, run uint64) (seq uint32, ok bool) {
	if !valid(buf) || Type(buf[4]) != reply || binary.BigEndian.Uint64(buf[16:]) != run {
		return 0, false
	}
	return binary.BigEndian.Uint32(buf[8:]), true
}

func valid(buf []byte) bool { return len(buf) >= HeaderSize && [4]byte(buf[:4]) == magic }

// Serve answers requests until ctx ends. Replies are never answered, so two servers cannot
// be tricked into echoing each other forever.
func Serve(ctx context.Context, conn net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	buf := make([]byte, maxPacket)
	for {
		n, from, err := conn.ReadFrom(buf)
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			slog.Debug("udp echo read", "error", err)
			continue
		}
		packet := buf[:n]
		if !valid(packet) {
			continue
		}
		switch Type(packet[4]) {
		case SizeRequest:
			packet = packet[:HeaderSize]
		case Request:
		default:
			continue
		}
		packet[4] = byte(reply)
		if _, err := conn.WriteTo(packet, from); err != nil {
			slog.Debug("udp echo write", "peer", from, "error", err)
		}
	}
}
