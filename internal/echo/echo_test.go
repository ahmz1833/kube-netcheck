package echo

import (
	"net"
	"testing"
	"time"
)

func TestServe(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go Serve(t.Context(), server)
	client, err := net.Dial("udp4", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	exchange := func(packet []byte) []byte {
		t.Helper()
		if _, err := client.Write(packet); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 2048)
		n, err := client.Read(buf)
		if err != nil {
			return nil
		}
		return buf[:n]
	}
	packet := func(typ Type, size int) []byte {
		buf := make([]byte, size)
		Put(buf, typ, 7, 42)
		return buf
	}

	got := exchange(packet(Request, 1000))
	if seq, ok := ParseReply(got, 42); len(got) != 1000 || !ok || seq != 7 {
		t.Errorf("request: %d bytes, seq %d, ok %v", len(got), seq, ok)
	}
	if _, ok := ParseReply(got, 43); ok {
		t.Error("accepted a reply of another run")
	}
	if got := exchange(packet(SizeRequest, 1000)); len(got) != HeaderSize {
		t.Errorf("size request: %d bytes, want %d", len(got), HeaderSize)
	}
	if got := exchange(packet(reply, 1000)); got != nil {
		t.Error("answered a reply, which allows echo loops")
	}
	if got := exchange([]byte("junk")); got != nil {
		t.Error("answered an invalid packet")
	}
}
