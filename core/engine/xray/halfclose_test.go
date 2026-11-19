package xray

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/eermolaev/test-vpn/core/internal/testenv"
)

// replyLater reads a 5-byte request and answers "got 5" a moment later, so
// the answer arrives after the client has half-closed, like
// "printf request | nc host port" against an HTTP server.
func replyLater(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 5)
				n, _ := io.ReadFull(c, b)
				time.Sleep(300 * time.Millisecond)
				c.Write([]byte("got " + strconv.Itoa(n)))
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

// TestHalfClose checks that after the app closes its side for writing, the
// server's answer still comes back (it was lost with every xray transport).
func TestHalfClose(t *testing.T) {
	srv := testenv.StartReality(t)
	dst := replyLater(t)
	echo := testenv.StartEcho(t, "echo:")
	hy := testenv.StartHysteria(t, "")
	for _, start := range []func() (*Engine, error){
		func() (*Engine, error) { return Start(srv.Plain, nil) },
		func() (*Engine, error) { return Start(srv.Trojan, nil) },
		func() (*Engine, error) { return StartHysteria(hy.Config, nil) },
		func() (*Engine, error) {
			c := *srv.Plain
			c.Mux = 8
			return Start(&c, nil)
		},
	} {
		e, err := start()
		if err != nil {
			t.Fatal(err)
		}
		// The first REALITY connection of a test process takes ~5 s, longer
		// than xray waits for an answer after the uplink ends (downlinkOnly).
		tcpRoundTrip(t, e, echo)
		c, err := e.DialTCP(context.Background(), dst)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(20 * time.Second))
		c.Write([]byte("hello"))
		cw, ok := c.(interface{ CloseWrite() error })
		if !ok {
			t.Fatalf("%s: connection has no CloseWrite", e.Name())
		}
		cw.CloseWrite()
		got, err := io.ReadAll(c)
		if string(got) != "got 5" {
			t.Fatalf("%s: answer after half-close %q, %v", e.Name(), got, err)
		}
		c.Close()
		e.Close()
	}
}
