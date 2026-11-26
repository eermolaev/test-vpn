package tunnel

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eermolaev/test-vpn/core/engine"
	"github.com/eermolaev/test-vpn/core/internal/clientstack"
	"github.com/eermolaev/test-vpn/core/internal/testenv"
	"github.com/eermolaev/test-vpn/core/netstack"
	"github.com/eermolaev/test-vpn/core/profile"
)

// blackholeEngine answers the DNS health check but swallows the apps'
// connections, like a server path that drops most connections while a
// probe gets through now and then.
type blackholeEngine struct{ slowEngine }

func (e *blackholeEngine) DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if dst.Port() == 53 {
		return e.slowEngine.DialTCP(ctx, dst) // DNS probes work
	}
	a, b := net.Pipe()
	go io.Copy(io.Discard, b) // never answers
	return a, nil
}

// TestUnansweredFlowsSwitchTransport: when most of the apps' connections get
// no answer, the transport is dropped although DNS probes pass, and the next
// one is used (not the same one again, though it is remembered).
func TestUnansweredFlowsSwitchTransport(t *testing.T) {
	first := testenv.StartAWG(t, testenv.Obfuscation(), [4]byte{1, 1, 1, 1})
	second := testenv.StartAWG(t, testenv.Obfuscation(), [4]byte{1, 1, 1, 1})
	p := &profile.Profile{Transports: []profile.Transport{{AWG: first.Client}, {AWG: second.Client}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	firstID, secondID := p.Transports[0].ID(), p.Transports[1].ID()
	bad, good := &blackholeEngine{}, &slowEngine{}
	var logs strings.Builder
	var mu sync.Mutex
	cfg := Config{
		Profile:           p,
		Settings:          Settings{DNSServers: []string{"8.8.8.8", "8.8.4.4"}},
		Policy:            fastPolicy(),
		HealthInterval:    time.Hour, // only the flow check may act
		HealthTimeout:     time.Second,
		FlowCheckInterval: 100 * time.Millisecond,
		FlowAnswerTimeout: 300 * time.Millisecond,
	}
	tunEnd, appEnd := netstack.NewPipe(1024)
	tun, err := Start(tunEnd, cfg, Deps{
		Starter: func(_ context.Context, tr profile.Transport) (engine.Engine, error) {
			if tr.ID() == firstID {
				return bad, nil
			}
			return good, nil
		},
		Logf: func(s string) { mu.Lock(); logs.WriteString(s + "\n"); mu.Unlock(); t.Log(s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	client := clientstack.New(appEnd)
	t.Cleanup(func() { client.Close(); tun.Stop() })
	waitState(t, tun, StateConnected, 5*time.Second)
	if id := tun.Status().TransportID; id != firstID {
		t.Fatalf("first transport %s", id)
	}

	// Apps open connections to 8 hosts that send data and wait for
	// answers in vain.
	for i := 0; i < 8; i++ {
		dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(20 + i)}), 443)
		go func() {
			c, err := client.DialTCP(dst, 2*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			c.Write([]byte("hello"))
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			io.ReadFull(c, make([]byte, 5))
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for tun.Status().TransportID != secondID || tun.Status().State != StateConnected {
		if time.Now().After(deadline) {
			t.Fatalf("still %+v", tun.Status())
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "got no answer") {
		t.Fatalf("drop reason not logged:\n%s", logs.String())
	}
	// The working transport carries traffic.
	if got, err := tcpExchange(client, echoAddr, []byte("ping")); err != nil || got != "ping" {
		t.Fatalf("echo through the next transport: %q %v", got, err)
	}
}

// oneResolverEngine answers DNS only from 8.8.8.8.
type oneResolverEngine struct{ slowEngine }

var resolverA = netip.MustParseAddrPort("8.8.8.8:53")

func (e *oneResolverEngine) DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if dst != resolverA {
		a, b := net.Pipe()
		go io.Copy(io.Discard, b)
		return a, nil
	}
	return e.slowEngine.DialTCP(ctx, dst)
}

// TestConnectNeedsTwoResolvers: one lucky DNS answer is not enough for a new
// engine when two resolvers are configured; the running check needs one.
func TestConnectNeedsTwoResolvers(t *testing.T) {
	e := &oneResolverEngine{}
	tun := &Tunnel{dnsAddrs: []netip.AddrPort{resolverA, netip.MustParseAddrPort("8.8.4.4:53")}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := tun.healthCheckN(ctx, e, 2)
	if err == nil || !strings.Contains(err.Error(), "only 1 of 2") {
		t.Fatalf("connect check: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := tun.healthCheck(ctx2, e); err != nil {
		t.Fatalf("running check: %v", err)
	}
	// With a single resolver configured one answer is all there can be.
	tun.dnsAddrs = tun.dnsAddrs[:1]
	ctx3, cancel3 := context.WithTimeout(context.Background(), time.Second)
	defer cancel3()
	if err := tun.healthCheckN(ctx3, e, 2); err != nil {
		t.Fatalf("one resolver: %v", err)
	}
}
