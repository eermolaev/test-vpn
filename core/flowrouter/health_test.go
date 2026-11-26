package flowrouter

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

type nopEngine struct{ _ int } // not zero-size: distinct pointers

func (nopEngine) DialTCP(context.Context, netip.AddrPort) (net.Conn, error) { return nil, nil }
func (nopEngine) DialUDP(context.Context, netip.AddrPort) (net.Conn, error) { return nil, nil }
func (nopEngine) Name() string                                              { return "nop" }
func (nopEngine) NativeUDP() bool                                           { return false }
func (nopEngine) Close() error                                              { return nil }

func TestFlowHealth(t *testing.T) {
	var h FlowHealth
	h.AnswerTimeout = 50 * time.Millisecond
	a, b := &nopEngine{}, &nopEngine{}
	h.reset(a)
	h.record(a, "ok.example", true)
	h.record(a, "dead.example", false)
	h.record(a, "dead.example", false) // retries of one dead host count once
	h.record(a, "flaky.example", false)
	h.record(a, "flaky.example", true)     // answered once: the host works
	h.record(b, "other.example", false)    // another engine: ignored
	h.record(nil, "direct.example", false) // direct flows: ignored
	if f, n := h.Recent(time.Minute); f != 1 || n != 3 {
		t.Fatalf("recent %d/%d, want 1/3", f, n)
	}

	r := &Router{}
	i := 0
	judge := func(up, down int64, ended bool) {
		i++
		fe := &flowEntry{r: r}
		fe.up.Store(up)
		fe.down.Store(down)
		w := h.watch(a, fmt.Sprint("host", i), fe)
		if ended {
			w.judge(true)
		} else {
			time.Sleep(80 * time.Millisecond) // the timer judges
		}
		w.judge(true) // judged once only
	}
	h.reset(a)
	judge(10, 0, false) // sent, no answer in time: fail
	judge(10, 5, false) // answered: ok
	judge(0, 0, false)  // never sent: not judged
	judge(10, 0, true)  // ended without an answer: fail
	judge(0, 0, true)   // ended silent: not judged
	if f, n := h.Recent(time.Minute); f != 2 || n != 3 {
		t.Fatalf("recent %d/%d, want 2/3", f, n)
	}
	h.reset(b)
	if _, n := h.Recent(time.Minute); n != 0 {
		t.Fatal("a new engine starts clean")
	}
}
