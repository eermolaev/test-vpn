package flowrouter

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/eermolaev/test-vpn/core/engine"
)

// DefaultAnswerTimeout is how long a tunneled TCP flow that has sent data
// may wait for the first byte back before it counts as failed.
const DefaultAnswerTimeout = 10 * time.Second

// FlowHealth judges the active engine by the apps' own traffic: a tunneled
// TCP flow that sent data and got nothing back within the answer timeout (or
// could not be opened) is a failure, one that got an answer is a success.
// It catches tunnels that pass the DNS health check now and then while most
// connections hang, e.g. when the path to the server drops most handshakes.
type FlowHealth struct {
	// AnswerTimeout overrides DefaultAnswerTimeout (tests). Set before use.
	AnswerTimeout time.Duration

	mu     sync.Mutex
	eng    engine.Engine // outcomes of flows of other engines are ignored
	events []flowEvent
}

type flowEvent struct {
	at  time.Time
	dst string // host name, or the address when unknown
	ok  bool
}

const maxFlowEvents = 256

// reset starts counting for engine e.
func (h *FlowHealth) reset(e engine.Engine) {
	h.mu.Lock()
	h.eng, h.events = e, nil
	h.mu.Unlock()
}

func (h *FlowHealth) record(e engine.Engine, dst string, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e == nil || e != h.eng {
		return
	}
	h.events = append(h.events, flowEvent{time.Now(), dst, ok})
	if len(h.events) > maxFlowEvents {
		h.events = h.events[len(h.events)-maxFlowEvents:]
	}
}

// Recent returns how many destinations reached through the current engine
// within the last window got no answer at all, out of all judged ones.
// Counting destinations rather than connections keeps one dead host that an
// app retries again and again from outweighing the working ones.
func (h *FlowHealth) Recent(window time.Duration) (failed, total int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	since := time.Now().Add(-window)
	answered := map[string]bool{}
	for _, ev := range h.events {
		if !ev.at.Before(since) {
			answered[ev.dst] = answered[ev.dst] || ev.ok
		}
	}
	for _, ok := range answered {
		if !ok {
			failed++
		}
	}
	return failed, len(answered)
}

// answerWatch decides once whether a tunneled flow was answered.
type answerWatch struct {
	h     *FlowHealth
	e     engine.Engine
	dst   string
	fe    *flowEntry
	done  atomic.Bool
	timer *time.Timer
}

func (h *FlowHealth) watch(e engine.Engine, dst string, fe *flowEntry) *answerWatch {
	w := &answerWatch{h: h, e: e, dst: dst, fe: fe}
	d := h.AnswerTimeout
	if d <= 0 {
		d = DefaultAnswerTimeout
	}
	w.timer = time.AfterFunc(d, func() { w.judge(false) })
	return w
}

// judge records the outcome: answered flows succeed; flows that sent data
// without an answer fail at the timeout or when they end. A flow that never
// sent anything says nothing about the tunnel.
func (w *answerWatch) judge(ended bool) {
	if ended {
		w.timer.Stop()
	}
	switch {
	case w.fe.down.Load() > 0:
		if w.done.CompareAndSwap(false, true) {
			w.h.record(w.e, w.dst, true)
		}
	case w.fe.up.Load() > 0:
		if w.done.CompareAndSwap(false, true) {
			w.h.record(w.e, w.dst, false)
		}
	}
}
