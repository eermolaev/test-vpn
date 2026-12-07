// Command guidev serves the desktop page in a normal browser for layout work,
// either against the real daemon or against a fake one (-fake):
//
//	go run ./internal/guidev -fake    # then open http://127.0.0.1:8765
package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"

	"github.com/eermolaev/test-vpn/core/gui"
	"github.com/eermolaev/test-vpn/core/ipc"
	"github.com/eermolaev/test-vpn/core/tui"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8765", "listen address")
	fake := flag.Bool("fake", false, "use a fake daemon")
	flag.Parse()
	svc := &gui.Service{Dial: func() (tui.Backend, func(), error) {
		if *fake {
			return gui.NewFakeBackend(), func() {}, nil
		}
		c, err := ipc.Dial(ipc.DefaultSocket)
		if err != nil {
			return nil, nil, err
		}
		return &tui.IPCBackend{C: c}, func() { c.Close() }, nil
	}}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, gui.Page)
	})
	http.HandleFunc("/flow", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, gui.FlowPage)
	})
	http.HandleFunc("/call", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			Args   string `json:"args"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := svc.Call(context.Background(), req.Method, json.RawMessage(req.Args))
		out := map[string]any{"ok": err == nil, "value": res}
		if err != nil {
			out["value"] = err.Error()
		}
		json.NewEncoder(w).Encode(out)
	})
	log.Printf("open http://%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}
