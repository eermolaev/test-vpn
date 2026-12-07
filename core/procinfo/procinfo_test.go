package procinfo

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestMatch(t *testing.T) {
	socs := []socket{
		{local: netip.MustParseAddrPort("0.0.0.0:5000"), pid: 10},
		{local: netip.MustParseAddrPort("10.0.0.2:5000"), pid: 20},
		{local: netip.MustParseAddrPort("[::]:6000"), pid: 30},
		{local: netip.MustParseAddrPort("127.0.0.1:7000"), pid: 40},
	}
	for addr, want := range map[string]int{
		"10.0.0.2:5000":  20, // exact beats wildcard
		"10.0.0.9:5000":  10,
		"10.0.0.2:6000":  30,
		"10.0.0.2:7000":  0, // bound to another address
		"10.0.0.2:65000": 0,
	} {
		if got, _ := match(socs, netip.MustParseAddrPort(addr)); got.pid != want {
			t.Errorf("match(%s) = %d, want %d", addr, got.pid, want)
		}
	}
}

func TestAppName(t *testing.T) {
	for _, c := range []struct{ path, name, want string }{
		{"/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper", "Google Chrome Helper", "Google Chrome"},
		{"/Applications/Safari.app/Contents/MacOS/Safari", "Safari", ""},
		{"/usr/bin/curl", "curl", ""},
		{`C:\Program Files\x\x.exe`, "x.exe", ""},
	} {
		if got := appName(c.path, c.name); got != c.want {
			t.Errorf("appName(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}

func TestResolverCache(t *testing.T) {
	now := time.Unix(1000, 0)
	reads := 0
	socs := []socket{{local: netip.MustParseAddrPort("10.0.0.2:5000"), pid: 7}}
	r := &Resolver{
		now:  func() time.Time { return now },
		read: func(string) ([]socket, error) { reads++; return socs, nil },
		info: func(pid int) Process { return Process{Name: "app"} },
	}
	p, err := r.Lookup("quic", netip.MustParseAddrPort("10.0.0.2:5000"))
	if err != nil || p.PID != 7 || p.Name != "app" {
		t.Fatalf("lookup: %+v %v", p, err)
	}
	r.Lookup("udp", netip.MustParseAddrPort("10.0.0.2:5000"))
	if reads != 1 {
		t.Fatalf("a fresh table must be reused, reads=%d", reads)
	}
	// A miss re-reads a table older than tableRetry, once.
	now = now.Add(50 * time.Millisecond)
	if _, err := r.Lookup("udp", netip.MustParseAddrPort("10.0.0.2:5001")); err == nil || reads != 2 {
		t.Fatalf("miss: err=%v reads=%d", err, reads)
	}
}

// TestLookupOwnSocket checks the real socket tables: a connection opened by
// the test must be attributed to the test process.
func TestLookupOwnSocket(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("unsupported")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	conns := []struct {
		proto string
		addr  net.Addr
	}{{"tcp", c.LocalAddr()}, {"quic", u.LocalAddr()}}
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil { // no IPv6: skip that case
		defer ln6.Close()
		if c6, err := net.Dial("tcp6", ln6.Addr().String()); err == nil {
			defer c6.Close()
			conns = append(conns, struct {
				proto string
				addr  net.Addr
			}{"tcp", c6.LocalAddr()})
		}
	}

	self, _ := os.Executable()
	for _, c := range conns {
		proto := c.proto
		ap := netip.MustParseAddrPort(c.addr.String())
		p, err := NewResolver().Lookup(proto, ap)
		if err != nil {
			t.Fatalf("%s %v: %v", proto, ap, err)
		}
		if p.PID != os.Getpid() || p.Name == "" {
			t.Fatalf("%s %v: got %+v, want pid %d (%s)", proto, ap, p, os.Getpid(), self)
		}
		t.Logf("%s %v → %+v", proto, ap, *p)
	}
}
