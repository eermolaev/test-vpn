// Command testvpn-gui is the Windows window and tray icon for the TestVPN
// service. It is a client of the same daemon socket as the terminal
// dashboard: closing it, or quitting it from the tray, leaves the VPN as it
// is.
//
//	testvpn-gui          open the window (and the tray icon)
//	testvpn-gui --tray   start with the tray icon only (used at logon)
//
// Build it with -ldflags -H=windowsgui so that no console window opens.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"fyne.io/systray"
	webview2 "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/gui"
	"github.com/eermolaev/test-vpn/core/ipc"
	"github.com/eermolaev/test-vpn/core/tui"
	"github.com/eermolaev/test-vpn/core/tunnel"
)

const (
	appName    = "TestVPN"
	mutexName  = `Local\TestVPN-GUI`
	openEvent  = `Local\TestVPN-GUI-Open`
	runKey     = `Software\Microsoft\Windows\CurrentVersion\Run`
	baseWidth  = 1060 // window size at 96 DPI
	baseHeight = 720
)

var (
	user32                         = windows.NewLazySystemDLL("user32.dll")
	procShowWindow                 = user32.NewProc("ShowWindow")
	procSetForegroundWindow        = user32.NewProc("SetForegroundWindow")
	procAllowSetForeground         = user32.NewProc("AllowSetForegroundWindow")
	procGetDpiForSystem            = user32.NewProc("GetDpiForSystem")
	procIsIconic                   = user32.NewProc("IsIconic")
	procSetDpiAwarenessContext     = user32.NewProc("SetProcessDpiAwarenessContext")
	procCreateIconFromResource     = user32.NewProc("CreateIconFromResourceEx")
	procSendMessage                = user32.NewProc("SendMessageW")
	webView2DownloadHint           = "Не найден Microsoft Edge WebView2 Runtime.\n\nУстановите его: https://go.microsoft.com/fwlink/p/?LinkId=2124703"
	asfwAny                    int = -1
)

func main() {
	trayOnly := flag.Bool("tray", false, "start with the tray icon only")
	flag.Parse()

	// Sharp text on scaled displays (the exe has no manifest).
	if procSetDpiAwarenessContext.Find() == nil {
		procSetDpiAwarenessContext.Call(dpiPerMonitorV2)
	}

	// One instance per user: a second start asks the first to show its window.
	name, _ := windows.UTF16PtrFromString(mutexName)
	mu, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		signalFirstInstance()
		return
	}
	defer windows.CloseHandle(mu)
	writeIconFile()

	a := &app{svc: &gui.Service{Dial: dial, Autostart: runAtLogon{}}}
	go a.waitForOpenRequests()
	if !*trayOnly {
		a.open()
	}
	systray.Run(a.trayReady, a.trayExit)
}

func dial() (tui.Backend, func(), error) {
	c, err := ipc.Dial(ipc.DefaultSocket)
	if err != nil {
		return nil, nil, err
	}
	return &tui.IPCBackend{C: c, GeoIPDir: userDataDir()}, func() { c.Close() }, nil
}

// userDataDir matches the terminal dashboard (GeoIP database cache).
func userDataDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, appName)
}

func signalFirstInstance() {
	procAllowSetForeground.Call(uintptr(asfwAny))
	name, _ := windows.UTF16PtrFromString(openEvent)
	h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if err != nil {
		return
	}
	windows.SetEvent(h)
	windows.CloseHandle(h)
}

type app struct {
	svc *gui.Service

	mu      sync.Mutex
	win     webview2.WebView // non-nil while the window is open
	opening bool

	toggle, state *systray.MenuItem
	connected     bool // desired state, for the toggle item
}

func (a *app) waitForOpenRequests() {
	name, _ := windows.UTF16PtrFromString(openEvent)
	h, err := windows.CreateEvent(nil, 0, 0, name)
	if err != nil {
		return
	}
	for {
		if ev, _ := windows.WaitForSingleObject(h, windows.INFINITE); ev == windows.WAIT_OBJECT_0 {
			a.open()
		}
	}
}

// open shows the window, creating it on its own UI thread if it is closed.
func (a *app) open() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.win != nil {
		hwnd := uintptr(a.win.Window())
		if r, _, _ := procIsIconic.Call(hwnd); r != 0 {
			procShowWindow.Call(hwnd, 9) // SW_RESTORE
		}
		procSetForegroundWindow.Call(hwnd)
		return
	}
	if a.opening {
		return
	}
	a.opening = true
	go a.runWindow()
}

func (a *app) runWindow() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dpi := uint(96)
	if procGetDpiForSystem.Find() == nil {
		if r, _, _ := procGetDpiForSystem.Call(); r != 0 {
			dpi = uint(r)
		}
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		// The default data folder is next to the exe, which is not writable
		// in Program Files.
		DataPath: filepath.Join(localAppData(), appName, "WebView2"),
		WindowOptions: webview2.WindowOptions{
			Title:  appName,
			Width:  baseWidth * dpi / 96,
			Height: baseHeight * dpi / 96,
			Center: true,
		},
	})
	if w == nil {
		a.mu.Lock()
		a.opening = false
		a.mu.Unlock()
		message(webView2DownloadHint, windows.MB_ICONERROR)
		return
	}
	w.SetSize(int(720*dpi/96), int(480*dpi/96), webview2.HintMin)
	setWindowIcon(uintptr(w.Window()), dpi)
	w.Bind("__send", func(id int, method, args string) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			res, err := a.svc.Call(ctx, method, json.RawMessage(args))
			js := gui.ReplyJS(id, res, err)
			w.Dispatch(func() { w.Eval(js) })
			if method == "connect" || method == "disconnect" || method == "reconnect" || method == "selectProfile" {
				go a.refreshTray()
			}
		}()
	})
	w.SetHtml(gui.Page)

	a.mu.Lock()
	a.win, a.opening = w, false
	a.mu.Unlock()

	w.Run() // returns when the window is closed

	a.mu.Lock()
	a.win = nil
	a.mu.Unlock()
}

// dpiPerMonitorV2 is DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4).
var dpiPerMonitorV2 = ^uintptr(3)

// setWindowIcon replaces the default window icon with the app icon.
func setWindowIcon(hwnd uintptr, dpi uint) {
	const wmSetIcon, iconSmall, iconBig = 0x0080, 0, 1
	for _, ic := range []struct {
		kind uintptr
		size int
	}{{iconSmall, 16}, {iconBig, 32}} {
		px := ic.size * int(dpi) / 96
		png := gui.IconPNG(gui.IconOn, px)
		h, _, _ := procCreateIconFromResource.Call(uintptr(unsafe.Pointer(&png[0])), uintptr(len(png)), 1, 0x00030000, uintptr(px), uintptr(px), 0)
		if h != 0 {
			procSendMessage.Call(hwnd, wmSetIcon, ic.kind, h)
		}
	}
}

// iconFile is where the app icon is kept for shortcuts (the exe has no icon
// resource).
func iconFile() string { return filepath.Join(localAppData(), appName, "testvpn.ico") }

func writeIconFile() {
	var pngs [][]byte
	for _, size := range []int{16, 24, 32, 48, 64, 128, 256} {
		pngs = append(pngs, gui.IconPNG(gui.IconOn, size))
	}
	ico := gui.ICO(pngs...)
	if old, err := os.ReadFile(iconFile()); err == nil && string(old) == string(ico) {
		return
	}
	os.MkdirAll(filepath.Dir(iconFile()), 0o755)
	os.WriteFile(iconFile(), ico, 0o644)
}

func localAppData() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return d
	}
	return os.TempDir()
}

func message(text string, flags uint32) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(appName)
	windows.MessageBox(0, t, c, flags)
}

// ---- tray -------------------------------------------------------------------

func (a *app) trayReady() {
	systray.SetIcon(gui.TrayIcon(gui.IconOff))
	systray.SetTooltip(appName)
	systray.SetOnTapped(a.open)

	open := systray.AddMenuItem("Открыть TestVPN", "")
	state := systray.AddMenuItem("Состояние неизвестно", "")
	state.Disable()
	systray.AddSeparator()
	toggle := systray.AddMenuItem("Подключить", "")
	a.mu.Lock()
	a.state, a.toggle = state, toggle
	a.mu.Unlock()
	systray.AddSeparator()
	quit := systray.AddMenuItem("Выход", "Закрыть значок; VPN продолжит работать")

	go func() {
		for {
			select {
			case <-open.ClickedCh:
				a.open()
			case <-toggle.ClickedCh:
				go a.toggleVPN()
			case <-quit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()
	go func() {
		for {
			a.refreshTray()
			time.Sleep(2 * time.Second)
		}
	}()
}

func (a *app) trayExit() {
	a.mu.Lock()
	if a.win != nil {
		a.win.Destroy()
	}
	a.mu.Unlock()
	a.svc.Close()
}

func (a *app) toggleVPN() {
	a.mu.Lock()
	cmd := "connect"
	if a.connected {
		cmd = "disconnect"
	}
	a.mu.Unlock()
	if _, err := a.svc.Call(context.Background(), cmd, nil); err != nil {
		message("Не удалось: "+err.Error(), windows.MB_ICONWARNING)
	}
	a.refreshTray()
}

var stateText = map[tunnel.State]string{
	tunnel.StateConnecting:   "Подключение…",
	tunnel.StateConnected:    "Подключено",
	tunnel.StateReconnecting: "Переподключение…",
	tunnel.StateFailed:       "Ошибка, трафик заблокирован",
	tunnel.StateStopped:      "Остановлено",
}

var (
	refreshMu sync.Mutex
	lastIcon  = gui.IconState(-1)
)

func (a *app) refreshTray() {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	a.mu.Lock()
	toggle, state := a.toggle, a.state
	a.mu.Unlock()
	if toggle == nil {
		return // the tray is not ready yet
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := a.svc.Call(ctx, "status", nil)
	icon, text := gui.IconOff, "Отключено"
	connected := false
	if err != nil {
		text = "Служба не отвечает"
	} else {
		st := res.(daemon.Status)
		connected = st.Connected
		if st.Connected {
			icon, text = gui.IconConnecting, "Подключение…"
			if st.Tunnel != nil {
				if t, ok := stateText[st.Tunnel.State]; ok {
					text = t
				}
				switch st.Tunnel.State {
				case tunnel.StateConnected:
					icon = gui.IconOn
				case tunnel.StateFailed:
					icon = gui.IconFailed
				}
			}
		}
		if st.Profile != nil {
			text += " · " + st.Profile.Name
		}
	}
	a.mu.Lock()
	a.connected = connected
	a.mu.Unlock()
	if icon != lastIcon {
		systray.SetIcon(gui.TrayIcon(icon))
		lastIcon = icon
	}
	systray.SetTooltip(appName + ": " + text)
	state.SetTitle(text)
	if connected {
		toggle.SetTitle("Отключить")
	} else {
		toggle.SetTitle("Подключить")
	}
	if err != nil {
		toggle.Disable()
	} else {
		toggle.Enable()
	}
}

// ---- start at logon ---------------------------------------------------------

// runAtLogon keeps a per-user Run entry that starts the tray icon at logon.
type runAtLogon struct{}

func (runAtLogon) command() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return `"` + exe + `" --tray`, nil
}

func (r runAtLogon) Enabled() (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false, nil
	}
	defer k.Close()
	v, _, err := k.GetStringValue(appName)
	return err == nil && v != "", nil
}

func (r runAtLogon) SetEnabled(on bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !on {
		if err := k.DeleteValue(appName); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	cmd, err := r.command()
	if err != nil {
		return err
	}
	return k.SetStringValue(appName, cmd)
}
