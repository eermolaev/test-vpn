//go:build !windows

// Command testvpn-gui is the Windows window for the TestVPN service. On other
// systems use the terminal dashboard (testvpn).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "testvpn-gui runs on Windows only; use the terminal dashboard: testvpn")
	os.Exit(2)
}
