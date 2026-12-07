//go:build !(darwin && !ios) && !linux && !windows

package procinfo

func readSockets(string) ([]socket, error) { return nil, ErrUnsupported }

func processInfo(int) Process { return Process{} }

func socketOwner(socket) int { return 0 }
