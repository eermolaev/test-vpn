package speedtest

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
)

// HistoryPath is the history file, shared with the standalone netspeed: one JSON result per line.
func HistoryPath() (string, error) {
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "netspeed", "history.jsonl"), nil
}

// AppendHistory saves a result without the IP address.
func AppendHistory(r Result) error {
	r.Client.IP = ""
	p, err := HistoryPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadHistory returns saved results, oldest first; damaged lines are skipped.
func LoadHistory() []Result {
	p, err := HistoryPath()
	if err != nil {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Result
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var r Result
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}
