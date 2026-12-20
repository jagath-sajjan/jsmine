package tui

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// CopyToClipboard writes text to the system clipboard using standard platform
// utilities (no cgo or extra dependencies).
func CopyToClipboard(text string) error {
	var (
		cmdName string
		args    []string
	)
	switch runtime.GOOS {
	case "darwin":
		cmdName = "pbcopy"
	case "windows":
		cmdName = "clip"
	default:
		if _, err := exec.LookPath("wl-copy"); err == nil {
			cmdName = "wl-copy"
		} else if _, err := exec.LookPath("xclip"); err == nil {
			cmdName = "xclip"
			args = []string{"-selection", "clipboard"}
		} else if _, err := exec.LookPath("xsel"); err == nil {
			cmdName = "xsel"
			args = []string{"--clipboard", "--input"}
		} else {
			return errors.New("no clipboard utility found (install wl-copy, xclip, or xsel)")
		}
	}
	cmd := exec.Command(cmdName, args...) // #nosec G204 -- fixed allowlisted utility names
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("clipboard %s: %w", cmdName, err)
	}
	return nil
}

// OpenLocation opens a safe local file path or HTTP(S) URL with the OS opener.
// It never invokes a shell and rejects unsupported schemes.
func OpenLocation(raw string) error {
	target := strings.TrimSpace(raw)
	if target == "" {
		return errors.New("no source location")
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil {
			return fmt.Errorf("invalid URL %q: %w", target, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("refusing to open unsupported scheme %q", scheme)
		}
	} else {
		if _, err := os.Stat(target); err != nil {
			return fmt.Errorf("file not found %q: %w", target, err)
		}
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target) // #nosec G204 -- validated path or http(s) URL, no shell
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target) // #nosec G204 -- validated target, no shell
	default:
		cmd = exec.Command("xdg-open", target) // #nosec G204 -- validated path or http(s) URL, no shell
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open location: %w", err)
	}
	return nil
}
