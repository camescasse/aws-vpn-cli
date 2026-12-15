package cli

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// EnvBrowser optionally overrides the command used to open SAML authentication
// URLs in the user's desktop session.
const EnvBrowser = "AWS_VPN_CLI_BROWSER"

// openBrowserFn is injectable for unit tests.
var openBrowserFn = openBrowserOS

// OpenBrowser opens targetURL in the unprivileged user's default browser (or
// the command specified by AWS_VPN_CLI_BROWSER).
func OpenBrowser(targetURL string) error {
	trimmed := strings.TrimSpace(targetURL)
	if trimmed == "" {
		return errors.New("browser URL must not be empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return fmt.Errorf("refusing to open non-HTTP(S) URL %q", targetURL)
	}
	return openBrowserFn(trimmed)
}

func openBrowserOS(targetURL string) error {
	var cmd *exec.Cmd

	if custom := strings.TrimSpace(os.Getenv(EnvBrowser)); custom != "" {
		if fi, err := os.Stat(custom); err == nil && !fi.IsDir() {
			cmd = exec.Command(custom, targetURL)
		} else {
			parts := strings.Fields(custom)
			if len(parts) == 0 {
				return fmt.Errorf("invalid %s value", EnvBrowser)
			}
			args := append(parts[1:], targetURL)
			cmd = exec.Command(parts[0], args...)
		}
	} else {
		switch runtime.GOOS {
		case "darwin":
			cmd = exec.Command("open", targetURL)
		default:
			cmd = exec.Command("xdg-open", targetURL)
		}
	}

	// Keep desktop browser diagnostics from polluting CLI stdout/stderr.
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch browser: %w", err)
	}
	// Reap child process asynchronously so the CLI does not block waiting for
	// the browser window to close or leave a zombie behind.
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}
