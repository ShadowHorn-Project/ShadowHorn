package cli

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// validateBrowserURL ensures only well-formed http/https URLs without control
// characters or whitespace can be passed to OS browser launchers.
func validateBrowserURL(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" || strings.ContainsAny(cleaned, "\r\n\t\x00 \"'") {
		return "", fmt.Errorf("invalid browser URL")
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return "", fmt.Errorf("parse browser URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("unsupported browser URL scheme %q (only http/https allowed)", u.Scheme)
	}
	return u.String(), nil
}

// openBrowser launches url in the user's default desktop browser on a
// best-effort basis. Headless Linux sessions without DISPLAY/WAYLAND_DISPLAY
// are skipped silently.
func openBrowser(rawURL string) error {
	safeURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", safeURL).Start()
	case "darwin":
		return exec.Command("open", "--", safeURL).Start()
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return nil
		}
		return exec.Command("xdg-open", "--", safeURL).Start()
	}
}
