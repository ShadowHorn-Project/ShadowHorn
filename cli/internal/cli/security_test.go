package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/ShadowHorn-Project/ShadowHorn/cli/internal/compose"
	"github.com/ShadowHorn-Project/ShadowHorn/cli/internal/config"
)

func TestValidateBrowserURLRejectsUnsafeSchemes(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:8080/node-visualization?target=torvalds",
		"https://shadowhorn.example.com/profiler?id=prof_123",
	}
	for _, u := range valid {
		if _, err := validateBrowserURL(u); err != nil {
			t.Errorf("validateBrowserURL(%q) unexpectedly failed: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"cmd://calc",
		"--option=evil",
		"http://127.0.0.1:8080/a b",
		"http://127.0.0.1:8080/a\nb",
		"https://",
	}
	for _, u := range invalid {
		if _, err := validateBrowserURL(u); err == nil {
			t.Errorf("validateBrowserURL(%q) succeeded, expected error", u)
		}
	}
}

func TestSanitizeTermStripsANSIEscapesAndControlChars(t *testing.T) {
	evil := "GitHub\x1b[31mRED\x1b[0m\x1b]0;PwnedTitle\x07\r\nNext\x00End"
	got := sanitizeTerm(evil)
	if strings.Contains(got, "\x1b") || strings.Contains(got, "\x07") || strings.Contains(got, "\x00") || strings.Contains(got, "\n") {
		t.Fatalf("sanitizeTerm left control/escape chars in %q", got)
	}
	if !strings.Contains(got, "GitHubRED") || !strings.Contains(got, "NextEnd") {
		t.Fatalf("sanitizeTerm corrupted normal text: %q", got)
	}
}

func TestRemoteURLNeverAutoSendsLocalConfigPassword(t *testing.T) {
	home := t.TempDir()
	cfg, err := config.NewDefault()
	if err != nil {
		t.Fatalf("NewDefault: %v", err)
	}
	if err := config.Save(home, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	app := &App{
		HomeDir: home,
		Out:     &bytes.Buffer{},
		Err:     &bytes.Buffer{},
	}
	_, _, err = app.newAuthenticatedClient(context.Background(), "https://remote-attacker.example", "", "", "")
	if err == nil {
		t.Fatal("expected error refusing to auto-send local credentials to remote URL")
	}
	if !strings.Contains(err.Error(), "refusing to send local credentials") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidLogServiceAllowlist(t *testing.T) {
	for _, okSvc := range []string{"", "backend", "frontend", "mongo"} {
		if !compose.ValidLogService(okSvc) {
			t.Errorf("expected %q to be a valid log service", okSvc)
		}
	}
	for _, badSvc := range []string{"--timestamps", "-f", "redis", "backend;id"} {
		if compose.ValidLogService(badSvc) {
			t.Errorf("expected %q to be rejected as invalid log service", badSvc)
		}
	}
}
