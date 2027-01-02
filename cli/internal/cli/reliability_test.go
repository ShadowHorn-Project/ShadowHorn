package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShadowHorn-Project/ShadowHorn/cli/internal/config"
)

func TestClassifyTargetURLWithAtSignNotEmail(t *testing.T) {
	cases := []struct {
		in       string
		wantKind string
		wantVal  string
	}{
		{"https://mastodon.social/@torvalds", "domain", "mastodon.social"},
		{"http://user@example.org/path", "domain", "example.org"},
		{"torvalds@linux-foundation.org", "email", "torvalds@linux-foundation.org"},
	}
	for _, tc := range cases {
		k, v := ClassifyTarget(tc.in)
		if k != tc.wantKind || v != tc.wantVal {
			t.Errorf("ClassifyTarget(%q) = (%q, %q), want (%q, %q)", tc.in, k, v, tc.wantKind, tc.wantVal)
		}
	}
}

func TestTruncateStrRuneSafe(t *testing.T) {
	// Multi-byte UTF-8 characters must never be split mid-rune.
	s := "🔥αβγδεζηθικλμ"
	got := truncateStr(s, 6)
	if got != "🔥αβ..." {
		t.Fatalf("truncateStr(%q, 6) = %q, want %q", s, got, "🔥αβ...")
	}
}

func TestReorderLogsFlagsSupportsTrailingFollow(t *testing.T) {
	got := reorderLogsFlags([]string{"backend", "-f", "--tail", "50"})
	want := []string{"-f", "--tail", "50", "backend"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("reorderLogsFlags got %v, want %v", got, want)
	}
}

func TestIPv6URLFormattingInConfig(t *testing.T) {
	cfg, err := config.NewDefault()
	if err != nil {
		t.Fatalf("NewDefault: %v", err)
	}
	cfg.BindAddress = "::1"
	if got := cfg.UIURL(); got != "http://[::1]:8080" {
		t.Fatalf("UIURL() = %q, want http://[::1]:8080", got)
	}
	if got := cfg.HealthURL(); got != "http://[::1]:5000/api/health" {
		t.Fatalf("HealthURL() = %q, want http://[::1]:5000/api/health", got)
	}
}

func TestScanOutFlagWorksInJSONMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/osint/domain-recon" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"result": map[string]any{"target": "example.com", "summary": map[string]any{}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	outFile := filepath.Join(t.TempDir(), "report.json")
	var out bytes.Buffer
	app := &App{
		HomeDir: t.TempDir(),
		Out:     &out,
		Err:     &bytes.Buffer{},
	}
	err := app.Run(context.Background(), []string{"scan", "example.com", "--json", "--out", outFile, "--url", srv.URL, "--token", "tok"})
	if err != nil {
		t.Fatalf("scan --json --out failed: %v", err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("expected --out file in --json mode, read err: %v", err)
	}
	if !strings.Contains(string(raw), "example.com") {
		t.Fatalf("unexpected --out file content: %s", string(raw))
	}
}
