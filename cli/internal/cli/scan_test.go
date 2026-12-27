package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassifyTarget(t *testing.T) {
	cases := []struct {
		in       string
		wantKind string
		wantVal  string
	}{
		{"@torvalds", "username", "torvalds"},
		{"alice@example.org", "email", "alice@example.org"},
		{"https://nmap.org/book", "domain", "nmap.org"},
		{"1[.]1[.]1[.]1", "domain", "1.1.1.1"},
		{"cve-2021-44228", "ioc", "CVE-2021-44228"},
		{"44d88612fea8a8f36de82e1278abb02f", "ioc", "44d88612fea8a8f36de82e1278abb02f"},
	}
	for _, tc := range cases {
		k, v := ClassifyTarget(tc.in)
		if k != tc.wantKind || v != tc.wantVal {
			t.Errorf("ClassifyTarget(%q) = (%q, %q), want (%q, %q)", tc.in, k, v, tc.wantKind, tc.wantVal)
		}
	}
}

func TestCmdScanUsernameAndOpenGraph(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/login":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok123", "must_change_password": false})
		case "/api/osint/username-hunt":
			if r.Header.Get("Authorization") != "Bearer tok123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"result": map[string]any{
					"username":              "torvalds",
					"total_found":           2,
					"total_checked":         380,
					"high_confidence_found": 2,
					"elapsed_seconds":       1.2,
					"found_profiles": []map[string]any{
						{"site": "GitHub", "category": "Developer", "verification": "json_api", "url": "https://github.com/torvalds"},
						{"site": "Reddit", "category": "Social", "verification": "json_api", "url": "https://reddit.com/user/torvalds"},
					},
					"pivots": map[string]any{"emails": []string{"torvalds@linux-foundation.org"}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var out bytes.Buffer
	var openedURL string
	app := &App{
		HomeDir: t.TempDir(),
		Out:     &out,
		Err:     &bytes.Buffer{},
		OpenFunc: func(u string) error {
			openedURL = u
			return nil
		},
	}

	err := app.Run(context.Background(), []string{"scan", "torvalds", "--url", srv.URL, "--user", "kali", "--pass", "kali", "--open"})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "GitHub") || !strings.Contains(got, "torvalds@linux-foundation.org") {
		t.Fatalf("unexpected scan output:\n%s", got)
	}
	if !strings.Contains(openedURL, "/node-visualization?recon=username&target=torvalds") {
		t.Fatalf("expected graph deep-link to open, got %q", openedURL)
	}
}

func TestCmdProfileOpenLinkedCase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/profiler/run":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"profile": map[string]any{
					"id":              "prof_abc123",
					"target":          "nmap.org",
					"elapsed_seconds": 3.4,
					"ai_assessment":   "Public scan target with open SSH.",
					"ai_model_used":   "gemini:gemini-2.5-flash",
					"graph":           map[string]any{"node_count": 12, "edge_count": 11},
					"correlation": map[string]any{
						"risk_level": "MEDIUM",
						"risk_score": 40,
						"entities":   map[string]any{"accounts_total": 0, "ips": []string{"45.33.32.156"}},
					},
				},
			})
		case "/api/profiler/profiles/prof_abc123/create-case":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"case":   map[string]any{"id": "case_xyz789"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var out bytes.Buffer
	var openedURL string
	app := &App{
		HomeDir: t.TempDir(),
		Out:     &out,
		Err:     &bytes.Buffer{},
		OpenFunc: func(u string) error {
			openedURL = u
			return nil
		},
	}

	err := app.Run(context.Background(), []string{"profile", "nmap.org", "--url", srv.URL, "--token", "jwt-demo", "--open"})
	if err != nil {
		t.Fatalf("profile failed: %v", err)
	}
	if !strings.Contains(out.String(), "Public scan target") {
		t.Fatalf("expected AI brief in output:\n%s", out.String())
	}
	if !strings.Contains(openedURL, "/node-visualization?case=case_xyz789") {
		t.Fatalf("expected linked graph case URL, got %q", openedURL)
	}
}
