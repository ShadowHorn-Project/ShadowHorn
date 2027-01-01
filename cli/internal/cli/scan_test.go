package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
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

func TestCmdScanAutoPromptsAndSavesOnStaleConfigPassword(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["password"] != "NewWebPass!2026" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "Invalid credentials"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "fresh-tok", "must_change_password": false})
		case "/api/osint/username-hunt":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"result": map[string]any{
					"username":              "torvalds",
					"total_found":           1,
					"total_checked":         454,
					"high_confidence_found": 1,
					"elapsed_seconds":       0.9,
					"found_profiles": []map[string]any{
						{"site": "GitHub", "category": "Developer", "verification": "json_api", "url": "https://github.com/torvalds"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	home := t.TempDir()
	var out, errBuf bytes.Buffer
	app := &App{
		HomeDir: home,
		In:      strings.NewReader("NewWebPass!2026\n"),
		Out:     &out,
		Err:     &errBuf,
	}

	if err := app.Run(context.Background(), []string{"scan", "torvalds", "--url", srv.URL}); err != nil {
		t.Fatalf("expected scan to recover via interactive prompt, got error: %v", err)
	}
	if !strings.Contains(out.String(), "GitHub") {
		t.Fatalf("expected scan results after re-auth, got:\n%s", out.String())
	}
}

func TestCmdLoginSavesCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["username"] == "shadowhorn" && body["password"] == "MyWebPass!99" {
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok99", "must_change_password": false})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	home := t.TempDir()
	var out bytes.Buffer
	app := &App{
		HomeDir: home,
		In:      strings.NewReader(""),
		Out:     &out,
		Err:     &bytes.Buffer{},
	}
	if err := app.Run(context.Background(), []string{"login", "--url", srv.URL, "--user", "shadowhorn", "--pass", "MyWebPass!99"}); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if !strings.Contains(out.String(), "synced CLI credentials") {
		t.Fatalf("unexpected login output: %s", out.String())
	}
}

func TestCmdScanUsernameStreamsLiveHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok-stream", "must_change_password": false})
		case "/api/osint/username-hunt/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			writeEv := func(ev map[string]any) {
				b, _ := json.Marshal(ev)
				_, _ = w.Write([]byte("data: " + string(b) + "\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
			}
			writeEv(map[string]any{"type": "start", "username": "torvalds", "total_sites": 2})
			writeEv(map[string]any{
				"type": "hit", "checked": 1, "total": 2, "found": 1,
				"profile": map[string]any{
					"site": "GitHub", "category": "Developer", "verification": "json_api",
					"confidence": "high", "url": "https://github.com/torvalds",
					"metadata": map[string]any{"location": "Portland, OR"},
				},
			})
			writeEv(map[string]any{
				"type": "done",
				"result": map[string]any{
					"username": "torvalds", "total_checked": 2, "total_found": 1,
					"high_confidence_found": 1, "elapsed_seconds": 0.42,
					"pivots": map[string]any{"locations": []string{"Portland, OR"}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var out bytes.Buffer
	app := &App{
		HomeDir: t.TempDir(),
		Build:   BuildInfo{Version: "v1.2.2"},
		In:      strings.NewReader(""),
		Out:     &out,
		Err:     &bytes.Buffer{},
	}
	if err := app.Run(context.Background(), []string{"scan", "torvalds", "--url", srv.URL, "--user", "shadowhorn", "--pass", "kali"}); err != nil {
		t.Fatalf("streaming scan failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{"SHADOWHORN", "[+]", "API ", "HIGH", "GitHub", "Portland, OR", "1 found", "Tree Graph"} {
		if !strings.Contains(got, want) {
			t.Fatalf("streaming scan output missing %q:\n%s", want, got)
		}
	}
	// Verify fixed column alignment (URLs must align at the exact same column across varying platform lengths)
	var buf bytes.Buffer
	st := ansiStyle{enabled: true}
	printUsernameTableHeader(&buf, st)
	printUsernameHitLine(&buf, st, map[string]any{"site": "GitHub", "category": "Developer", "verification": "json_api", "confidence": "high", "url": "https://github.com/torvalds"}, "torvalds")
	printUsernameHitLine(&buf, st, map[string]any{"site": "Freedesktop GitLab", "category": "Social", "verification": "html_meta", "confidence": "medium", "url": "https://gitlab.freedesktop.org/torvalds"}, "torvalds")
	stripANSI := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}
	col1 := strings.Index(stripANSI.ReplaceAllString(lines[2], ""), "https://")
	col2 := strings.Index(stripANSI.ReplaceAllString(lines[3], ""), "https://")
	if col1 <= 0 || col1 != col2 {
		t.Fatalf("URL columns misaligned under ANSI colors: col1=%d col2=%d\n%s", col1, col2, stripANSI.ReplaceAllString(buf.String(), ""))
	}
}

func TestCmdScanFlagsFastHighOnlyAndOut(t *testing.T) {
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok-fast", "must_change_password": false})
		case "/api/osint/username-hunt/stream":
			_ = json.NewDecoder(r.Body).Decode(&gotPayload)
			w.Header().Set("Content-Type", "text/event-stream")
			writeEv := func(ev map[string]any) {
				b, _ := json.Marshal(ev)
				_, _ = w.Write([]byte("data: " + string(b) + "\n\n"))
			}
			writeEv(map[string]any{"type": "start", "username": "torvalds", "total_sites": 96})
			writeEv(map[string]any{
				"type": "hit", "checked": 1, "total": 96, "found": 1,
				"profile": map[string]any{
					"site": "GitHub", "category": "Developer", "verification": "json_api",
					"confidence": "high", "url": "https://github.com/torvalds",
				},
			})
			writeEv(map[string]any{
				"type": "done",
				"result": map[string]any{
					"username": "torvalds", "total_checked": 96, "total_found": 1,
					"high_confidence_found": 1, "elapsed_seconds": 2.1,
					"found_profiles": []map[string]any{
						{"site": "GitHub", "category": "Developer", "verification": "json_api", "confidence": "high", "url": "https://github.com/torvalds"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	outFile := t.TempDir() + "/torvalds_report.json"
	var out bytes.Buffer
	app := &App{
		HomeDir: t.TempDir(),
		In:      strings.NewReader(""),
		Out:     &out,
		Err:     &bytes.Buffer{},
	}
	err := app.Run(context.Background(), []string{
		"scan", "torvalds", "--fast", "--high-only", "--out", outFile,
		"--url", srv.URL, "--user", "shadowhorn", "--pass", "kali",
	})
	if err != nil {
		t.Fatalf("fast scan with --out failed: %v", err)
	}
	if gotPayload["fast_only"] != true || gotPayload["high_only"] != true {
		t.Fatalf("expected fast_only=true and high_only=true in payload, got %#v", gotPayload)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("expected JSON report at %s, got err: %v", outFile, err)
	}
	var saved map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("invalid JSON in %s: %v", outFile, err)
	}
	if saved["username"] != "torvalds" {
		t.Fatalf("unexpected saved JSON report: %#v", saved)
	}
}
