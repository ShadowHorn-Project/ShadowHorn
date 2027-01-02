package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ShadowHorn-Project/ShadowHorn/cli/internal/config"
)

var (
	cveRe    = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)
	hashRe   = regexp.MustCompile(`(?i)^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
	ipv4Re   = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$`)
	domainRe = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	// Strip ANSI CSI, OSC, and other terminal escape sequences from untrusted remote OSINT fields.
	ansiEscRe = regexp.MustCompile(`\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])`)
)

// sanitizeTerm strips terminal escape sequences (CSI/OSC) and C0/C1 control characters
// from untrusted remote OSINT strings before rendering to stdout/stderr.
func sanitizeTerm(s string) string {
	if s == "" {
		return ""
	}
	cleaned := ansiEscRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isLocalDeploymentURL reports whether rawURL points to a local loopback or configured local bind host.
func isLocalDeploymentURL(rawURL string, cfg *config.Config) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if cfg != nil && cfg.BindAddress != "" {
		bind := strings.ToLower(strings.TrimSpace(cfg.BindAddress))
		if bind != "0.0.0.0" && bind != "::" && host == bind {
			return true
		}
	}
	return false
}

func refangCLI(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, "[.]", ".")
	s = strings.ReplaceAll(s, "(.)", ".")
	s = strings.ReplaceAll(s, "[:]", ":")
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "hxxps://") {
		s = "https://" + s[8:]
	} else if strings.HasPrefix(low, "hxxp://") {
		s = "http://" + s[7:]
	}
	return s
}

// ClassifyTarget determines the scan mode for an arbitrary CLI target.
func ClassifyTarget(raw string) (kind string, clean string) {
	s := refangCLI(raw)
	if s == "" {
		return "unknown", ""
	}
	if cveRe.MatchString(s) {
		return "ioc", strings.ToUpper(s)
	}
	if hashRe.MatchString(s) {
		return "ioc", strings.ToLower(s)
	}
	if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return "domain", strings.ToLower(u.Hostname())
		}
		return "domain", s
	}
	if strings.Contains(s, "@") && !strings.HasPrefix(s, "@") && !strings.Contains(s, " ") {
		return "email", strings.ToLower(s)
	}
	if ipv4Re.MatchString(s) {
		return "domain", s
	}
	if domainRe.MatchString(s) {
		return "domain", strings.ToLower(s)
	}
	return "username", strings.TrimPrefix(s, "@")
}

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func (a *App) resolveAPIBase(ctx context.Context, flagURL string) (string, *config.Config) {
	var cfg *config.Config
	if config.Exists(a.HomeDir) {
		loaded, err := config.Load(a.HomeDir)
		if err == nil {
			cfg = loaded
		} else if a.Err != nil {
			fmt.Fprintf(a.Err, "  Warning: could not load %s (%v); using default URL\n", config.ConfigPath(a.HomeDir), err)
		}
	}
	if u := strings.TrimRight(strings.TrimSpace(flagURL), "/"); u != "" {
		return u, cfg
	}
	if u := strings.TrimRight(strings.TrimSpace(os.Getenv("SHADOWHORN_URL")), "/"); u != "" {
		return u, cfg
	}
	if cfg != nil {
		return strings.TrimRight(a.liveUIURL(ctx, cfg), "/"), cfg
	}
	return "http://127.0.0.1:8080", nil
}

func backendFallbackURL(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	apiPort := cfg.APIPort
	if apiPort <= 0 {
		apiPort = config.DefaultAPIPort
	}
	host := cfg.BindAddress
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(apiPort))
}

func tryLogin(ctx context.Context, client *apiClient, baseURL, user, pass string) (token string, mustChange bool, statusCode int, err error) {
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		return "", false, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.http.Do(req)
	if err != nil {
		return "", false, 0, fmt.Errorf("cannot reach ShadowHorn at %s (%v)\nTip: run `shadowhorn start` first or pass --url <http://host:port>", baseURL, err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", false, resp.StatusCode, nil
	}
	var loginResp struct {
		Token              string `json:"token"`
		MustChangePassword bool   `json:"must_change_password"`
	}
	if err := json.Unmarshal(raw, &loginResp); err != nil || loginResp.Token == "" {
		return "", false, resp.StatusCode, errors.New("unexpected login response from ShadowHorn backend")
	}
	return loginResp.Token, loginResp.MustChangePassword, resp.StatusCode, nil
}

func (a *App) persistSyncedCredentials(cfg *config.Config, user, pass string) {
	if cfg == nil {
		return
	}
	cfg.Username = user
	cfg.InitialPassword = pass
	_ = config.Save(a.HomeDir, cfg)
}

func (a *App) cmdLogin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	apiURL := fs.String("url", "", "ShadowHorn URL (default: config or http://127.0.0.1:8080)")
	userFlag := fs.String("user", "", "ShadowHorn username")
	passFlag := fs.String("pass", "", "ShadowHorn password")
	if err := fs.Parse(args); err != nil {
		return err
	}

	baseURL, cfg := a.resolveAPIBase(ctx, *apiURL)
	user := strings.TrimSpace(*userFlag)
	if user == "" && cfg != nil {
		user = cfg.Username
	}
	if user == "" {
		user = config.DefaultUsername
	}
	pass := *passFlag

	reader := bufio.NewReader(a.In)
	if *userFlag == "" && a.In != nil {
		if ans := prompt(a.Out, reader, fmt.Sprintf("  Username [%s]: ", user)); ans != "" {
			user = ans
		}
	}
	if pass == "" {
		if a.In == nil {
			return errors.New("password required (pass --pass <password>)")
		}
		pass = prompt(a.Out, reader, fmt.Sprintf("  Password for %q: ", user))
	}
	if pass == "" {
		return errors.New("password cannot be empty")
	}

	client := &apiClient{
		baseURL: baseURL,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
	tok, mustChange, statusCode, err := tryLogin(ctx, client, baseURL, user, pass)
	if err != nil && strings.TrimSpace(*apiURL) == "" {
		if fb := backendFallbackURL(cfg); fb != "" && fb != baseURL {
			if tok2, mc2, sc2, err2 := tryLogin(ctx, client, fb, user, pass); err2 == nil {
				baseURL, tok, mustChange, statusCode, err = fb, tok2, mc2, sc2, nil
			}
		}
	}
	if err != nil {
		return err
	}
	if statusCode != http.StatusOK || tok == "" {
		return fmt.Errorf("login failed at %s (HTTP %d): invalid username or password", baseURL, statusCode)
	}
	if mustChange {
		return fmt.Errorf("account %q must change its initial password first at %s/login", user, baseURL)
	}

	if !isLocalDeploymentURL(baseURL, cfg) {
		fmt.Fprintf(a.Out, "  Authenticated as %q at remote ShadowHorn %s.\n", user, baseURL)
		fmt.Fprintf(a.Out, "  Note: local %s was NOT modified for a remote host.\n", config.ConfigPath(a.HomeDir))
		fmt.Fprintf(a.Out, "  Export SHADOWHORN_URL=%q and SHADOWHORN_TOKEN=<jwt> (or pass --token) for remote CLI commands.\n", baseURL)
		return nil
	}

	if cfg == nil {
		var genErr error
		cfg, genErr = config.NewDefault()
		if genErr != nil {
			return genErr
		}
	}
	if parsed, pErr := url.Parse(baseURL); pErr == nil && parsed.Port() != "" {
		var p int
		if _, scanErr := fmt.Sscanf(parsed.Port(), "%d", &p); scanErr == nil && p >= 1 && p <= 65535 && p != cfg.APIPort {
			cfg.Port = p
		}
	}
	a.persistSyncedCredentials(cfg, user, pass)
	fmt.Fprintf(a.Out, "  Authenticated as %q at %s and synced CLI credentials to %s\n", user, baseURL, config.ConfigPath(a.HomeDir))
	return nil
}

func (a *App) newAuthenticatedClient(ctx context.Context, flagURL, flagUser, flagPass, flagToken string) (*apiClient, string, error) {
	baseURL, cfg := a.resolveAPIBase(ctx, flagURL)
	uiBaseURL := baseURL
	client := &apiClient{
		baseURL: baseURL,
		http:    &http.Client{Timeout: 120 * time.Second},
	}

	if tok := strings.TrimSpace(flagToken); tok != "" {
		client.token = tok
		return client, uiBaseURL, nil
	}
	if tok := strings.TrimSpace(os.Getenv("SHADOWHORN_TOKEN")); tok != "" {
		client.token = tok
		return client, uiBaseURL, nil
	}

	localTarget := isLocalDeploymentURL(baseURL, cfg)
	explicitPass := flagPass != "" || os.Getenv("SHADOWHORN_PASS") != ""
	user := strings.TrimSpace(flagUser)
	if user == "" {
		user = strings.TrimSpace(os.Getenv("SHADOWHORN_USER"))
	}
	pass := flagPass
	if pass == "" {
		pass = os.Getenv("SHADOWHORN_PASS")
	}
	if localTarget {
		if user == "" && cfg != nil {
			user = cfg.Username
		}
		if pass == "" && cfg != nil {
			pass = cfg.InitialPassword
		}
		if user == "" {
			user = config.DefaultUsername
		}
		if pass == "" {
			pass = "ShadowHorn@2026"
		}
	} else {
		if user == "" {
			user = config.DefaultUsername
		}
		if pass == "" {
			return nil, uiBaseURL, fmt.Errorf("refusing to send local credentials to remote URL %s: pass --token / SHADOWHORN_TOKEN or --user/--pass", baseURL)
		}
	}

	tok, mustChange, statusCode, err := tryLogin(ctx, client, baseURL, user, pass)
	if err != nil && strings.TrimSpace(flagURL) == "" {
		if fb := backendFallbackURL(cfg); fb != "" && fb != baseURL {
			if tok2, mc2, sc2, err2 := tryLogin(ctx, client, fb, user, pass); err2 == nil {
				baseURL, tok, mustChange, statusCode, err = fb, tok2, mc2, sc2, nil
				client.baseURL = fb
			}
		}
	}
	if err != nil {
		return nil, uiBaseURL, err
	}

	// If saved config password is stale (e.g. user changed it in the Web UI),
	// prompt once interactively, verify, save to config.json (local targets only), and continue!
	if statusCode == http.StatusUnauthorized && localTarget && !explicitPass && a.In != nil {
		fmt.Fprintf(a.Err, "  Saved CLI password is out of sync with the Web UI at %s.\n", baseURL)
		reader := bufio.NewReader(a.In)
		entered := prompt(a.Err, reader, fmt.Sprintf("  Enter current password for %q (will be saved for CLI): ", user))
		if entered != "" {
			tok, mustChange, statusCode, err = tryLogin(ctx, client, baseURL, user, entered)
			if err != nil {
				return nil, uiBaseURL, err
			}
			if statusCode == http.StatusOK && tok != "" && !mustChange {
				a.persistSyncedCredentials(cfg, user, entered)
				fmt.Fprintf(a.Err, "  Synced CLI credentials to %s\n", config.ConfigPath(a.HomeDir))
			}
		}
	}

	if statusCode != http.StatusOK || tok == "" {
		return nil, uiBaseURL, fmt.Errorf("authentication failed at %s (HTTP %d): run `shadowhorn login` to sync your Web UI password, `shadowhorn creds reset` if forgotten, or pass --user/--pass", baseURL, statusCode)
	}
	if mustChange {
		return nil, uiBaseURL, fmt.Errorf("account %q requires password rotation first — log in at %s/login to set a new password", user, uiBaseURL)
	}
	client.token = tok
	return client, uiBaseURL, nil
}

func (c *apiClient) postJSON(ctx context.Context, path string, payload any) (map[string]any, int, error) {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return out, resp.StatusCode, nil
}

func (a *App) cmdScan(ctx context.Context, args []string, forceProfile bool) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(a.Err)

	scanType := fs.String("type", "auto", "Target type: auto, username, email, domain, ioc, profile")
	profileFlag := fs.Bool("profile", forceProfile, "Run full Unified Target Profile (chains all modules + AI brief)")
	fs.BoolVar(profileFlag, "p", forceProfile, "Run full Unified Target Profile")
	hint := fs.String("hint", "", "Optional 2nd clue for unified profile (email or domain)")
	categories := fs.String("categories", "", "Comma-separated categories for username hunt (e.g. Developer,Security)")
	fastOnly := fs.Bool("fast", false, "Ultra-fast API-only scan (96 JSON API platforms, zero HTML noise)")
	highOnly := fs.Bool("high-only", false, "Show only high-confidence / API-verified matches")
	outFile := fs.String("out", "", "Save full structured JSON results to a file while streaming live terminal output")
	openGraph := fs.Bool("open", false, "Correlate discovered entities and open the full interactive Entity Graph Case in your browser")
	correlateFlag := fs.Bool("correlate", false, "Chain cross-entity correlation (emails, domains, IPs, CVEs & relationships) after scan")
	rawFlag := fs.Bool("raw", false, "Skip automatic cross-entity correlation on --open and open raw module graph")
	asJSON := fs.Bool("json", false, "Print raw JSON output (for piping to jq/scripts)")
	noColor := fs.Bool("no-color", false, "Disable ANSI colors and live spinner")
	apiURL := fs.String("url", "", "ShadowHorn URL (default: config or http://127.0.0.1:8080)")
	user := fs.String("user", "", "ShadowHorn username (or SHADOWHORN_USER)")
	pass := fs.String("pass", "", "ShadowHorn password (or SHADOWHORN_PASS)")
	token := fs.String("token", "", "ShadowHorn JWT token (or SHADOWHORN_TOKEN)")

	// Support flags either before or after positional target:
	// e.g. `shadowhorn scan torvalds --open` OR `shadowhorn scan --open torvalds`
	reordered := reorderFlagsBeforePositional(args)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: shadowhorn scan <username|email|domain|ip|cve> [--fast] [--high-only] [--out file.json] [--profile] [--open] [--json]")
	}
	rawTarget := strings.TrimSpace(fs.Arg(0))

	mode := strings.ToLower(strings.TrimSpace(*scanType))
	if *profileFlag {
		mode = "profile"
	}
	detectedKind, cleanTarget := ClassifyTarget(rawTarget)
	if mode == "auto" {
		mode = detectedKind
	}
	if cleanTarget == "" {
		return fmt.Errorf("invalid target %q", rawTarget)
	}

	client, baseURL, err := a.newAuthenticatedClient(ctx, *apiURL, *user, *pass, *token)
	if err != nil {
		return err
	}

	st := newStyle(a.Out, *noColor || *asJSON)
	if !*asJSON {
		printCyberBanner(a.Out, st, a.Build.Version, cleanTarget, mode)
	}

	autoCorrelate := (*correlateFlag || *openGraph) && !*rawFlag && !*asJSON
	switch mode {
	case "profile":
		return a.runProfileScan(ctx, client, baseURL, cleanTarget, *hint, *openGraph, *asJSON, *outFile, st)
	case "username":
		return a.runUsernameScan(ctx, client, baseURL, cleanTarget, *categories, *fastOnly, *highOnly, *openGraph, autoCorrelate, *asJSON, *outFile, st)
	case "email":
		return a.runEmailScan(ctx, client, baseURL, cleanTarget, *openGraph, *asJSON, *outFile, st)
	case "domain":
		return a.runDomainScan(ctx, client, baseURL, cleanTarget, *openGraph, *asJSON, *outFile, st)
	case "ioc":
		return a.runIOCScan(ctx, client, baseURL, cleanTarget, *openGraph, *asJSON, *outFile, st)
	default:
		return fmt.Errorf("unsupported scan type %q (use auto, username, email, domain, ioc, or profile)", mode)
	}
}

// reorderFlagsBeforePositional lets users pass flags after the target argument
// (Go's stdlib flag stops parsing at the first non-flag arg).
func reorderFlagsBeforePositional(args []string) []string {
	valueFlags := map[string]bool{
		"--type": true, "-type": true,
		"--hint": true, "-hint": true,
		"--categories": true, "-categories": true,
		"--out": true, "-out": true,
		"--url": true, "-url": true,
		"--user": true, "-user": true,
		"--pass": true, "-pass": true,
		"--token": true, "-token": true,
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && valueFlags[arg] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, arg)
		}
	}
	return append(flags, pos...)
}

func (a *App) printJSONOut(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func formatHitMetaHint(m map[string]any, username string) string {
	meta, ok := m["metadata"].(map[string]any)
	if !ok || len(meta) == 0 {
		return ""
	}
	siteLow := strings.ToLower(strings.TrimSpace(fmt.Sprint(m["site"])))
	userLow := strings.ToLower(strings.TrimSpace(username))

	var parts []string
	if name := sanitizeTerm(strings.TrimSpace(fmt.Sprint(meta["display_name"]))); name != "" && name != "<nil>" {
		low := strings.ToLower(name)
		// Drop noisy boilerplate titles like "torvalds - Twitch" or "Disqus Profile - torvalds"
		noisy := low == userLow ||
			strings.Contains(low, "profile") ||
			strings.Contains(low, "pastebin") ||
			strings.Contains(low, "community ::") ||
			strings.Contains(low, "gists") ||
			(siteLow != "" && strings.Contains(low, siteLow))
		if !noisy {
			parts = append(parts, padRight(name, 24))
		}
	}
	if loc := sanitizeTerm(strings.TrimSpace(fmt.Sprint(meta["location"]))); loc != "" && loc != "<nil>" {
		parts = append(parts, strings.TrimSpace(padRight(loc, 20)))
	}
	if len(parts) == 0 {
		return ""
	}
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return ""
	}
	return "  · " + strings.Join(cleaned, " · ")
}

func printUsernameHitLine(out io.Writer, st ansiStyle, m map[string]any, username string) {
	ver := sanitizeTerm(fmt.Sprint(m["verification"]))
	conf := sanitizeTerm(fmt.Sprint(m["confidence"]))
	sitePad := padRight(sanitizeTerm(fmt.Sprint(m["site"])), 20)
	catPad := padRight(sanitizeTerm(fmt.Sprint(m["category"])), 12)
	profileURL := sanitizeTerm(fmt.Sprint(m["url"]))
	hint := formatHitMetaHint(m, username)

	fmt.Fprintf(out, "  %s  %s  %s  %s  %s  %s%s\n",
		st.boldGreen("[+]"),
		st.checkBadge(ver),
		st.confBadge(conf),
		st.white(sitePad),
		st.magenta(catPad),
		st.cyan(profileURL),
		st.gray(hint),
	)
}

func (c *apiClient) postSSE(ctx context.Context, path string, payload any, onEvent func(map[string]any)) (int, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	streamHTTP := &http.Client{Timeout: 5 * time.Minute}
	resp, err := streamHTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if raw == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(raw), &ev); err == nil {
			onEvent(ev)
		}
	}
	return resp.StatusCode, scanner.Err()
}

func saveJSONReport(path string, v any) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o600)
}

func (a *App) runUsernameScan(ctx context.Context, c *apiClient, baseURL, username, categories string, fastOnly, highOnly, openGraph, autoCorrelate, asJSON bool, outFile string, st ansiStyle) error {
	payload := map[string]any{"username": username}
	if fastOnly {
		payload["fast_only"] = true
	}
	if highOnly {
		payload["high_only"] = true
	}
	if strings.TrimSpace(categories) != "" {
		var cats []string
		for _, part := range strings.Split(categories, ",") {
			if p := strings.TrimSpace(part); p != "" {
				cats = append(cats, p)
			}
		}
		if len(cats) > 0 {
			payload["categories"] = cats
		}
	}

	var res map[string]any
	streamedHits := 0

	// Try live SSE streaming first so hits print in real time as each platform resolves.
	if !asJSON {
		printUsernameTableHeader(a.Out, st)
		sp := startSpinner(a.Err, st, "Hunting platforms")
		var streamErrMsg string
		status, sErr := c.postSSE(ctx, "/api/osint/username-hunt/stream", payload, func(ev map[string]any) {
			switch fmt.Sprint(ev["type"]) {
			case "start":
				if tot, ok := ev["total_sites"].(float64); ok {
					sp.Update("Scanning platforms", 0, int(tot), 0)
				}
			case "hit":
				sp.Clear()
				if prof, ok := ev["profile"].(map[string]any); ok {
					printUsernameHitLine(a.Out, st, prof, username)
					streamedHits++
				}
				checked, _ := ev["checked"].(float64)
				total, _ := ev["total"].(float64)
				foundN, _ := ev["found"].(float64)
				sp.Update("Scanning platforms", int(checked), int(total), int(foundN))
			case "progress":
				checked, _ := ev["checked"].(float64)
				total, _ := ev["total"].(float64)
				foundN, _ := ev["found"].(float64)
				sp.Update("Scanning platforms", int(checked), int(total), int(foundN))
			case "done":
				if r, ok := ev["result"].(map[string]any); ok {
					res = r
				}
			case "error":
				streamErrMsg = fmt.Sprint(ev["error"])
			}
		})
		sp.Stop()

		if streamErrMsg != "" {
			return fmt.Errorf("username scan failed: %s", streamErrMsg)
		}
		if sErr != nil && status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
			return sErr
		}
		if sErr == nil && status != http.StatusOK && status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
			return fmt.Errorf("username scan stream failed (HTTP %d)", status)
		}
	}

	// Fallback to standard JSON endpoint (for --json mode or older backends without /stream).
	if res == nil {
		sp := startSpinner(a.Err, st, "Scanning platforms")
		resp, status, err := c.postJSON(ctx, "/api/osint/username-hunt", payload)
		sp.Stop()
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("username scan failed (HTTP %d): %v", status, resp["error"])
		}
		if asJSON {
			if outFile != "" {
				if err := saveJSONReport(outFile, resp["result"]); err != nil {
					return fmt.Errorf("save report to %s: %w", outFile, err)
				}
			}
			return a.printJSONOut(resp["result"])
		}
		res, _ = resp["result"].(map[string]any)
		if streamedHits == 0 {
			found, _ := res["found_profiles"].([]any)
			for _, item := range found {
				if m, ok := item.(map[string]any); ok {
					printUsernameHitLine(a.Out, st, m, username)
				}
			}
		}
	}

	graphURL := fmt.Sprintf("%s/node-visualization?recon=username&target=%s", baseURL, url.QueryEscape(username))
	profileURL := ""
	var correlatedProf map[string]any

	// Chain cross-entity correlation (mined emails -> breaches/DNS -> domains -> IPs/ports/CVEs)
	// reusing the just-completed username scan so we build a rich multi-layer Entity Graph Case!
	if autoCorrelate {
		csp := startSpinner(a.Err, st, "Correlating entities (mined emails, domains, IPs, CVEs & relationships)")
		profResp, pStatus, pErr := c.postJSON(ctx, "/api/profiler/run", map[string]any{
			"target":                username,
			"reuse_recent_username": true,
		})
		if pErr == nil && pStatus == http.StatusOK {
			if pObj, ok := profResp["profile"].(map[string]any); ok && pObj["id"] != nil {
				correlatedProf = pObj
				pid := fmt.Sprint(pObj["id"])
				profileURL = fmt.Sprintf("%s/profiler?id=%s", baseURL, url.QueryEscape(pid))
				if caseResp, cStatus, cErr := c.postJSON(ctx, "/api/profiler/profiles/"+url.PathEscape(pid)+"/create-case", nil); cErr == nil && (cStatus == http.StatusOK || cStatus == http.StatusCreated) {
					if cObj, ok := caseResp["case"].(map[string]any); ok && cObj["id"] != nil {
						graphURL = fmt.Sprintf("%s/node-visualization?case=%s", baseURL, url.QueryEscape(fmt.Sprint(cObj["id"])))
					}
				}
			}
		}
		csp.Stop()
	}

	// Boxed summary footer
	if correlatedProf != nil {
		corr, _ := correlatedProf["correlation"].(map[string]any)
		ent, _ := corr["entities"].(map[string]any)
		graph, _ := correlatedProf["graph"].(map[string]any)
		fmt.Fprintf(a.Out, "\n  %s\n", st.dim("┌─ Correlated Intelligence & Entity Graph "+strings.Repeat("─", 46)))
		fmt.Fprintf(a.Out, "  %s %s  %s / %v sites  %s  %s\n",
			st.dim("│"),
			st.gray(padRight("Found", 12)),
			st.boldGreen(fmt.Sprintf("%v found", res["total_found"])),
			res["total_checked"],
			st.gray(fmt.Sprintf("(high-confidence: %v)", res["high_confidence_found"])),
			st.gray(fmt.Sprintf("in %vs", res["elapsed_seconds"])),
		)
		fmt.Fprintf(a.Out, "  %s %s  %s (%v/100)  %s  %v nodes · %v relationships\n",
			st.dim("│"),
			st.gray(padRight("Correlation", 12)),
			st.sevBadge(fmt.Sprint(corr["risk_level"])),
			corr["risk_score"],
			st.dim("│"),
			graph["node_count"],
			graph["edge_count"],
		)
		printBoxedList(a.Out, st, "Emails", ent["emails"], st.boldYellow)
		printBoxedList(a.Out, st, "Domains", ent["domains"], st.cyan)
		printBoxedList(a.Out, st, "IPs", ent["ips"], st.white)
		printBoxedList(a.Out, st, "Open Ports", ent["open_ports"], st.boldYellow)
		printBoxedList(a.Out, st, "CVEs", ent["cves"], st.boldRed)
		if piv, ok := res["pivots"].(map[string]any); ok {
			printBoxedList(a.Out, st, "Locations", piv["locations"], st.white)
		}
		if brief, ok := correlatedProf["ai_assessment"].(string); ok && strings.TrimSpace(brief) != "" {
			fmt.Fprintf(a.Out, "  %s %s  %s\n", st.dim("│"), st.boldMagenta(padRight("AI Brief", 12)), truncateStr(sanitizeTerm(strings.TrimSpace(brief)), 120))
		}
		if profileURL != "" {
			fmt.Fprintf(a.Out, "  %s %s  %s\n", st.dim("│"), st.boldCyan(padRight("Profile UI", 12)), st.underline(profileURL))
		}
		fmt.Fprintf(a.Out, "  %s %s  %s\n", st.dim("│"), st.boldMagenta(padRight("Tree Graph", 12)), st.underline(graphURL))
		fmt.Fprintf(a.Out, "  %s\n\n", st.dim("└"+strings.Repeat("─", 87)))
	} else {
		fmt.Fprintf(a.Out, "\n  %s\n", st.dim("┌─ Scan Summary "+strings.Repeat("─", 72)))
		fmt.Fprintf(a.Out, "  %s %s  %s / %v sites  %s  %s\n",
			st.dim("│"),
			st.gray(padRight("Found", 12)),
			st.boldGreen(fmt.Sprintf("%v found", res["total_found"])),
			res["total_checked"],
			st.gray(fmt.Sprintf("(high-confidence: %v)", res["high_confidence_found"])),
			st.gray(fmt.Sprintf("in %vs", res["elapsed_seconds"])),
		)

		if piv, ok := res["pivots"].(map[string]any); ok {
			printBoxedList(a.Out, st, "Mined Emails", piv["emails"], st.boldYellow)
			printBoxedList(a.Out, st, "Locations", piv["locations"], st.white)
			printBoxedList(a.Out, st, "Websites", piv["websites"], st.cyan)
			printBoxedList(a.Out, st, "Handles", piv["handles"], st.magenta)
		}

		fmt.Fprintf(a.Out, "  %s %s  %s\n", st.dim("│"), st.boldMagenta(padRight("Tree Graph", 12)), st.underline(graphURL))
		fmt.Fprintf(a.Out, "  %s %s  %s\n", st.dim("│"), st.gray(padRight("Next Step", 12)), st.silver(fmt.Sprintf("shadowhorn scan %s --correlate --open", username)))
		fmt.Fprintf(a.Out, "  %s\n\n", st.dim("└"+strings.Repeat("─", 87)))
	}
	if outFile != "" {
		exportObj := any(res)
		if correlatedProf != nil {
			exportObj = map[string]any{"username_scan": res, "correlated_profile": correlatedProf}
		}
		if err := saveJSONReport(outFile, exportObj); err != nil {
			fmt.Fprintf(a.Err, "  Warning: could not save report to %s: %v\n", outFile, err)
		} else {
			fmt.Fprintf(a.Out, "  %s Saved JSON report to %s\n\n", st.boldGreen("[+]"), st.white(outFile))
		}
	}
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runEmailScan(ctx context.Context, c *apiClient, baseURL, email string, openGraph, asJSON bool, outFile string, st ansiStyle) error {
	var sp *liveSpinner
	if !asJSON {
		sp = startSpinner(a.Err, st, "Running DNS, PGP, breach & stealer intelligence")
	}
	resp, status, err := c.postJSON(ctx, "/api/osint/email-intel", map[string]any{"email": email})
	if sp != nil {
		sp.Stop()
	}
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("email scan failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		if outFile != "" {
			if err := saveJSONReport(outFile, resp["result"]); err != nil {
				return fmt.Errorf("save report to %s: %w", outFile, err)
			}
		}
		return a.printJSONOut(resp["result"])
	}
	res, _ := resp["result"].(map[string]any)
	dns, _ := res["dns_security"].(map[string]any)
	breaches, _ := res["breaches"].(map[string]any)
	hr, _ := res["hudsonrock"].(map[string]any)

	fmt.Fprintf(a.Out, "  %s Risk       : %s (%v/100)\n", st.boldCyan("[*]"), st.sevBadge(fmt.Sprint(res["risk_level"])), res["risk_score"])
	fmt.Fprintf(a.Out, "  %s Mail Stack : %s  %s SPF=%v  DMARC=%v\n",
		st.boldGreen("[+]"), st.white(sanitizeTerm(fmt.Sprint(dns["mail_provider"]))), st.gray("·"), dns["has_spf"], dns["dmarc_policy"])
	fmt.Fprintf(a.Out, "  %s Exposure   : Breaches=%v  Info-Stealers=%v\n",
		st.boldYellow("[!]"), breaches["breach_count"], hr["stealers_count"])

	graphURL := fmt.Sprintf("%s/node-visualization?recon=email&target=%s", baseURL, url.QueryEscape(email))
	fmt.Fprintf(a.Out, "\n  %s  %s\n\n", st.boldMagenta("Tree Graph :"), st.underline(st.cyan(graphURL)))
	if outFile != "" {
		if err := saveJSONReport(outFile, res); err != nil {
			fmt.Fprintf(a.Err, "  Warning: could not save report to %s: %v\n", outFile, err)
		} else {
			fmt.Fprintf(a.Out, "  %s Saved JSON report to %s\n\n", st.boldGreen("[+]"), st.white(outFile))
		}
	}
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runDomainScan(ctx context.Context, c *apiClient, baseURL, target string, openGraph, asJSON bool, outFile string, st ansiStyle) error {
	var sp *liveSpinner
	if !asJSON {
		sp = startSpinner(a.Err, st, "Enumerating DNS, subdomains, TLS, ports & CVEs")
	}
	resp, status, err := c.postJSON(ctx, "/api/osint/domain-recon", map[string]any{"target": target})
	if sp != nil {
		sp.Stop()
	}
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("domain recon failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		if outFile != "" {
			if err := saveJSONReport(outFile, resp["result"]); err != nil {
				return fmt.Errorf("save report to %s: %w", outFile, err)
			}
		}
		return a.printJSONOut(resp["result"])
	}
	res, _ := resp["result"].(map[string]any)
	sum, _ := res["summary"].(map[string]any)

	fmt.Fprintf(a.Out, "  %s Posture    : HTTP Grade %s  %s  DNSSEC=%v  %s\n",
		st.boldCyan("[*]"),
		st.boldGreen(fmt.Sprint(sum["http_security_grade"])),
		st.gray("·"),
		sum["dnssec"],
		st.gray(fmt.Sprintf("(%vs)", res["elapsed_seconds"])),
	)
	printStyledList(a.Out, st, "Resolved IPs", sum["resolved_ips"], st.white)
	printStyledList(a.Out, st, "Open Ports  ", sum["open_ports"], st.boldYellow)
	printStyledList(a.Out, st, "CVEs        ", sum["cves"], st.boldRed)
	printStyledList(a.Out, st, "Tech Stack  ", sum["technologies"], st.cyan)
	fmt.Fprintf(a.Out, "  %s Footprint  : %s subdomains · %s live web assets\n",
		st.boldGreen("[+]"),
		st.white(fmt.Sprint(sum["subdomains_count"])),
		st.white(fmt.Sprint(sum["live_hosts_count"])),
	)

	graphURL := fmt.Sprintf("%s/node-visualization?recon=domain&target=%s", baseURL, url.QueryEscape(target))
	fmt.Fprintf(a.Out, "\n  %s  %s\n\n", st.boldMagenta("Tree Graph :"), st.underline(st.cyan(graphURL)))
	if outFile != "" {
		if err := saveJSONReport(outFile, res); err != nil {
			fmt.Fprintf(a.Err, "  Warning: could not save report to %s: %v\n", outFile, err)
		} else {
			fmt.Fprintf(a.Out, "  %s Saved JSON report to %s\n\n", st.boldGreen("[+]"), st.white(outFile))
		}
	}
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runIOCScan(ctx context.Context, c *apiClient, baseURL, ioc string, openGraph, asJSON bool, outFile string, st ansiStyle) error {
	var sp *liveSpinner
	if !asJSON {
		sp = startSpinner(a.Err, st, "Enriching IOC across CTI feeds, NVD, KEV & EPSS")
	}
	resp, status, err := c.postJSON(ctx, "/api/threat-intel/lookup", map[string]any{"ioc": ioc})
	if sp != nil {
		sp.Stop()
	}
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("IOC lookup failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		if outFile != "" {
			if err := saveJSONReport(outFile, resp); err != nil {
				return fmt.Errorf("save report to %s: %w", outFile, err)
			}
		}
		return a.printJSONOut(resp)
	}
	ts, _ := resp["threat_score"].(map[string]any)
	fmt.Fprintf(a.Out, "  %s IOC Type   : %s\n", st.boldCyan("[*]"), st.white(strings.ToUpper(fmt.Sprint(resp["ioc_type"]))))
	fmt.Fprintf(a.Out, "  %s Threat     : %s (%v/100)\n", st.boldYellow("[!]"), st.sevBadge(fmt.Sprint(ts["severity"])), ts["score"])
	if srcs, ok := resp["sources"].(map[string]any); ok {
		if kev, ok := srcs["cisa_kev"].(map[string]any); ok && kev["in_kev"] == true {
			fmt.Fprintf(a.Out, "  %s CISA KEV   : %s (%s %s)\n",
				st.boldRed("[!]"), st.critBadge("ACTIVELY EXPLOITED"), sanitizeTerm(fmt.Sprint(kev["vendor"])), sanitizeTerm(fmt.Sprint(kev["product"])))
		}
		if epss, ok := srcs["epss"].(map[string]any); ok && epss["found"] == true {
			fmt.Fprintf(a.Out, "  %s FIRST EPSS : %s probability (percentile %v%%)\n",
				st.boldYellow("[+]"), st.boldYellow(fmt.Sprintf("%v%%", epss["probability_percent"])), epss["percentile"])
		}
	}
	graphURL := fmt.Sprintf("%s/node-visualization?seed=%s", baseURL, url.QueryEscape(ioc))
	fmt.Fprintf(a.Out, "\n  %s  %s\n\n", st.boldMagenta("Tree Graph :"), st.underline(st.cyan(graphURL)))
	if outFile != "" {
		if err := saveJSONReport(outFile, resp); err != nil {
			fmt.Fprintf(a.Err, "  Warning: could not save report to %s: %v\n", outFile, err)
		} else {
			fmt.Fprintf(a.Out, "  %s Saved JSON report to %s\n\n", st.boldGreen("[+]"), st.white(outFile))
		}
	}
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runProfileScan(ctx context.Context, c *apiClient, baseURL, target, hint string, openGraph, asJSON bool, outFile string, st ansiStyle) error {
	var sp *liveSpinner
	if !asJSON {
		sp = startSpinner(a.Err, st, "Correlating target across recon engines & AI analyst")
	}
	resp, status, err := c.postJSON(ctx, "/api/profiler/run", map[string]any{
		"target":         target,
		"secondary_hint": hint,
	})
	if sp != nil {
		sp.Stop()
	}
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("unified profile failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		if outFile != "" {
			if err := saveJSONReport(outFile, resp["profile"]); err != nil {
				return fmt.Errorf("save report to %s: %w", outFile, err)
			}
		}
		return a.printJSONOut(resp["profile"])
	}

	prof, _ := resp["profile"].(map[string]any)
	pid := fmt.Sprint(prof["id"])
	corr, _ := prof["correlation"].(map[string]any)
	ent, _ := corr["entities"].(map[string]any)
	graph, _ := prof["graph"].(map[string]any)

	fmt.Fprintf(a.Out, "  %s Profile ID : %s %s\n", st.boldCyan("[*]"), st.white(pid), st.gray(fmt.Sprintf("(%vs)", prof["elapsed_seconds"])))
	fmt.Fprintf(a.Out, "  %s Risk Score : %s (%v/100)\n", st.boldYellow("[!]"), st.sevBadge(fmt.Sprint(corr["risk_level"])), corr["risk_score"])
	fmt.Fprintf(a.Out, "  %s Entity Map : %v nodes, %v edges · %v accounts\n", st.boldGreen("[+]"), graph["node_count"], graph["edge_count"], ent["accounts_total"])
	printStyledList(a.Out, st, "Emails     ", ent["emails"], st.boldYellow)
	printStyledList(a.Out, st, "Domains    ", ent["domains"], st.cyan)
	printStyledList(a.Out, st, "IPs        ", ent["ips"], st.white)
	printStyledList(a.Out, st, "Open Ports ", ent["open_ports"], st.boldYellow)
	printStyledList(a.Out, st, "CVEs       ", ent["cves"], st.boldRed)

	if brief, ok := prof["ai_assessment"].(string); ok && strings.TrimSpace(brief) != "" {
		fmt.Fprintf(a.Out, "\n  %s %s\n", st.boldMagenta("AI Brief"), st.gray(fmt.Sprintf("(%s):", sanitizeTerm(fmt.Sprint(prof["ai_model_used"])))))
		fmt.Fprintf(a.Out, "  %s\n", sanitizeTerm(strings.TrimSpace(brief)))
	}

	profileURL := fmt.Sprintf("%s/profiler?id=%s", baseURL, url.QueryEscape(pid))
	openURL := profileURL
	if openGraph {
		if caseResp, cStatus, cErr := c.postJSON(ctx, "/api/profiler/profiles/"+url.PathEscape(pid)+"/create-case", nil); cErr == nil && (cStatus == http.StatusOK || cStatus == http.StatusCreated) {
			if cObj, ok := caseResp["case"].(map[string]any); ok && cObj["id"] != nil {
				openURL = fmt.Sprintf("%s/node-visualization?case=%s", baseURL, url.QueryEscape(fmt.Sprint(cObj["id"])))
			}
		}
	}

	fmt.Fprintf(a.Out, "\n  %s  %s\n", st.boldCyan("Profile UI :"), st.underline(st.cyan(profileURL)))
	if openURL != profileURL {
		fmt.Fprintf(a.Out, "  %s  %s\n", st.boldMagenta("Tree Graph :"), st.underline(st.cyan(openURL)))
	}
	fmt.Fprintln(a.Out)
	if outFile != "" {
		if err := saveJSONReport(outFile, prof); err != nil {
			fmt.Fprintf(a.Err, "  Warning: could not save report to %s: %v\n", outFile, err)
		} else {
			fmt.Fprintf(a.Out, "  %s Saved JSON report to %s\n\n", st.boldGreen("[+]"), st.white(outFile))
		}
	}
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(openURL)
	}
	return nil
}

func truncateStr(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 3 {
		return string(r[:max])
	}
	return string(r[:max-3]) + "..."
}

func printBoxedList(out io.Writer, st ansiStyle, label string, raw any, valColor func(string) string) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return
	}
	limit := len(items)
	if limit > 8 {
		limit = 8
	}
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		parts = append(parts, valColor(sanitizeTerm(fmt.Sprint(items[i]))))
	}
	suffix := ""
	if len(items) > limit {
		suffix = st.gray(fmt.Sprintf(" (+%d more)", len(items)-limit))
	}
	fmt.Fprintf(out, "  %s %s  %s%s\n", st.dim("│"), st.gray(padRight(label, 12)), strings.Join(parts, st.gray(", ")), suffix)
}

func printStyledList(out io.Writer, st ansiStyle, label string, raw any, valColor func(string) string) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return
	}
	limit := len(items)
	if limit > 8 {
		limit = 8
	}
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		parts = append(parts, valColor(sanitizeTerm(fmt.Sprint(items[i]))))
	}
	suffix := ""
	if len(items) > limit {
		suffix = st.gray(fmt.Sprintf(" (+%d more)", len(items)-limit))
	}
	fmt.Fprintf(out, "  %s %s : %s%s\n", st.boldGreen("[+]"), st.gray(label), strings.Join(parts, st.gray(", ")), suffix)
}
