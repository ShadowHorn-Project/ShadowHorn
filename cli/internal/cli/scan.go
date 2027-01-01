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
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/ShadowHorn-Project/ShadowHorn/cli/internal/config"
)

var (
	cveRe    = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)
	hashRe   = regexp.MustCompile(`(?i)^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
	ipv4Re   = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$`)
	domainRe = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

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
	if strings.Contains(s, "@") && !strings.HasPrefix(s, "@") && !strings.Contains(s, " ") {
		return "email", strings.ToLower(s)
	}
	if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return "domain", strings.ToLower(u.Hostname())
		}
		return "domain", s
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
	return fmt.Sprintf("http://%s:%d", host, apiPort)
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

	explicitPass := flagPass != "" || os.Getenv("SHADOWHORN_PASS") != ""
	user := strings.TrimSpace(flagUser)
	if user == "" {
		user = strings.TrimSpace(os.Getenv("SHADOWHORN_USER"))
	}
	pass := flagPass
	if pass == "" {
		pass = os.Getenv("SHADOWHORN_PASS")
	}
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
	// prompt once interactively, verify, save to config.json, and continue!
	if statusCode == http.StatusUnauthorized && !explicitPass && a.In != nil {
		fmt.Fprintf(a.Err, "  Saved CLI password is out of sync with the Web UI at %s.\n", baseURL)
		reader := bufio.NewReader(a.In)
		entered := prompt(a.Err, reader, fmt.Sprintf("  Enter current password for %q (will be saved for CLI): ", user))
		if entered != "" {
			tok, mustChange, statusCode, err = tryLogin(ctx, client, baseURL, user, entered)
			if err != nil {
				return nil, baseURL, err
			}
			if statusCode == http.StatusOK && tok != "" && !mustChange {
				a.persistSyncedCredentials(cfg, user, entered)
				fmt.Fprintf(a.Err, "  Synced CLI credentials to %s\n", config.ConfigPath(a.HomeDir))
			}
		}
	}

	if statusCode != http.StatusOK || tok == "" {
		return nil, baseURL, fmt.Errorf("authentication failed at %s (HTTP %d): run `shadowhorn login` to sync your Web UI password, or pass --user/--pass", baseURL, statusCode)
	}
	if mustChange {
		return nil, baseURL, fmt.Errorf("account %q requires password rotation first — log in at %s/login or run `shadowhorn creds reset`", user, baseURL)
	}
	client.token = tok
	return client, baseURL, nil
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
	openGraph := fs.Bool("open", false, "Open the interactive Tree / Sub-Tree Entity Graph in your browser")
	asJSON := fs.Bool("json", false, "Print raw JSON output (for piping to jq/scripts)")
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
		return errors.New("usage: shadowhorn scan <username|email|domain|ip|cve> [--profile] [--open] [--json]")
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

	if !*asJSON {
		fmt.Fprintf(a.Out, "\n  ShadowHorn Scan · %s (%s)\n  %s\n", cleanTarget, mode, strings.Repeat("─", 56))
	}

	switch mode {
	case "profile":
		return a.runProfileScan(ctx, client, baseURL, cleanTarget, *hint, *openGraph, *asJSON)
	case "username":
		return a.runUsernameScan(ctx, client, baseURL, cleanTarget, *categories, *openGraph, *asJSON)
	case "email":
		return a.runEmailScan(ctx, client, baseURL, cleanTarget, *openGraph, *asJSON)
	case "domain":
		return a.runDomainScan(ctx, client, baseURL, cleanTarget, *openGraph, *asJSON)
	case "ioc":
		return a.runIOCScan(ctx, client, baseURL, cleanTarget, *openGraph, *asJSON)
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

func (a *App) runUsernameScan(ctx context.Context, c *apiClient, baseURL, username, categories string, openGraph, asJSON bool) error {
	payload := map[string]any{"username": username}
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
	resp, status, err := c.postJSON(ctx, "/api/osint/username-hunt", payload)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("username scan failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		return a.printJSONOut(resp["result"])
	}

	res, _ := resp["result"].(map[string]any)
	found, _ := res["found_profiles"].([]any)
	fmt.Fprintf(a.Out, "  Found      : %v / %v sites (high-confidence: %v) in %vs\n\n",
		res["total_found"], res["total_checked"], res["high_confidence_found"], res["elapsed_seconds"])

	if len(found) > 0 {
		fmt.Fprintf(a.Out, "  %-22s %-13s %-8s %s\n", "PLATFORM", "CATEGORY", "CHECK", "URL")
		fmt.Fprintf(a.Out, "  %s\n", strings.Repeat("─", 78))
		for _, item := range found {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ver := "HTML"
			if m["verification"] == "json_api" {
				ver = "API"
			}
			fmt.Fprintf(a.Out, "  %-22s %-13s %-8s %s\n",
				truncateStr(fmt.Sprint(m["site"]), 21),
				truncateStr(fmt.Sprint(m["category"]), 12),
				ver,
				fmt.Sprint(m["url"]))
		}
		fmt.Fprintln(a.Out)
	}

	if piv, ok := res["pivots"].(map[string]any); ok {
		printStringList(a.Out, "  Mined Emails", piv["emails"])
		printStringList(a.Out, "  Locations   ", piv["locations"])
		printStringList(a.Out, "  Websites    ", piv["websites"])
	}

	graphURL := fmt.Sprintf("%s/node-visualization?recon=username&target=%s", baseURL, url.QueryEscape(username))
	fmt.Fprintf(a.Out, "\n  Tree Graph : %s\n\n", graphURL)
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runEmailScan(ctx context.Context, c *apiClient, baseURL, email string, openGraph, asJSON bool) error {
	resp, status, err := c.postJSON(ctx, "/api/osint/email-intel", map[string]any{"email": email})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("email scan failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		return a.printJSONOut(resp["result"])
	}
	res, _ := resp["result"].(map[string]any)
	dns, _ := res["dns_security"].(map[string]any)
	breaches, _ := res["breaches"].(map[string]any)
	hr, _ := res["hudsonrock"].(map[string]any)
	fmt.Fprintf(a.Out, "  Risk       : %v (%v/100)\n", res["risk_level"], res["risk_score"])
	fmt.Fprintf(a.Out, "  Provider   : %v | SPF: %v | DMARC: %v\n", dns["mail_provider"], dns["has_spf"], dns["dmarc_policy"])
	fmt.Fprintf(a.Out, "  Breaches   : %v | Info-Stealers: %v\n", breaches["breach_count"], hr["stealers_count"])
	graphURL := fmt.Sprintf("%s/node-visualization?recon=email&target=%s", baseURL, url.QueryEscape(email))
	fmt.Fprintf(a.Out, "\n  Tree Graph : %s\n\n", graphURL)
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runDomainScan(ctx context.Context, c *apiClient, baseURL, target string, openGraph, asJSON bool) error {
	resp, status, err := c.postJSON(ctx, "/api/osint/domain-recon", map[string]any{"target": target})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("domain recon failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		return a.printJSONOut(resp["result"])
	}
	res, _ := resp["result"].(map[string]any)
	sum, _ := res["summary"].(map[string]any)
	fmt.Fprintf(a.Out, "  Elapsed    : %vs | HTTP Grade: %v | DNSSEC: %v\n", res["elapsed_seconds"], sum["http_security_grade"], sum["dnssec"])
	printStringList(a.Out, "  IPs        ", sum["resolved_ips"])
	printStringList(a.Out, "  Open Ports ", sum["open_ports"])
	printStringList(a.Out, "  CVEs       ", sum["cves"])
	printStringList(a.Out, "  Tech Stack ", sum["technologies"])
	fmt.Fprintf(a.Out, "  Subdomains : %v | Live Web Assets: %v\n", sum["subdomains_count"], sum["live_hosts_count"])
	graphURL := fmt.Sprintf("%s/node-visualization?recon=domain&target=%s", baseURL, url.QueryEscape(target))
	fmt.Fprintf(a.Out, "\n  Tree Graph : %s\n\n", graphURL)
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runIOCScan(ctx context.Context, c *apiClient, baseURL, ioc string, openGraph, asJSON bool) error {
	resp, status, err := c.postJSON(ctx, "/api/threat-intel/lookup", map[string]any{"ioc": ioc})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("IOC lookup failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		return a.printJSONOut(resp)
	}
	ts, _ := resp["threat_score"].(map[string]any)
	fmt.Fprintf(a.Out, "  IOC Type   : %v\n", resp["ioc_type"])
	fmt.Fprintf(a.Out, "  Threat     : %v (%v/100)\n", strings.ToUpper(fmt.Sprint(ts["severity"])), ts["score"])
	if srcs, ok := resp["sources"].(map[string]any); ok {
		if kev, ok := srcs["cisa_kev"].(map[string]any); ok && kev["in_kev"] == true {
			fmt.Fprintf(a.Out, "  CISA KEV   : ACTIVELY EXPLOITED (%v %v)\n", kev["vendor"], kev["product"])
		}
		if epss, ok := srcs["epss"].(map[string]any); ok && epss["found"] == true {
			fmt.Fprintf(a.Out, "  FIRST EPSS : %v%% probability (percentile %v%%)\n", epss["probability_percent"], epss["percentile"])
		}
	}
	graphURL := fmt.Sprintf("%s/node-visualization?seed=%s", baseURL, url.QueryEscape(ioc))
	fmt.Fprintf(a.Out, "\n  Tree Graph : %s\n\n", graphURL)
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(graphURL)
	}
	return nil
}

func (a *App) runProfileScan(ctx context.Context, c *apiClient, baseURL, target, hint string, openGraph, asJSON bool) error {
	resp, status, err := c.postJSON(ctx, "/api/profiler/run", map[string]any{
		"target":         target,
		"secondary_hint": hint,
	})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("unified profile failed (HTTP %d): %v", status, resp["error"])
	}
	if asJSON {
		return a.printJSONOut(resp["profile"])
	}

	prof, _ := resp["profile"].(map[string]any)
	pid := fmt.Sprint(prof["id"])
	corr, _ := prof["correlation"].(map[string]any)
	ent, _ := corr["entities"].(map[string]any)
	graph, _ := prof["graph"].(map[string]any)

	fmt.Fprintf(a.Out, "  Profile ID : %s (%vs)\n", pid, prof["elapsed_seconds"])
	fmt.Fprintf(a.Out, "  Risk Score : %v (%v/100)\n", corr["risk_level"], corr["risk_score"])
	fmt.Fprintf(a.Out, "  Graph      : %v nodes, %v edges | Accounts: %v\n", graph["node_count"], graph["edge_count"], ent["accounts_total"])
	printStringList(a.Out, "  Emails     ", ent["emails"])
	printStringList(a.Out, "  Domains    ", ent["domains"])
	printStringList(a.Out, "  IPs        ", ent["ips"])
	printStringList(a.Out, "  Open Ports ", ent["open_ports"])
	printStringList(a.Out, "  CVEs       ", ent["cves"])

	if brief, ok := prof["ai_assessment"].(string); ok && strings.TrimSpace(brief) != "" {
		fmt.Fprintf(a.Out, "\n  AI Brief (%v):\n  %s\n", prof["ai_model_used"], strings.TrimSpace(brief))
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

	fmt.Fprintf(a.Out, "\n  Profile UI : %s\n", profileURL)
	if openURL != profileURL {
		fmt.Fprintf(a.Out, "  Tree Graph : %s\n", openURL)
	}
	fmt.Fprintln(a.Out)
	if openGraph && a.OpenFunc != nil {
		_ = a.OpenFunc(openURL)
	}
	return nil
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func printStringList(out io.Writer, label string, raw any) {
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
		parts = append(parts, fmt.Sprint(items[i]))
	}
	suffix := ""
	if len(items) > limit {
		suffix = fmt.Sprintf(" (+%d more)", len(items)-limit)
	}
	fmt.Fprintf(out, "%s : %s%s\n", label, strings.Join(parts, ", "), suffix)
}
