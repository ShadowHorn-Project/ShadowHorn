package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ansiStyle provides crisp 256-color TTY-aware ANSI styling for ShadowHorn CLI.
// Uses explicit 256-color codes so colors stay vibrant even on monochrome or
// customized 16-color terminal themes, and disables automatically when piped,
// under NO_COLOR, or with --no-color.
type ansiStyle struct {
	enabled bool
}

func newStyle(w io.Writer, noColor bool) ansiStyle {
	if noColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return ansiStyle{enabled: false}
	}
	if os.Getenv("FORCE_COLOR") != "" || os.Getenv("CLICOLOR_FORCE") != "" {
		return ansiStyle{enabled: true}
	}
	f, ok := w.(*os.File)
	if !ok {
		return ansiStyle{enabled: false}
	}
	fi, err := f.Stat()
	if err != nil {
		return ansiStyle{enabled: false}
	}
	return ansiStyle{enabled: (fi.Mode() & os.ModeCharDevice) != 0}
}

func (s ansiStyle) wrap(code, text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Explicit 256-color cyber palette (immune to 16-color terminal theme overrides).
func (s ansiStyle) bold(t string) string        { return s.wrap("1", t) }
func (s ansiStyle) dim(t string) string         { return s.wrap("38;5;242", t) }
func (s ansiStyle) underline(t string) string   { return s.wrap("4;38;5;45", t) }
func (s ansiStyle) red(t string) string         { return s.wrap("38;5;203", t) }
func (s ansiStyle) boldRed(t string) string     { return s.wrap("1;38;5;203", t) }
func (s ansiStyle) green(t string) string       { return s.wrap("38;5;48", t) }
func (s ansiStyle) boldGreen(t string) string   { return s.wrap("1;38;5;48", t) }
func (s ansiStyle) yellow(t string) string      { return s.wrap("38;5;220", t) }
func (s ansiStyle) boldYellow(t string) string  { return s.wrap("1;38;5;220", t) }
func (s ansiStyle) blue(t string) string        { return s.wrap("38;5;75", t) }
func (s ansiStyle) boldBlue(t string) string    { return s.wrap("1;38;5;75", t) }
func (s ansiStyle) magenta(t string) string     { return s.wrap("38;5;141", t) }
func (s ansiStyle) boldMagenta(t string) string { return s.wrap("1;38;5;141", t) }
func (s ansiStyle) cyan(t string) string        { return s.wrap("38;5;45", t) }
func (s ansiStyle) boldCyan(t string) string    { return s.wrap("1;38;5;51", t) }
func (s ansiStyle) white(t string) string       { return s.wrap("1;38;5;255", t) }
func (s ansiStyle) silver(t string) string      { return s.wrap("38;5;250", t) }
func (s ansiStyle) gray(t string) string        { return s.wrap("38;5;244", t) }

func (s ansiStyle) critBadge(t string) string {
	return s.wrap("1;38;5;255;48;5;196", " "+t+" ")
}

func (s ansiStyle) pill(code, label string) string {
	return s.wrap(code, label)
}

func (s ansiStyle) sevBadge(sev string) string {
	up := strings.ToUpper(strings.TrimSpace(sev))
	switch {
	case strings.Contains(up, "CRIT"):
		return s.critBadge(up)
	case strings.Contains(up, "HIGH"):
		return s.boldRed("[" + up + "]")
	case strings.Contains(up, "MED"), strings.Contains(up, "MOD"):
		return s.boldYellow("[" + up + "]")
	case strings.Contains(up, "LOW"):
		return s.boldCyan("[" + up + "]")
	case strings.Contains(up, "CLEAN"), strings.Contains(up, "OK"), strings.Contains(up, "NONE"):
		return s.boldGreen("[" + up + "]")
	default:
		return s.gray("[" + up + "]")
	}
}

func (s ansiStyle) checkBadge(verification string) string {
	if verification == "json_api" {
		return s.pill("1;38;5;51", "API ")
	}
	return s.pill("38;5;75", "HTML")
}

func (s ansiStyle) confBadge(conf string) string {
	if strings.EqualFold(conf, "high") {
		return s.pill("1;38;5;48", "HIGH")
	}
	return s.pill("38;5;220", "MED ")
}

// padRight pads s to a fixed visible rune width BEFORE applying ANSI styling
// so columns stay laser-aligned regardless of ANSI escape sequence byte length.
func padRight(s string, width int) string {
	r := []rune(s)
	if len(r) > width {
		if width <= 3 {
			return string(r[:width])
		}
		return string(r[:width-1]) + "…"
	}
	if len(r) < width {
		return s + strings.Repeat(" ", width-len(r))
	}
	return s
}

func visibleLen(s string) int {
	return utf8.RuneCountInString(s)
}

// printCyberBanner prints a sharp, balanced ShadowHorn banner with target card.
func printCyberBanner(w io.Writer, st ansiStyle, version, target, mode string) {
	if version == "" {
		version = "dev"
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s  %s %s\n",
		st.boldCyan("███████╗██╗  ██╗"),
		st.white("SHADOWHORN"),
		st.boldMagenta(version),
	)
	fmt.Fprintf(w, "  %s  %s\n",
		st.cyan("██╔════╝██║  ██║"),
		st.gray("OSINT · Attack-Surface Recon · Cyber Threat Intel"),
	)
	fmt.Fprintf(w, "  %s  %s %s  %s  %s %s\n",
		st.blue("███████╗███████║"),
		st.gray("Target:"), st.white(target),
		st.dim("│"),
		st.gray("Mode:"), st.boldCyan(strings.ToUpper(mode)),
	)
	fmt.Fprintf(w, "  %s  %s\n",
		st.dim("╚══════╝╚═╝  ╚═╝"),
		st.dim("github.com/ShadowHorn-Project/ShadowHorn"),
	)
	fmt.Fprintf(w, "  %s\n", st.dim(strings.Repeat("━", 88)))
}

// printUsernameTableHeader renders the aligned column header above live streaming hits.
func printUsernameTableHeader(w io.Writer, st ansiStyle) {
	fmt.Fprintf(w, "  %s  %s  %s  %s  %s  %s\n",
		st.gray("HIT"),
		st.gray("SRC "),
		st.gray("CONF"),
		st.gray(padRight("PLATFORM", 20)),
		st.gray(padRight("CATEGORY", 12)),
		st.gray("PROFILE URL"),
	)
	fmt.Fprintf(w, "  %s\n", st.dim(strings.Repeat("─", 88)))
}

// liveSpinner renders an animated progress bar / spinner on stderr when interactive.
// Calling Clear() erases the current spinner line cleanly before stdout prints a live hit.
type liveSpinner struct {
	w       io.Writer
	st      ansiStyle
	enabled bool

	mu      sync.Mutex
	label   string
	checked int
	total   int
	found   int
	started time.Time
	stopped bool
	doneCh  chan struct{}
}

func startSpinner(w io.Writer, st ansiStyle, initialLabel string) *liveSpinner {
	sp := &liveSpinner{
		w:       w,
		st:      st,
		enabled: st.enabled && w != nil,
		label:   initialLabel,
		started: time.Now(),
		doneCh:  make(chan struct{}),
	}
	if !sp.enabled {
		return sp
	}
	go sp.loop()
	return sp
}

func (sp *liveSpinner) Update(label string, checked, total, found int) {
	if !sp.enabled {
		return
	}
	sp.mu.Lock()
	if label != "" {
		sp.label = label
	}
	sp.checked = checked
	sp.total = total
	sp.found = found
	sp.mu.Unlock()
}

// Clear erases the live spinner line before printing a hit to stdout.
func (sp *liveSpinner) Clear() {
	if !sp.enabled {
		return
	}
	sp.mu.Lock()
	fmt.Fprint(sp.w, "\r\x1b[2K")
	sp.mu.Unlock()
}

func (sp *liveSpinner) Stop() {
	if !sp.enabled {
		return
	}
	sp.mu.Lock()
	if sp.stopped {
		sp.mu.Unlock()
		return
	}
	sp.stopped = true
	close(sp.doneCh)
	fmt.Fprint(sp.w, "\r\x1b[2K")
	sp.mu.Unlock()
}

func (sp *liveSpinner) loop() {
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	ticker := time.NewTicker(90 * time.Millisecond)
	defer ticker.Stop()
	i := 0
	for {
		select {
		case <-sp.doneCh:
			return
		case <-ticker.C:
			sp.mu.Lock()
			if sp.stopped {
				sp.mu.Unlock()
				return
			}
			frame := sp.st.boldCyan(frames[i%len(frames)])
			elapsed := time.Since(sp.started).Seconds()
			var line string
			if sp.total > 0 {
				bar := renderProgressBar(sp.checked, sp.total, 22, sp.st)
				pct := int(float64(sp.checked) * 100.0 / float64(sp.total))
				line = fmt.Sprintf("  %s %s %s %s  %s  %s",
					frame,
					sp.st.silver(sp.label),
					bar,
					sp.st.white(fmt.Sprintf("%3d%%", pct)),
					sp.st.boldGreen(fmt.Sprintf("%d found", sp.found)),
					sp.st.gray(fmt.Sprintf("(%d/%d · %.1fs)", sp.checked, sp.total, elapsed)),
				)
			} else {
				line = fmt.Sprintf("  %s %s  %s",
					frame,
					sp.st.silver(sp.label),
					sp.st.gray(fmt.Sprintf("%.1fs", elapsed)),
				)
			}
			fmt.Fprintf(sp.w, "\r\x1b[2K%s", line)
			sp.mu.Unlock()
			i++
		}
	}
}

func renderProgressBar(cur, total, width int, st ansiStyle) string {
	if total <= 0 || width <= 0 {
		return ""
	}
	filled := int(float64(cur) / float64(total) * float64(width))
	if filled > width {
		filled = width
	}
	if filled < 0 {
		filled = 0
	}
	return st.dim("[") + st.boldCyan(strings.Repeat("█", filled)) + st.dim(strings.Repeat("░", width-filled)+"]")
}
