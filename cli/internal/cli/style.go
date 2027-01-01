package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// ansiStyle provides clean, TTY-aware ANSI color formatting for ShadowHorn CLI.
// Automatically disables colors when stdout is piped, NO_COLOR is set, or
// --no-color is passed (keeping tests and piped scripts 100% clean).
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

func (s ansiStyle) bold(t string) string        { return s.wrap("1", t) }
func (s ansiStyle) dim(t string) string         { return s.wrap("2", t) }
func (s ansiStyle) underline(t string) string   { return s.wrap("4", t) }
func (s ansiStyle) red(t string) string         { return s.wrap("31", t) }
func (s ansiStyle) boldRed(t string) string     { return s.wrap("1;31", t) }
func (s ansiStyle) green(t string) string       { return s.wrap("32", t) }
func (s ansiStyle) boldGreen(t string) string   { return s.wrap("1;32", t) }
func (s ansiStyle) yellow(t string) string      { return s.wrap("33", t) }
func (s ansiStyle) boldYellow(t string) string  { return s.wrap("1;33", t) }
func (s ansiStyle) blue(t string) string        { return s.wrap("34", t) }
func (s ansiStyle) boldBlue(t string) string    { return s.wrap("1;34", t) }
func (s ansiStyle) magenta(t string) string     { return s.wrap("35", t) }
func (s ansiStyle) boldMagenta(t string) string { return s.wrap("1;35", t) }
func (s ansiStyle) cyan(t string) string        { return s.wrap("36", t) }
func (s ansiStyle) boldCyan(t string) string    { return s.wrap("1;36", t) }
func (s ansiStyle) white(t string) string       { return s.wrap("1;37", t) }
func (s ansiStyle) gray(t string) string        { return s.wrap("90", t) }

func (s ansiStyle) critBadge(t string) string {
	return s.wrap("1;97;41", " "+t+" ")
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
		return s.boldCyan("[API ]")
	}
	return s.blue("[HTML]")
}

func (s ansiStyle) confBadge(conf string) string {
	if strings.EqualFold(conf, "high") {
		return s.boldGreen("[HIGH]")
	}
	return s.yellow("[MED ]")
}

// printCyberBanner prints a compact, iconic ShadowHorn header for interactive scans.
func printCyberBanner(w io.Writer, st ansiStyle, version, target, mode string) {
	if version == "" {
		version = "dev"
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s  %s %s\n",
		st.boldCyan("┏┓┓ ┏┓┳┓┏┓┓ ┏┓ ┏┓┏┓┳┓┳┓"),
		st.white("ShadowHorn"),
		st.gray(version),
	)
	fmt.Fprintf(w, "  %s  %s\n",
		st.cyan("┗┓┣┫┣┫┃┃┃┃┃┃┃┣━┫┃┃┣┳┛┃┃"),
		st.gray("OSINT · Attack-Surface Recon · Threat Intel"),
	)
	fmt.Fprintf(w, "  %s  %s %s  %s %s\n",
		st.dim("┗┛┛┗┛┗┻┛┗┛┗┻┛┛ ┗┗┛┛┗┗┛┗"),
		st.gray("target:"), st.white(target),
		st.gray("mode:"), st.boldMagenta(strings.ToUpper(mode)),
	)
	fmt.Fprintf(w, "  %s\n\n", st.gray(strings.Repeat("━", 74)))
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
				bar := renderProgressBar(sp.checked, sp.total, 20, sp.st)
				pct := int(float64(sp.checked) * 100.0 / float64(sp.total))
				line = fmt.Sprintf("  %s %s %s %s  %s  %s",
					frame,
					sp.st.gray(sp.label),
					bar,
					sp.st.white(fmt.Sprintf("%3d%%", pct)),
					sp.st.boldGreen(fmt.Sprintf("%d found", sp.found)),
					sp.st.gray(fmt.Sprintf("(%d/%d · %.1fs)", sp.checked, sp.total, elapsed)),
				)
			} else {
				line = fmt.Sprintf("  %s %s  %s",
					frame,
					sp.st.gray(sp.label),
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
	return st.gray("[") + st.boldCyan(strings.Repeat("█", filled)) + st.gray(strings.Repeat("░", width-filled)+"]")
}
