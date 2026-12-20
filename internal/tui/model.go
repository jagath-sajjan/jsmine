package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jagath-sajjan/jsmine/internal/diff"
	"github.com/jagath-sajjan/jsmine/internal/output"
)

// ErrNotTTY is returned when Run is called without an interactive terminal so
// callers can fall back cleanly to standard pipe-friendly output.
var ErrNotTTY = errors.New("stdout/stdin is not a terminal")

// Tab identifies one of the top-level TUI tabs.
type Tab int

const (
	TabEndpoints Tab = iota
	TabSecrets
	TabSinks
	TabFlags
	TabDeps
	TabDiff
)

var tabNames = []string{"Endpoints", "Secrets", "Sinks", "Flags", "Deps", "Diff"}

// SortMode controls findings ordering inside the table.
type SortMode int

const (
	SortSeverity SortMode = iota
	SortConfidence
	SortSource
)

func (s SortMode) String() string {
	switch s {
	case SortConfidence:
		return "confidence"
	case SortSource:
		return "source"
	default:
		return "severity"
	}
}

// Live messages delivered to the Bubble Tea model.
type (
	// FindingsMsg replaces the displayed findings snapshot.
	FindingsMsg []output.Finding
	// DiffMsg updates the Diff tab entries.
	DiffMsg []diff.Change
	// ProgressMsg updates the header progress line.
	ProgressMsg string
	// ScanDoneMsg signals that the background scan finished (or failed).
	ScanDoneMsg struct {
		Err error
	}
)

// Options configures the interactive TUI model.
type Options struct {
	Mode      string // "SCAN" or "WATCH"
	Target    string
	NoRedact  bool
	NoColor   bool
	Findings  []output.Finding
	Changes   []diff.Change
	CopyFunc  func(string) error
	OpenFunc  func(string) error
	LookupEnv func(string) (string, bool)
}

// Model implements tea.Model for exploring jsmine findings interactively.
type Model struct {
	mode      string
	target    string
	progress  string
	done      bool
	scanErr   string
	redact    bool
	theme     Theme
	activeTab Tab
	sortMode  SortMode
	cursor    int
	width     int
	height    int

	filtering bool
	filter    string
	statusMsg string

	findings []output.Finding
	changes  []diff.Change

	copyFn func(string) error
	openFn func(string) error
}

// NewModel constructs a TUI Model initialized with opts.
func NewModel(opts Options) Model {
	mode := strings.ToUpper(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "SCAN"
	}
	copyFn := opts.CopyFunc
	if copyFn == nil {
		copyFn = CopyToClipboard
	}
	openFn := opts.OpenFunc
	if openFn == nil {
		openFn = OpenLocation
	}
	return Model{
		mode:     mode,
		target:   opts.Target,
		progress: "running...",
		redact:   !opts.NoRedact,
		theme:    NewTheme(opts.NoColor),
		width:    100,
		height:   28,
		findings: append([]output.Finding(nil), opts.Findings...),
		changes:  append([]diff.Change(nil), opts.Changes...),
		copyFn:   copyFn,
		openFn:   openFn,
	}
}

// Init satisfies tea.Model.
func (m Model) Init() tea.Cmd { return nil }

// Update processes keyboard, resize, and background scan messages.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case FindingsMsg:
		m.findings = append([]output.Finding(nil), msg...)
		m.clampCursor()
		return m, nil

	case DiffMsg:
		m.changes = append([]diff.Change(nil), msg...)
		m.clampCursor()
		return m, nil

	case ProgressMsg:
		m.progress = string(msg)
		return m, nil

	case ScanDoneMsg:
		m.done = true
		if msg.Err != nil {
			m.scanErr = msg.Err.Error()
			m.progress = "error"
		} else {
			m.progress = "complete"
		}
		return m, nil

	case tea.KeyMsg:
		if m.filtering {
			return m.handleFilterKey(msg), nil
		}
		return m.handleNormalKey(msg)
	}
	return m, nil
}

func (m Model) handleFilterKey(msg tea.KeyMsg) Model {
	switch msg.Type {
	case tea.KeyEsc:
		m.filtering = false
		m.filter = ""
		m.cursor = 0
		m.statusMsg = "filter cleared"
	case tea.KeyEnter:
		m.filtering = false
		m.cursor = 0
		m.statusMsg = fmt.Sprintf("filter: %q", m.filter)
	case tea.KeyBackspace, tea.KeyDelete:
		r := []rune(m.filter)
		if len(r) > 0 {
			m.filter = string(r[:len(r)-1])
			m.cursor = 0
		}
	case tea.KeyRunes:
		m.filter += string(msg.Runes)
		m.cursor = 0
	case tea.KeySpace:
		m.filter += " "
		m.cursor = 0
	}
	return m
}

func (m Model) handleNormalKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "tab", "l", "right":
		m.activeTab = (m.activeTab + 1) % Tab(len(tabNames))
		m.cursor = 0
	case "shift+tab", "h", "left":
		m.activeTab = (m.activeTab + Tab(len(tabNames)) - 1) % Tab(len(tabNames))
		m.cursor = 0
	case "1":
		m.activeTab, m.cursor = TabEndpoints, 0
	case "2":
		m.activeTab, m.cursor = TabSecrets, 0
	case "3":
		m.activeTab, m.cursor = TabSinks, 0
	case "4":
		m.activeTab, m.cursor = TabFlags, 0
	case "5":
		m.activeTab, m.cursor = TabDeps, 0
	case "6":
		m.activeTab, m.cursor = TabDiff, 0
	case "j", "down":
		if m.cursor < m.rowCount()-1 {
			m.cursor++
		}
	case "k", "up":
		if m.cursor > 0 {
			m.cursor--
		}
	case "g", "home":
		m.cursor = 0
	case "G", "end":
		if n := m.rowCount(); n > 0 {
			m.cursor = n - 1
		}
	case "s":
		m.sortMode = (m.sortMode + 1) % 3
		m.cursor = 0
		m.statusMsg = "sorted by " + m.sortMode.String()
	case "r":
		m.redact = !m.redact
		if m.redact {
			m.statusMsg = "secret redaction ON"
		} else {
			m.statusMsg = "secret redaction OFF"
		}
	case "/":
		m.filtering = true
		m.statusMsg = ""
	case "esc":
		if m.filter != "" {
			m.filter = ""
			m.cursor = 0
			m.statusMsg = "filter cleared"
		}
	case "y", "c":
		val := m.selectedCopyValue()
		if val == "" {
			m.statusMsg = "nothing selected to copy"
			break
		}
		if err := m.copyFn(val); err != nil {
			m.statusMsg = "copy failed: " + err.Error()
		} else {
			m.statusMsg = "copied selection to clipboard"
		}
	case "o":
		loc := m.selectedOpenLocation()
		if loc == "" {
			m.statusMsg = "no source location to open"
			break
		}
		if err := m.openFn(loc); err != nil {
			m.statusMsg = "open failed: " + err.Error()
		} else {
			m.statusMsg = "opened " + loc
		}
	}
	return m, nil
}

func (m *Model) clampCursor() {
	n := m.rowCount()
	if n == 0 {
		m.cursor = 0
		return
	}
	if m.cursor >= n {
		m.cursor = n - 1
	}
}

func (m Model) rowCount() int {
	if m.activeTab == TabDiff {
		return len(m.visibleChanges())
	}
	return len(m.visibleFindings(m.activeTab))
}

func (m Model) displayValue(f output.Finding) string {
	val := f.Value
	if m.redact && strings.EqualFold(f.Type, output.FindingTypeSecret) {
		val = output.Redact(val)
	}
	if f.Method != "" && strings.EqualFold(f.Type, "endpoint") {
		return f.Method + " " + val
	}
	return val
}

func (m Model) displayContext(f output.Finding) string {
	ctx := f.Context
	if m.redact && strings.EqualFold(f.Type, output.FindingTypeSecret) && f.Value != "" {
		ctx = strings.ReplaceAll(ctx, f.Value, output.Redact(f.Value))
	}
	return ctx
}

func (m Model) tabCount(tab Tab) int {
	if tab == TabDiff {
		return len(m.visibleChanges())
	}
	return len(m.visibleFindings(tab))
}

func matchesTab(f output.Finding, tab Tab) bool {
	t := strings.ToLower(f.Type)
	switch tab {
	case TabEndpoints:
		return t == "endpoint"
	case TabSecrets:
		return t == output.FindingTypeSecret || t == "dev-path"
	case TabSinks:
		return t == "sink"
	case TabFlags:
		return t == "flag" || t == "internal-path"
	case TabDeps:
		return t == "dep" || t == "framework" || t == "sourcemap" || t == "archived-js"
	default:
		return false
	}
}

func (m Model) visibleFindings(tab Tab) []output.Finding {
	q := strings.ToLower(strings.TrimSpace(m.filter))
	var out []output.Finding
	for _, f := range m.findings {
		if !matchesTab(f, tab) {
			continue
		}
		if q != "" {
			hay := strings.ToLower(f.Value + " " + f.RuleID + " " + f.SourceURL + " " + f.Method + " " + f.Context)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b output.Finding) int {
		switch m.sortMode {
		case SortConfidence:
			if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
				return c
			}
		case SortSource:
			if c := cmp.Compare(a.SourceURL, b.SourceURL); c != 0 {
				return c
			}
		default:
			if c := cmp.Compare(output.SeverityRank(b.Severity), output.SeverityRank(a.Severity)); c != 0 {
				return c
			}
			if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
				return c
			}
		}
		if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		return cmp.Compare(a.Value, b.Value)
	})
	return out
}

func (m Model) visibleChanges() []diff.Change {
	q := strings.ToLower(strings.TrimSpace(m.filter))
	var out []diff.Change
	for _, ch := range m.changes {
		if q != "" {
			hay := strings.ToLower(ch.Category + " " + ch.Summary + " " + ch.URL + " " + ch.RuleID)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, ch)
	}
	return out
}

func (m Model) selectedCopyValue() string {
	if m.activeTab == TabDiff {
		chs := m.visibleChanges()
		if m.cursor < len(chs) {
			return chs[m.cursor].Summary
		}
		return ""
	}
	list := m.visibleFindings(m.activeTab)
	if m.cursor < len(list) {
		return m.displayValue(list[m.cursor])
	}
	return ""
}

func (m Model) selectedOpenLocation() string {
	if m.activeTab == TabDiff {
		chs := m.visibleChanges()
		if m.cursor < len(chs) {
			return chs[m.cursor].URL
		}
		return ""
	}
	list := m.visibleFindings(m.activeTab)
	if m.cursor < len(list) {
		return list[m.cursor].SourceURL
	}
	return ""
}

// View renders the full interactive layout.
func (m Model) View() string {
	var b strings.Builder

	// 1. Header bar.
	badge := m.theme.BadgeSafe.Render("REDACTED")
	if !m.redact {
		badge = m.theme.BadgeRaw.Render("RAW")
	}
	headerText := fmt.Sprintf("%s  [%s]  target: %s  |  %s  |  sort: %s  %s",
		m.theme.HeaderTitle.Render("jsmine"),
		m.mode,
		m.target,
		m.progress,
		m.sortMode.String(),
		badge,
	)
	b.WriteString(m.theme.Header.Width(max(m.width, 40)).Render(headerText))
	b.WriteByte('\n')

	// 2. Tab bar.
	var tabs []string
	for i, name := range tabNames {
		label := fmt.Sprintf("%d:%s (%d)", i+1, name, m.tabCount(Tab(i)))
		if Tab(i) == m.activeTab {
			tabs = append(tabs, m.theme.TabActive.Render(label))
		} else {
			tabs = append(tabs, m.theme.TabInactive.Render(label))
		}
	}
	b.WriteString(strings.Join(tabs, " "))
	b.WriteByte('\n')

	// 3. Optional filter bar.
	if m.filtering || m.filter != "" {
		cursorMark := ""
		if m.filtering {
			cursorMark = "_"
		}
		b.WriteString(m.theme.FilterBar.Width(max(m.width, 40)).Render("filter: " + m.filter + cursorMark))
		b.WriteByte('\n')
	}

	// 4. Findings/Diff table.
	listHeight := max(m.height-12, 5)
	if m.activeTab == TabDiff {
		b.WriteString(m.renderDiffList(listHeight))
	} else {
		b.WriteString(m.renderFindingsList(listHeight))
	}

	// 5. Detail pane.
	b.WriteString(m.renderDetailPane())
	b.WriteByte('\n')

	// 6. Status + keybinding footer.
	if m.scanErr != "" {
		b.WriteString(m.theme.SevHigh.Render("error: " + m.scanErr))
		b.WriteByte('\n')
	} else if m.statusMsg != "" {
		b.WriteString(m.theme.StatusBar.Render(m.statusMsg))
		b.WriteByte('\n')
	}
	keys := "j/k ↑/↓ move • tab/1-6 switch • / filter • s sort • r redact • y copy • o open • q quit"
	b.WriteString(m.theme.Footer.Render(keys))
	return b.String()
}

func (m Model) renderFindingsList(maxRows int) string {
	list := m.visibleFindings(m.activeTab)
	if len(list) == 0 {
		return m.theme.Muted.Render("  (no findings in this tab)\n")
	}
	start := 0
	if m.cursor >= maxRows {
		start = m.cursor - maxRows + 1
	}
	end := min(start+maxRows, len(list))

	var b strings.Builder
	for i := start; i < end; i++ {
		f := list[i]
		prefix := "  "
		style := m.theme.RowNormal
		if i == m.cursor {
			prefix = "▸ "
			style = m.theme.RowSelected
		}
		val := truncate(m.displayValue(f), max(m.width-48, 24))
		row := fmt.Sprintf("%s%s  conf=%3d  %-24s  %s", prefix, m.theme.severityBadge(f.Severity), f.Confidence, truncate(f.RuleID, 24), val)
		b.WriteString(style.Render(row))
		b.WriteByte('\n')
	}
	return b.String()
}

func (m Model) renderDiffList(maxRows int) string {
	list := m.visibleChanges()
	if len(list) == 0 {
		return m.theme.Muted.Render("  (no snapshot diff changes yet)\n")
	}
	start := 0
	if m.cursor >= maxRows {
		start = m.cursor - maxRows + 1
	}
	end := min(start+maxRows, len(list))

	var b strings.Builder
	for i := start; i < end; i++ {
		ch := list[i]
		prefix := "  "
		style := m.theme.RowNormal
		if i == m.cursor {
			prefix = "▸ "
			style = m.theme.RowSelected
		}
		marker := "REM"
		if ch.IsNew {
			marker = "NEW"
		} else if ch.Category == "changed_asset" || ch.Category == "changed_severity" {
			marker = "CHG"
		}
		row := fmt.Sprintf("%s[%s] %s  %-18s  %s", prefix, marker, m.theme.severityBadge(ch.Interest), ch.Category, truncate(ch.Summary, max(m.width-42, 24)))
		b.WriteString(style.Render(row))
		b.WriteByte('\n')
	}
	return b.String()
}

func (m Model) renderDetailPane() string {
	var b strings.Builder
	if m.activeTab == TabDiff {
		list := m.visibleChanges()
		if len(list) == 0 || m.cursor >= len(list) {
			return m.theme.DetailBox.Width(max(m.width-2, 38)).Render(m.theme.Muted.Render("Select a diff entry to inspect details."))
		}
		ch := list[m.cursor]
		fmt.Fprintf(&b, "%s %s (%s, score=%d)\n", m.theme.DetailLabel.Render("Change:"), ch.Category, ch.Interest, ch.InterestScore)
		fmt.Fprintf(&b, "%s %s\n", m.theme.DetailLabel.Render("Summary:"), ch.Summary)
		if ch.URL != "" {
			fmt.Fprintf(&b, "%s %s", m.theme.DetailLabel.Render("Target:"), ch.URL)
		}
		return m.theme.DetailBox.Width(max(m.width-2, 38)).Render(strings.TrimRight(b.String(), "\n"))
	}

	list := m.visibleFindings(m.activeTab)
	if len(list) == 0 || m.cursor >= len(list) {
		return m.theme.DetailBox.Width(max(m.width-2, 38)).Render(m.theme.Muted.Render("Select a finding to inspect context and location."))
	}
	f := list[m.cursor]
	fmt.Fprintf(&b, "%s %s  %s %s  %s %s\n",
		m.theme.DetailLabel.Render("Rule:"), f.RuleID,
		m.theme.DetailLabel.Render("Severity:"), strings.ToUpper(f.Severity),
		m.theme.DetailLabel.Render("Certainty:"), orNA(f.Certainty),
	)
	fmt.Fprintf(&b, "%s %s\n", m.theme.DetailLabel.Render("Value:"), m.displayValue(f))
	loc := f.SourceURL
	if f.Line > 0 {
		loc = fmt.Sprintf("%s:%d:%d", f.SourceURL, f.Line, max(f.Column, 1))
	}
	fmt.Fprintf(&b, "%s %s\n", m.theme.DetailLabel.Render("Location:"), loc)
	if len(f.Params) > 0 || len(f.Headers) > 0 {
		fmt.Fprintf(&b, "%s params=%v headers=%v\n", m.theme.DetailLabel.Render("Details:"), f.Params, f.Headers)
	}
	if ctx := m.displayContext(f); ctx != "" {
		fmt.Fprintf(&b, "%s %s", m.theme.DetailLabel.Render("Context:"), truncate(ctx, max(m.width-14, 40)))
	}
	return m.theme.DetailBox.Width(max(m.width-2, 38)).Render(strings.TrimRight(b.String(), "\n"))
}

// Run starts the interactive Bubble Tea program when stdin and stdout are TTYs.
// It returns ErrNotTTY immediately in non-interactive/piped environments.
func Run(ctx context.Context, stdin io.Reader, stdout io.Writer, opts Options, worker func(context.Context, func(tea.Msg))) error {
	if !output.IsTerminal(stdin) || !output.IsTerminal(stdout) {
		return ErrNotTTY
	}
	noColor := opts.NoColor
	if !noColor {
		noColor = !output.ShouldColor(stdout, false, opts.LookupEnv)
	}
	opts.NoColor = noColor

	m := NewModel(opts)
	p := tea.NewProgram(m, tea.WithInput(stdin), tea.WithOutput(stdout), tea.WithAltScreen(), tea.WithContext(ctx))
	if worker != nil {
		go worker(ctx, p.Send)
	}
	_, err := p.Run()
	return err
}

func truncate(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-3]) + "..."
}

func orNA(s string) string {
	if s == "" {
		return "n/a"
	}
	return s
}
