package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Theme holds lipgloss styles for the dark, high-contrast TUI. When NoColor is
// true, every style degrades cleanly to plain text without ANSI escapes.
type Theme struct {
	NoColor bool

	Header      lipgloss.Style
	HeaderTitle lipgloss.Style
	BadgeSafe   lipgloss.Style
	BadgeRaw    lipgloss.Style
	TabActive   lipgloss.Style
	TabInactive lipgloss.Style
	RowSelected lipgloss.Style
	RowNormal   lipgloss.Style
	DetailBox   lipgloss.Style
	DetailLabel lipgloss.Style
	FilterBar   lipgloss.Style
	Footer      lipgloss.Style
	StatusBar   lipgloss.Style
	Muted       lipgloss.Style

	SevCritical lipgloss.Style
	SevHigh     lipgloss.Style
	SevMedium   lipgloss.Style
	SevLow      lipgloss.Style
	SevInfo     lipgloss.Style
}

// NewTheme builds a dark high-contrast theme, or an unstyled theme when noColor is true.
func NewTheme(noColor bool) Theme {
	if noColor {
		plain := lipgloss.NewStyle()
		return Theme{
			NoColor:     true,
			Header:      plain,
			HeaderTitle: plain,
			BadgeSafe:   plain,
			BadgeRaw:    plain,
			TabActive:   plain,
			TabInactive: plain,
			RowSelected: plain,
			RowNormal:   plain,
			DetailBox:   plain,
			DetailLabel: plain,
			FilterBar:   plain,
			Footer:      plain,
			StatusBar:   plain,
			Muted:       plain,
			SevCritical: plain,
			SevHigh:     plain,
			SevMedium:   plain,
			SevLow:      plain,
			SevInfo:     plain,
		}
	}

	return Theme{
		Header:      lipgloss.NewStyle().Background(lipgloss.Color("#0F172A")).Foreground(lipgloss.Color("#E2E8F0")).Padding(0, 1),
		HeaderTitle: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#38BDF8")),
		BadgeSafe:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#0F172A")).Background(lipgloss.Color("#34D399")).Padding(0, 1),
		BadgeRaw:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#0F172A")).Background(lipgloss.Color("#F87171")).Padding(0, 1),
		TabActive:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#0F172A")).Background(lipgloss.Color("#38BDF8")).Padding(0, 1),
		TabInactive: lipgloss.NewStyle().Foreground(lipgloss.Color("#94A3B8")).Background(lipgloss.Color("#1E293B")).Padding(0, 1),
		RowSelected: lipgloss.NewStyle().Bold(true).Background(lipgloss.Color("#1E3A5F")).Foreground(lipgloss.Color("#F8FAFC")),
		RowNormal:   lipgloss.NewStyle().Foreground(lipgloss.Color("#E2E8F0")),
		DetailBox:   lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#38BDF8")).Padding(0, 1),
		DetailLabel: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7DD3FC")),
		FilterBar:   lipgloss.NewStyle().Foreground(lipgloss.Color("#FDE047")).Background(lipgloss.Color("#1E293B")).Padding(0, 1),
		Footer:      lipgloss.NewStyle().Foreground(lipgloss.Color("#94A3B8")).Padding(0, 1),
		StatusBar:   lipgloss.NewStyle().Foreground(lipgloss.Color("#34D399")).Padding(0, 1),
		Muted:       lipgloss.NewStyle().Foreground(lipgloss.Color("#64748B")),

		SevCritical: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#DC2626")).Padding(0, 1),
		SevHigh:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FCA5A5")),
		SevMedium:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FDE047")),
		SevLow:      lipgloss.NewStyle().Foreground(lipgloss.Color("#67E8F9")),
		SevInfo:     lipgloss.NewStyle().Foreground(lipgloss.Color("#94A3B8")),
	}
}

func (th Theme) severityBadge(sev string) string {
	label := strings.ToUpper(strings.TrimSpace(sev))
	if label == "" {
		label = "INFO"
	}
	if len(label) < 4 {
		label = label + strings.Repeat(" ", 4-len(label))
	}
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return th.SevCritical.Render("CRIT")
	case "high":
		return th.SevHigh.Render("HIGH")
	case "medium":
		return th.SevMedium.Render("MED ")
	case "low":
		return th.SevLow.Render("LOW ")
	default:
		return th.SevInfo.Render("INFO")
	}
}
