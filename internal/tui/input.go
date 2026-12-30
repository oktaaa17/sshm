package tui

import (
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
)

// applyLineInputEdit updates *field and cursor *pos for cursor-aware editing,
// word deletion (Ctrl+W), clear line (Ctrl+U), and paste with Windows NUL filtering (P-05).
func applyLineInputEdit(msg tea.KeyMsg, field *string, pos *int) bool {
	if field == nil {
		return false
	}
	runes := []rune(*field)
	cur := len(runes)
	if pos != nil {
		cur = *pos
		if cur < 0 {
			cur = 0
		}
		if cur > len(runes) {
			cur = len(runes)
		}
	}

	switch msg.Type {
	case tea.KeyLeft:
		if cur > 0 {
			cur--
		}
	case tea.KeyRight:
		if cur < len(runes) {
			cur++
		}
	case tea.KeyHome, tea.KeyCtrlA:
		cur = 0
	case tea.KeyEnd, tea.KeyCtrlE:
		cur = len(runes)
	case tea.KeyBackspace:
		if cur > 0 {
			runes = append(runes[:cur-1], runes[cur:]...)
			cur--
			*field = string(runes)
		}
	case tea.KeyDelete:
		if cur < len(runes) {
			runes = append(runes[:cur], runes[cur+1:]...)
			*field = string(runes)
		}
	case tea.KeyCtrlU:
		runes = runes[cur:]
		cur = 0
		*field = string(runes)
	case tea.KeyCtrlW:
		end := cur
		for cur > 0 && unicode.IsSpace(runes[cur-1]) {
			cur--
		}
		for cur > 0 && !unicode.IsSpace(runes[cur-1]) {
			cur--
		}
		runes = append(runes[:cur], runes[end:]...)
		*field = string(runes)
	default:
		txt := extractPrintableRunes(msg)
		if txt == "" {
			return false
		}
		ins := []rune(txt)
		next := make([]rune, 0, len(runes)+len(ins))
		next = append(next, runes[:cur]...)
		next = append(next, ins...)
		next = append(next, runes[cur:]...)
		cur += len(ins)
		*field = string(next)
	}

	if pos != nil {
		*pos = cur
	}
	return true
}
