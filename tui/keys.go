package tui

import "github.com/charmbracelet/bubbles/key"

type globalKeyMap struct {
	NextTab    key.Binding
	PrevTab    key.Binding
	NextSubTab key.Binding
	PrevSubTab key.Binding
	Pause      key.Binding
	Quit       key.Binding
}

var gkeys = globalKeyMap{
	NextTab: key.NewBinding(
		key.WithKeys("tab", "l"),
		key.WithHelp("tab/l", "next tab"),
	),
	PrevTab: key.NewBinding(
		key.WithKeys("shift+tab", "h"),
		key.WithHelp("S-tab/h", "prev tab"),
	),
	NextSubTab: key.NewBinding(
		key.WithKeys("]"),
		key.WithHelp("]", "next view"),
	),
	PrevSubTab: key.NewBinding(
		key.WithKeys("["),
		key.WithHelp("[", "prev view"),
	),
	Pause: key.NewBinding(
		key.WithKeys("p"),
		key.WithHelp("p", "pause"),
	),
	Quit: key.NewBinding(
		key.WithKeys("q", "ctrl+c"),
		key.WithHelp("q", "quit"),
	),
}
