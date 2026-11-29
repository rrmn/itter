package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/term"

	"github.com/rrmn/itter-client/internal/api"
	"github.com/rrmn/itter-client/internal/relay"
)

// dmHub is the DMs of one running itter: it keeps them current in the
// background (so new ones show in the title) and, when asked, prints the new
// ones or runs a chat, right where the cursor is.
type dmHub struct {
	name     string
	out      io.Writer
	onUnread func(total int, from map[string]int)
	cooked   func() // the terminal's normal mode, for the questions of a setup
	raw      func() // back to the mode of the itter view
	embedded bool   // inside the itter view

	mu     sync.Mutex
	a      *app
	sendCh chan sendReq
	prog   *tea.Program // the chat on screen, nil while there is none
	late   []string     // what went wrong after its chat was left
}

// startIfReady starts the background work if this device is set up for DMs.
// If it is not, that waits for the first dm.
func (h *dmHub) startIfReady() {
	if needsFirstRun() {
		return
	}
	if a, err := open(); err == nil {
		h.start(a)
	}
}

func (h *dmHub) start(a *app) {
	h.mu.Lock()
	h.a, h.sendCh = a, make(chan sendReq, 256)
	ch := h.sendCh
	h.mu.Unlock()
	go sendWorker(a, ch, h.deliver)
	go pollLoop(a, h.deliver)
	h.reportUnread()
}

func (h *dmHub) deliver(msg tea.Msg) {
	h.mu.Lock()
	p := h.prog
	if d, ok := msg.(sendDoneMsg); ok && p == nil && d.err != nil {
		h.late = append(h.late, fmt.Sprintf("Not sent to @%s: %s", d.req.target, explain(d.err)))
	}
	h.mu.Unlock()
	if p != nil {
		p.Send(msg)
	}
	if _, ok := msg.(pollMsg); ok {
		h.reportUnread()
	}
}

func (h *dmHub) reportUnread() {
	h.mu.Lock()
	a := h.a
	h.mu.Unlock()
	if a != nil && h.onUnread != nil {
		h.onUnread(a.unreadCount(), a.unreadFrom())
	}
}

// say prints lines where the cursor is. The terminal may be in raw mode, so
// each one ends the way that needs.
func (h *dmHub) say(lines ...string) {
	for _, l := range lines {
		fmt.Fprint(h.out, l+"\r\n")
	}
}

// tell prints a sentence of this program's own, wrapped to the terminal.
func (h *dmHub) tell(color, text string) {
	for _, l := range wrap(clean(text), h.width()-1) {
		if color != "" {
			l = color + l + Reset
		}
		h.say(l)
	}
}

func (h *dmHub) width() int {
	if f, ok := h.out.(*os.File); ok {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 20 {
			return w
		}
	}
	return 80
}

// open is what dm does: without a name it prints the new DMs, with one it
// is the chat with them, until the user leaves it. The first time on a
// device, it makes the keys.
func (h *dmHub) open(target string) {
	h.mu.Lock()
	a := h.a
	h.mu.Unlock()
	if a == nil {
		if a = h.setUp(); a == nil {
			return
		}
	}
	h.mu.Lock()
	late := h.late
	h.late = nil
	h.mu.Unlock()
	for _, l := range late {
		h.say(alert(l, h.width()-1)...)
	}
	if target == "" {
		h.news(a)
	} else if err := h.chat(a, target); err != nil {
		h.tell("", explainLocal(err))
	}
	h.reportUnread()
}

// news prints what came in since the user last looked.
func (h *dmHub) news(a *app) {
	_ = a.v.Refresh()
	lines, seen := newDMs(a, h.width())
	switch {
	case len(lines) > 0:
		h.say(lines...)
	case len(a.v.ContactList()) == 0:
		h.say(FgBrightBlk + "Just...silence. Say hi to someone: " + Reset + Bold + "dm @user" + Reset)
	default:
		h.say(FgBrightBlk + "Nothing new. All quiet on the DM front." + Reset)
	}
	if len(seen) > 0 {
		_ = a.v.Update(func() error { a.v.MarkRead(seen); return nil })
	}
}

// reachable says whether peer can get DMs, for someone the user has not
// written with before. name is how itter spells them.
func reachable(a *app, peer string) (name string, err error) {
	d, err := a.rc.Directory(peer)
	switch st := relay.Status(err); {
	case st == http.StatusNotFound:
		return "", userErrf("There's no itter user @%s. Are you making stuff up?", peer)
	case st == http.StatusGone:
		return "", errNoDMs(peer)
	case err != nil:
		return "", err
	}
	if d != nil && api.ValidUsername(d.Username) && strings.EqualFold(d.Username, peer) {
		return d.Username, nil
	}
	return peer, nil
}

// chat is the conversation with target, until the user leaves it. An error
// means there is none to have.
func (h *dmHub) chat(a *app, target string) error {
	peer := a.resolve(target)
	me, _ := a.v.Me()
	switch {
	case !api.ValidUsername(peer):
		return userErrf("Ehm... %q isn't an itter username.", peer)
	case strings.EqualFold(peer, me):
		return userErrf("You can't DM yourself. (Believe me, I tried.)")
	}
	if _, known := a.v.ContactInfo(peer); !known {
		name, err := reachable(a, peer)
		if err != nil {
			return err
		}
		peer = name
	}
	h.mu.Lock()
	ch := h.sendCh
	h.mu.Unlock()
	m := newChat(a, peer, ch, h.width())
	m.embedded = h.embedded
	h.say(m.history()...)

	p := tea.NewProgram(m, tea.WithOutput(h.out))
	h.mu.Lock()
	h.prog = p
	h.mu.Unlock()
	_, _ = p.Run()
	h.mu.Lock()
	h.prog = nil
	h.mu.Unlock()
	// What was on screen is read, saved now: the chat may have closed before
	// it got to that.
	read := map[string]int{m.peer: m.shown}
	return a.v.Update(func() error { a.v.MarkRead(read); return nil })
}

// setUp makes this device's keys, the first time dm is typed on it. There is
// nothing to answer (unless the account has DMs on another device already:
// then it asks whether to add this one). nil means there are no DMs.
func (h *dmHub) setUp() *app {
	h.cooked()
	defer h.raw()
	if err := setUpDMs(newPrompter(os.Stdin, h.out), h.out, h.name); err != nil {
		fmt.Fprintln(h.out, explainLocal(err))
		return nil
	}
	a, err := open()
	if err != nil {
		fmt.Fprintln(h.out, explainLocal(err))
		return nil
	}
	h.start(a)
	return a
}

// unreadCount is how many received messages have not been shown yet.
func (a *app) unreadCount() int {
	n := 0
	for _, c := range a.unreadFrom() {
		n += c
	}
	return n
}

// unreadFrom is how many received messages have not been shown yet, by who
// sent them.
func (a *app) unreadFrom() map[string]int {
	read := a.v.ReadCounts()
	from := map[string]int{}
	for name, msgs := range a.v.GetAllMessages() {
		for i := min(read[name], len(msgs)); i < len(msgs); i++ {
			if !msgs[i].IsOut && !msgs[i].IsSystem {
				from[name]++
			}
		}
	}
	return from
}
