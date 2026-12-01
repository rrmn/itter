package main

// A chat is a prompt in the same terminal, the way itter itself is one:
//
//	(alice)itter> dm @bob
//	@bob  saw your eet from the train
//	(alice)@bob> ha, yes
//	@bob  purist. respect.
//	(alice)@bob> exit
//	(alice)itter>
//
// What they write is printed, what you type goes to them, exit leaves. There
// is no screen of its own, no status line and nothing to learn first. Keys,
// safety numbers and devices keep quiet unless something is wrong or the user
// asks (a line that starts with a slash: /help).

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"unicode/utf8"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"

	"github.com/rrmn/itter-client/internal/api"
	"github.com/rrmn/itter-client/internal/relay"
	"github.com/rrmn/itter-client/internal/vault"
)

// chatHelp is /help in a chat, laid out the way itter's help is.
func chatHelp(peer string, embedded bool) []string {
	exit := "Later!"
	if embedded {
		exit = "Back to itter."
	}
	cmd := func(name, what string) string {
		return "  " + Bold + name + Reset + strings.Repeat(" ", 11-len(name)) + "- " + what
	}
	return []string{
		fmt.Sprintf("In a chat, what you type goes to @%s. Except:", peer),
		cmd("/sn", fmt.Sprintf("Your safety number with @%s, to compare.", peer)),
		cmd("/verify", "It matched? Then it's really them."),
		cmd("/unverify", "Take that back."),
		cmd("/accept", fmt.Sprintf("@%s has a new identity, and that's fine.", peer)),
		cmd("/reset", "Chat stuck? Start fresh."),
		cmd("/ignore", fmt.Sprintf("No more DMs from @%s. Phew. (/unignore forgives.)", peer)),
		cmd("/help", "Show this excellent help message again."),
		cmd("exit", exit),
		FgBrightBlk + "Two slashes send one: //like this" + Reset,
	}
}

const (
	historyShown = 10              // messages of earlier that a chat opens with
	leaveWait    = 5 * time.Second // how long leaving waits for sends on their way
)

// Messages delivered to the chat from background work.
type (
	pollMsg     struct{ err error }
	sendDoneMsg struct {
		req sendReq
		out sendOutcome
		err error
	}
	noteMsg struct {
		lines []string
		err   error
	}
	tickMsg  struct{}
	leaveMsg struct{}
)

type sendReq struct {
	target string
	text   string
}

// chatPrompt is what a chat with peer asks with.
func chatPrompt(me, peer string) string { return fmt.Sprintf("(%s)@%s> ", me, peer) }

// chatLines renders one line of a conversation: "@bob  text" for what came
// in (#channels and @users in itter's colours), the prompt and the text for
// what went out (as it looked when it was typed), a notice dimmed.
func chatLines(me, peer string, msg vault.ChatMsg, width int) []string {
	if width < 20 {
		width = 80
	}
	text := clean(msg.Text)
	switch {
	case msg.IsSystem && strings.HasPrefix(text, identityAlarm):
		return alert(text, width-1)
	case msg.IsSystem && isNumber(text):
		return wrap(text, width-1)
	case msg.IsSystem:
		return dim(wrap(text, width-1))
	}
	lead, color := "@"+clean(peer)+"  ", FgCyan
	status := ""
	if msg.IsOut {
		lead, color = chatPrompt(me, clean(peer)), ""
		switch msg.Status {
		case vault.StatusQueued:
			status = FgBrightBlk + " [not out yet]" + Reset
		case vault.StatusFailed:
			status = FgRed + " [not delivered]" + Reset
		}
	}
	leadW := runewidth.StringWidth(lead)
	if leadW > width/2 {
		leadW = 2 // a narrow terminal: the text gets the room
	}
	wrapped := wrap(text, width-leadW-1)
	out := make([]string, len(wrapped))
	for i, line := range wrapped {
		if !msg.IsOut {
			line = itterColors(line, me)
		}
		if i == 0 && color != "" {
			out[i] = color + strings.TrimRight(lead, " ") + Reset + "  " + line
		} else if i == 0 {
			out[i] = lead + line
		} else {
			out[i] = strings.Repeat(" ", leadW) + line
		}
	}
	out[len(out)-1] += status
	return out
}

func dim(lines []string) []string { return paint(FgBrightBlk, lines) }

func paint(color string, lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = color + l + Reset
	}
	return out
}

// alert renders trouble the way itter does: what it is in red (up to the
// first colon), the rest as it is.
func alert(text string, width int) []string {
	text = clean(text)
	head := len(text)
	if i := strings.Index(text, ": "); i >= 0 && i < 60 {
		head = i + 1
	}
	lines := wrap(text, width)
	out := make([]string, len(lines))
	for i, l := range lines {
		switch {
		case head <= 0:
			out[i] = l
		case head >= len(l):
			out[i] = FgRed + l + Reset
			head -= len(l) + 1 // and the space the line broke at
		default:
			for head < len(l) && !utf8.RuneStart(l[head]) {
				head++
			}
			out[i] = FgRed + l[:head] + Reset + l[head:]
			head = 0
		}
	}
	return out
}

// isNumber is whether s is a safety number: groups of digits.
func isNumber(s string) bool {
	digits := 0
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r != ' ':
			return false
		}
	}
	return digits >= 10
}

// stallLine is what a chat says when a post-quantum ratchet with peer is
// stalled: the protection it adds stops growing until a fresh session.
func stallLine(peer, why string) string {
	return fmt.Sprintf("Stuck: the post-quantum ratchet with @%s (%s). /reset @%s starts fresh.", peer, why, peer)
}

// newDMs is what `dm` without a name shows: what came in since the user last
// looked, oldest first, and how far each conversation has been read then.
func newDMs(a *app, width int) (lines []string, seen map[string]int) {
	type entry struct {
		peer string
		msg  vault.ChatMsg
	}
	me, _ := a.v.Me()
	read := a.v.ReadCounts()
	seen = map[string]int{}
	var news []entry
	for peer, msgs := range a.v.GetAllMessages() {
		if len(msgs) > read[peer] {
			seen[peer] = len(msgs)
		}
		for _, m := range msgs[min(read[peer], len(msgs)):] {
			if !m.IsOut { // what I sent myself is not news
				news = append(news, entry{peer, m})
			}
		}
	}
	sort.SliceStable(news, func(i, j int) bool {
		if news[i].msg.TS != news[j].msg.TS {
			return news[i].msg.TS < news[j].msg.TS
		}
		return news[i].peer < news[j].peer
	})
	for _, e := range news {
		lines = append(lines, chatLines(me, e.peer, e.msg, width)...)
	}
	return lines, seen
}

// chatModel is one open chat.
type chatModel struct {
	a    *app
	me   string
	peer string
	ti   textinput.Model

	width    int
	shown    int      // lines of the conversation that are on screen
	echo     []string // typed here, and the stored copy is still to come
	sending  int      // on their way
	sendCh   chan<- sendReq
	trouble  string // the connection problem that was last mentioned
	stalled  string // the stalled ratchet that was last mentioned
	embedded bool   // inside the itter view: leaving goes back to itter
	unread   int    // new DMs from others, for the title
	contact  func(string) (vault.ContactInfo, bool)

	leaving bool
	out     []string           // to print with the next update
	sink    func(lines string) // tests: gets what would be printed
}

func newChat(a *app, peer string, sendCh chan<- sendReq, width int) *chatModel {
	me, _ := a.v.Me()
	ti := textinput.New()
	ti.Focus()
	ti.CharLimit = api.MaxTextLen
	ti.Prompt = chatPrompt(me, peer)
	m := &chatModel{a: a, me: me, peer: peer, ti: ti, sendCh: sendCh, unread: -1, contact: a.v.ContactInfo}
	m.resize(width)
	return m
}

func (m *chatModel) resize(width int) {
	m.width = width
	m.ti.Width = max(10, width-runewidth.StringWidth(m.ti.Prompt)-1)
}

// say queues lines for the screen.
func (m *chatModel) say(lines ...string) { m.out = append(m.out, lines...) }

// fit breaks a line of this program's own at the terminal's width: a
// sentence at its spaces, an indented line (a safety number) as it is.
func (m *chatModel) fit(line string) []string {
	width := max(20, m.width) - 1
	if strings.HasPrefix(line, " ") {
		return wrapPre(clean(line), width)
	}
	return wrap(clean(line), width)
}

// answer queues what a command answered, the way itter answers: the answer
// as it is, then asides dimmed; a safety number as it is, trouble in red.
func (m *chatModel) answer(lines ...string) {
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, identityAlarm) || strings.HasPrefix(l, "Stuck:"):
			m.alarm(l)
		case i == 0 || isNumber(l):
			m.say(m.fit(l)...)
		default:
			m.note(l)
		}
	}
}

// note queues an aside.
func (m *chatModel) note(lines ...string) {
	for _, l := range lines {
		m.say(dim(m.fit(l))...)
	}
}

// oops says what didn't work, plainly, as itter does.
func (m *chatModel) oops(format string, args ...any) {
	m.say(m.fit(fmt.Sprintf(format, args...))...)
}

// alarm says what went wrong when it matters: what it is, in red.
func (m *chatModel) alarm(text string) { m.say(alert(text, max(20, m.width)-1)...) }

// history prints how the conversation stands when the chat opens: the last
// few lines, and everything that is new.
func (m *chatModel) history() []string {
	msgs := m.a.v.GetMessages(m.peer)
	from := min(max(0, len(msgs)-historyShown), m.a.v.ReadCounts()[m.peer])
	var out []string
	for _, msg := range msgs[from:] {
		out = append(out, chatLines(m.me, m.peer, msg, m.width)...)
	}
	m.shown = len(msgs)
	if len(msgs) == 0 {
		out = append(out, dim([]string{fmt.Sprintf("Psst... just you and @%s in here.", m.peer)})...)
	}
	m.checkStall()
	out = append(out, m.out...)
	m.out = nil
	return out
}

// checkStall says once that a post-quantum ratchet with the peer is stalled.
func (m *chatModel) checkStall() {
	info, _ := m.contact(m.peer)
	if info.Stalled == m.stalled {
		return
	}
	m.stalled = info.Stalled
	if info.Stalled != "" {
		m.alarm(stallLine(m.peer, info.Stalled))
	}
}

// catchUp queues what was added to the conversation since the last look.
func (m *chatModel) catchUp() {
	msgs := m.a.v.GetMessages(m.peer)
	for _, msg := range msgs[min(m.shown, len(msgs)):] {
		if msg.IsOut && !msg.IsSystem && m.typedHere(msg.Text) {
			continue // it is on screen already, where it was typed
		}
		m.say(chatLines(m.me, m.peer, msg, m.width)...)
	}
	m.shown = max(m.shown, len(msgs))
	m.checkStall()
}

func (m *chatModel) typedHere(text string) bool {
	for i, e := range m.echo {
		if e == text {
			m.echo = append(m.echo[:i:i], m.echo[i+1:]...)
			return true
		}
	}
	return false
}

// connection mentions a problem with the relay once, and its end once.
func (m *chatModel) connection(err error) {
	switch {
	case err == nil && m.trouble != "":
		m.trouble = ""
		m.note("Back online.")
	case err == nil:
	case retryable(err):
		m.waiting(explain(err))
	default:
		if text := explain(err); text != m.trouble {
			m.trouble = text
			m.alarm(text)
		}
	}
}

// waiting says, once per outage, that messages wait for the relay.
func (m *chatModel) waiting(why string) {
	if m.trouble == "" {
		m.trouble = "waiting"
		m.note(strings.TrimSpace(ended(why) + " What you write waits and goes out by itself."))
	}
}

func tick() tea.Cmd { return tea.Tick(5*time.Second, func(time.Time) tea.Msg { return tickMsg{} }) }

func (m *chatModel) Init() tea.Cmd { return tea.Batch(textinput.Blink, tick()) }

func (m *chatModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.resize(msg.Width)
		return m, nil
	case tickMsg:
		_ = m.a.v.Refresh() // another itter process may have written
		m.catchUp()
		return m.done(tick())
	case pollMsg:
		m.connection(msg.err)
		m.catchUp()
		return m.done()
	case noteMsg:
		if msg.err != nil {
			m.oops("%s", explain(msg.err))
		}
		m.answer(msg.lines...)
		m.catchUp()
		return m.done()
	case sendDoneMsg:
		m.sendDone(msg)
		m.catchUp()
		if m.leaving && m.sending == 0 {
			return m.done(tea.Quit)
		}
		return m.done()
	case leaveMsg:
		return m.done(tea.Quit)
	case tea.KeyMsg:
		if m.leaving {
			return m, nil
		}
		typing := m.ti.Value() != ""
		switch msg.Type {
		case tea.KeyCtrlC:
			if typing { // as in a shell: the line is dropped, not the chat
				m.ti.SetValue("")
				return m, nil
			}
			return m.bye()
		case tea.KeyCtrlD, tea.KeyEsc:
			if !typing {
				return m.bye()
			}
			if msg.Type == tea.KeyEsc {
				return m, nil
			}
		case tea.KeyCtrlCloseBracket:
			return m.bye()
		case tea.KeyEnter:
			text := strings.TrimSpace(m.ti.Value())
			if text == "" {
				return m, nil
			}
			m.ti.SetValue("")
			m.say(m.ti.Prompt + clean(text)) // stays where it was typed
			return m.enter(text)
		}
	}
	var cmd tea.Cmd
	m.ti, cmd = m.ti.Update(msg)
	return m, cmd
}

// done hands what was queued for the screen to bubbletea, which prints it
// above the prompt, and runs cmds after that.
func (m *chatModel) done(cmds ...tea.Cmd) (tea.Model, tea.Cmd) {
	if n := m.a.unreadCount(); m.embedded && n != m.unread {
		m.unread = n
		cmds = append(cmds, tea.SetWindowTitle(titleText(n)))
	}
	if m.shown > m.a.v.ReadCounts()[m.peer] {
		a, read := m.a, map[string]int{m.peer: m.shown}
		cmds = append(cmds, func() tea.Msg { // off the UI: it writes to disk
			_ = a.v.Update(func() error { a.v.MarkRead(read); return nil })
			return nil
		})
	}
	if len(m.out) == 0 {
		return m, tea.Batch(cmds...)
	}
	lines := strings.Join(m.out, "\n")
	m.out = nil
	if m.sink != nil {
		m.sink(lines)
		return m, tea.Batch(cmds...)
	}
	return m, tea.Sequence(tea.Println(lines), tea.Batch(cmds...))
}

// bye is leaving by key: it reads as if exit had been typed.
func (m *chatModel) bye() (tea.Model, tea.Cmd) {
	m.ti.SetValue("")
	m.say(m.ti.Prompt + "exit")
	return m.leave()
}

// leave ends the chat, once what was typed is on its way out.
func (m *chatModel) leave() (tea.Model, tea.Cmd) {
	m.leaving = true
	m.ti.Blur()
	if m.sending == 0 {
		return m.done(tea.Quit)
	}
	return m.done(tea.Tick(leaveWait, func(time.Time) tea.Msg { return leaveMsg{} }))
}

// enter handles a line the user typed.
func (m *chatModel) enter(text string) (tea.Model, tea.Cmd) {
	switch {
	case strings.EqualFold(text, "exit"):
		return m.leave()
	case strings.HasPrefix(text, "//"):
		m.send(text[1:])
		return m.done()
	case !strings.HasPrefix(text, "/"):
		m.send(text)
		return m.done()
	}
	fields := strings.Fields(text[1:])
	if len(fields) == 0 {
		return m.done()
	}
	// who a command is about: the chat's other end, unless it names someone
	who := m.peer
	if len(fields) > 1 {
		who = stripAt(fields[1])
	}
	a := m.a
	ask := func(f func() (string, error)) tea.Cmd {
		return func() tea.Msg { s, err := f(); return noteMsg{lines: lines(s), err: err} }
	}
	// What leaves its own word in the conversation (accept, reset) is not
	// said twice.
	once := func(f func() (string, error)) tea.Cmd {
		return func() tea.Msg {
			before := len(a.v.GetMessages(a.resolve(who)))
			s, err := f()
			if len(a.v.GetMessages(a.resolve(who))) > before {
				s = ""
			}
			return noteMsg{lines: lines(s), err: err}
		}
	}
	switch strings.ToLower(fields[0]) {
	case "exit", "quit":
		return m.leave()
	case "help", "h", "?":
		m.say(chatHelp(m.peer, m.embedded)...)
	case "sn", "safety-number":
		return m.done(func() tea.Msg { return noteMsg{lines: a.safetyReport(who)} })
	case "verify", "pin":
		return m.done(ask(func() (string, error) { return a.setVerified(who, true) }))
	case "unverify", "unpin":
		return m.done(ask(func() (string, error) { return a.setVerified(who, false) }))
	case "accept":
		return m.done(once(func() (string, error) { return a.accept(who) }))
	case "reset":
		return m.done(once(func() (string, error) { return a.reset(who) }))
	case "ignore":
		return m.done(once(func() (string, error) { return a.setIgnore(who, true) }))
	case "unignore":
		return m.done(once(func() (string, error) { return a.setIgnore(who, false) }))
	default:
		m.oops("Sorry, unknown command: /%s. Are you making stuff up? Try /help.", fields[0])
	}
	return m.done()
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func (m *chatModel) send(text string) {
	text = strings.TrimSpace(clean(text))
	if text == "" {
		return
	}
	select {
	case m.sendCh <- sendReq{target: m.peer, text: text}:
		m.sending++
		m.echo = append(m.echo, text)
	default:
		m.alarm("Whoa, slow down: too many messages on their way. That one wasn't sent.")
	}
}

func (m *chatModel) sendDone(d sendDoneMsg) {
	m.sending = max(0, m.sending-1)
	switch {
	case d.err != nil:
		m.typedHere(d.req.text) // nothing was stored: there is no copy to wait for
		m.alarm("Not sent: " + explain(d.err))
	case d.out.Status == vault.StatusQueued:
		m.waiting(d.out.Note)
		// StatusFailed: the notice that came with it is in the conversation.
	}
	// The relay may spell the name differently than it was typed.
	if d.err == nil && m.peer != d.out.Target && strings.EqualFold(m.peer, d.out.Target) {
		m.peer = d.out.Target
		m.ti.Prompt = chatPrompt(m.me, m.peer)
		m.resize(m.width)
	}
}

func (m *chatModel) View() string { return m.ti.View() }

// sendWorker delivers queued sends one at a time, in the order typed.
func sendWorker(a *app, ch <-chan sendReq, deliver func(tea.Msg)) {
	for req := range ch {
		out, err := a.send(req.target, req.text)
		deliver(sendDoneMsg{req: req, out: out, err: err})
	}
}

// pollLoop keeps the conversations current: it long-polls the relay, flushes
// the outbox and looks after prekeys.
func pollLoop(a *app, deliver func(tea.Msg)) {
	backoff := 2 * time.Second
	for {
		_ = a.v.Refresh()
		err := a.flush()
		if err == nil || retryable(err) {
			_, err = a.pull(api.MaxWait - 5)
		}
		if err == nil {
			err = a.maintain()
		}
		a.offline.Store(err != nil && relay.Status(err) == 0) // no answer at all
		deliver(pollMsg{err: err})
		if err != nil {
			time.Sleep(backoff)
			backoff = min(2*backoff, 30*time.Second)
		} else {
			backoff = 2 * time.Second
		}
	}
}
