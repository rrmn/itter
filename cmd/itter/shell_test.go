package main

import (
	"bytes"
	"errors"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/rrmn/itter-client/internal/api"
	"github.com/rrmn/itter-client/internal/relay"
	"github.com/rrmn/itter-client/internal/vault"
)

// A chat is tested without a terminal: lines are "typed" into it, and what it
// would print is collected.

type chatT struct {
	t       *testing.T
	m       *chatModel
	ch      chan sendReq
	printed []string
}

func newChatT(t *testing.T, u *user, peer string) *chatT {
	c := &chatT{t: t, ch: make(chan sendReq, 256)}
	c.m = newChat(u.app(), peer, c.ch, 100)
	c.m.sink = func(lines string) { c.printed = append(c.printed, strings.Split(lines, "\n")...) }
	c.printed = append(c.printed, c.m.history()...)
	return c
}

func (c *chatT) feed(msg tea.Msg) tea.Cmd {
	_, cmd := c.m.Update(msg)
	return cmd
}

// run executes what an update asked for (a lookup, saving the read markers)
// and feeds the results back, like bubbletea would. It reports whether the
// chat asked to end. Timers are not waited for.
func (c *chatT) run(cmd tea.Cmd) (quit bool) {
	if cmd == nil {
		return false
	}
	if strings.Contains(runtime.FuncForPC(reflect.ValueOf(cmd).Pointer()).Name(), "bubbletea.Tick") {
		return false
	}
	var each []tea.Cmd
	switch msg := cmd().(type) {
	case tea.QuitMsg:
		return true
	case tea.BatchMsg:
		each = msg
	case noteMsg, sendDoneMsg, pollMsg:
		return c.run(c.feed(msg))
	default: // tea.Sequence hands out its commands in a type of its own
		if v := reflect.ValueOf(msg); v.IsValid() && v.Kind() == reflect.Slice {
			for i := 0; i < v.Len(); i++ {
				if sub, ok := v.Index(i).Interface().(tea.Cmd); ok {
					each = append(each, sub)
				}
			}
		}
	}
	for _, sub := range each {
		quit = c.run(sub) || quit
	}
	return quit
}

// line types a line and presses Enter; what the line starts (a lookup) is
// run to completion. It reports whether that ended the chat.
func (c *chatT) line(text string) bool {
	c.t.Helper()
	c.m.ti.SetValue(text)
	return c.run(c.feed(tea.KeyMsg{Type: tea.KeyEnter}))
}

// deliver runs queued sends the way sendWorker does.
func (c *chatT) deliver() (quit bool) {
	for {
		select {
		case req := <-c.ch:
			out, err := c.m.a.send(req.target, req.text)
			quit = c.run(c.feed(sendDoneMsg{req: req, out: out, err: err})) || quit
		default:
			return quit
		}
	}
}

func (c *chatT) screen() string { return plain(strings.Join(c.printed, "\n")) }

func (c *chatT) want(sub string) {
	c.t.Helper()
	if !strings.Contains(c.screen(), sub) {
		c.t.Fatalf("not on screen: %q\n%s", sub, c.screen())
	}
}

func (c *chatT) wantNot(sub string) {
	c.t.Helper()
	if strings.Contains(c.screen(), sub) {
		c.t.Fatalf("on screen: %q\n%s", sub, c.screen())
	}
}

func (c *chatT) wantLast(line string) {
	c.t.Helper()
	if len(c.printed) == 0 || plain(c.printed[len(c.printed)-1]) != line {
		c.t.Fatalf("last line is not %q:\n%s", line, c.screen())
	}
}

func TestChat(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.ready(t, "alice"), w.ready(t, "bob")
	w.ready(t, "carol")
	c := newChatT(t, alice, "bob")

	t.Run("an empty chat is a prompt and a psst", func(t *testing.T) {
		c.t = t
		if want := []string{FgBrightBlk + "Psst... just you and @bob in here." + Reset}; !reflect.DeepEqual(c.printed, want) {
			t.Fatalf("a chat without messages printed %q", c.printed)
		}
		if got := c.m.View(); !strings.HasPrefix(got, "(alice)@bob> ") || strings.Contains(got, "\n") {
			t.Fatalf("view = %q", got)
		}
	})

	t.Run("what is typed goes out and stays where it was typed", func(t *testing.T) {
		c.t = t
		c.line("hello bob")
		c.wantLast("(alice)@bob> hello bob") // before any network I/O happened
		c.deliver()
		expectTexts(t, bob.pull("alice"), "hello bob")
		c.feed(tickMsg{})
		if n := strings.Count(c.screen(), "hello bob"); n != 1 {
			t.Fatalf("the line is on screen %d times:\n%s", n, c.screen())
		}
		if got := bob.app().v.GetMessages("alice"); len(got) != 1 || got[0].IsSystem {
			t.Fatalf("a first hello came with a notice: %+v", got)
		}
	})

	t.Run("what they write is printed", func(t *testing.T) {
		c.t = t
		bob.mustSend("alice", "hi alice")
		if _, err := c.m.a.pull(0); err != nil {
			t.Fatal(err)
		}
		c.run(c.feed(pollMsg{}))
		c.wantLast("@bob  hi alice")
		if strings.Contains(c.screen(), "system") || strings.Contains(c.screen(), "verified") {
			t.Fatalf("the chat talks about more than the chat:\n%s", c.screen())
		}
	})

	t.Run("only slash lines are commands, and exit leaves", func(t *testing.T) {
		c.t = t
		for _, text := range []string{"x", "chat later?", "dm me maybe", "clear", "exit strategy?"} {
			if c.line(text) {
				t.Fatalf("%q ended the chat", text)
			}
		}
		c.line("//slash at the start")
		c.deliver()
		expectTexts(t, bob.pull("alice"), "x", "chat later?", "dm me maybe", "clear", "exit strategy?", "/slash at the start")
		c.line("/nosuchcommand")
		c.want("unknown command: /nosuchcommand")
		if len(c.ch) != 0 {
			t.Fatal("an unknown command was sent as a message")
		}
		c.line("/help")
		c.want("  /verify    - It matched? Then it's really them.")
		c.want("  /help      - Show this excellent help message again.")
		c.want("  exit       - Later!") // a chat that is not inside itter
	})

	t.Run("a message that cannot be sent says so", func(t *testing.T) {
		n := newChatT(t, alice, "nosuchuser")
		n.line("are you there?")
		n.deliver()
		n.want("Not sent: There's no itter user @nosuchuser")
		if len(n.m.echo) != 0 || n.m.sending != 0 {
			t.Fatalf("still waiting for it: %q, %d", n.m.echo, n.m.sending)
		}
	})

	t.Run("offline, messages wait, and that is said once", func(t *testing.T) {
		c.t = t
		a := c.m.a
		a.rc.HC.Transport = &flaky{match: isSend}
		c.line("sent while offline")
		c.line("this one too")
		c.deliver()
		a.rc.HC.Transport = nil
		if n := strings.Count(c.screen(), "waits and goes out by itself"); n != 1 {
			t.Fatalf("said %d times:\n%s", n, c.screen())
		}
		if err := a.flush(); err != nil {
			t.Fatal(err)
		}
		c.feed(pollMsg{})
		c.wantLast("Back online.")
		expectTexts(t, bob.pull("alice"), "sent while offline", "this one too")
	})

	t.Run("connection problems are mentioned once, not kept on screen", func(t *testing.T) {
		c.t = t
		before := len(c.printed)
		down := errors.New("dial tcp: connection refused")
		c.feed(pollMsg{err: down})
		c.feed(pollMsg{err: down})
		c.feed(pollMsg{err: &relay.HTTPError{Status: 401, Body: api.ErrUnknownIdentity}})
		c.feed(pollMsg{err: &relay.HTTPError{Status: 401, Body: api.ErrUnknownIdentity}})
		c.feed(pollMsg{})
		c.feed(pollMsg{})
		got := plain(strings.Join(c.printed[before:], "\n"))
		for _, want := range []string{"Can't reach the DM relay (dial tcp: connection refused)", "relay no longer knows this device", "Back online."} {
			if strings.Count(got, want) != 1 {
				t.Fatalf("%q is not there exactly once:\n%s", want, got)
			}
		}
	})

	t.Run("safety numbers and verification, when asked", func(t *testing.T) {
		c.t = t
		c.line("/sn")
		c.want("Your safety number with @bob:")
		c.want("Same on @bob's screen? Then it's really them: /verify @bob")
		c.line("/verify")
		c.wantLast("Verified. It's really @bob.") // the answer itself is not dimmed
		if info, _ := alice.app().v.ContactInfo("bob"); !info.Verified {
			t.Fatal("not verified")
		}
		c.line("/sn")
		c.want("Your safety number with @bob (verified: it's really them):")
		c.line("/unverify @bob")
		c.want("Okay, @bob is no longer verified.")
	})

	t.Run("what others write stays out of this chat; dm shows it", func(t *testing.T) {
		k := newChatT(t, alice, "carol")
		bob.mustSend("alice", "psst")
		if _, err := k.m.a.pull(0); err != nil {
			t.Fatal(err)
		}
		k.feed(pollMsg{})
		k.wantNot("psst")
		if n := k.m.a.unreadCount(); n != 1 {
			t.Fatalf("%d unread, want 1", n)
		}

		alice.use()
		var out bytes.Buffer
		h := &dmHub{out: &out}
		h.news(alice.app())
		if got := plain(out.String()); got != "@bob  psst\r\n" {
			t.Fatalf("dm printed %q", got)
		}
		out.Reset()
		h.news(alice.app())
		if got := plain(out.String()); got != "Nothing new. All quiet on the DM front.\r\n" {
			t.Fatalf("the second dm printed %q", got)
		}
		if n := alice.app().unreadCount(); n != 0 {
			t.Fatalf("%d still unread", n)
		}
	})

	t.Run("a chat opens with how the conversation stands", func(t *testing.T) {
		n := newChatT(t, alice, "bob")
		got := n.screen()
		for _, want := range []string{"(alice)@bob> this one too", "@bob  psst"} {
			if !strings.Contains(got, want) {
				t.Fatalf("no %q in:\n%s", want, got)
			}
		}
		if strings.Contains(got, "hello bob") {
			t.Fatalf("the whole history was printed:\n%s", got)
		}
		if len(n.printed) > historyShown {
			t.Fatalf("%d lines of history", len(n.printed))
		}
	})

	t.Run("another itter process shows up in the open chat", func(t *testing.T) {
		c.t = t
		alice.mustSend("bob", "from another terminal") // a second process, same vault
		c.feed(tickMsg{})
		c.wantLast("(alice)@bob> from another terminal")
	})

	t.Run("hostile text cannot escape onto the terminal", func(t *testing.T) {
		c.t = t
		a := c.m.a
		_ = a.v.Update(func() error {
			a.v.AddMessage("bob", vault.ChatMsg{ID: "x", Status: vault.StatusSent, TS: time.Now().Unix(), Text: "boo\x1b]52;c;ZXZpbA==\x07\x1b[2J"})
			return nil
		})
		c.feed(tickMsg{})
		last := c.printed[len(c.printed)-1]
		if plain(last) != "@bob  boo]52;c;ZXZpbA==[2J" || strings.Contains(last, "\x1b]52") || strings.Contains(last, "\x1b[2J") {
			t.Fatalf("printed %q", last)
		}
	})

	t.Run("Ctrl-C drops a line that is being typed, and leaves on an empty one", func(t *testing.T) {
		c.t = t
		c.m.ti.SetValue("not this")
		if c.run(c.feed(tea.KeyMsg{Type: tea.KeyCtrlC})) || c.m.ti.Value() != "" {
			t.Fatalf("Ctrl-C on a typed line: left, or kept %q", c.m.ti.Value())
		}
		c.wantNot("not this")
		if !c.run(c.feed(tea.KeyMsg{Type: tea.KeyCtrlC})) {
			t.Fatal("Ctrl-C on an empty line did not leave")
		}
		c.wantLast("(alice)@bob> exit")
	})

	t.Run("exit leaves, and is not sent", func(t *testing.T) {
		n := newChatT(t, alice, "bob")
		if !n.line("exit") {
			t.Fatal("exit did not end the chat")
		}
		n.wantLast("(alice)@bob> exit")
		if len(n.ch) != 0 {
			t.Fatal("exit was sent as a message")
		}
	})

	t.Run("leaving waits for what is on its way", func(t *testing.T) {
		n := newChatT(t, alice, "bob")
		n.line("last words")
		if n.line("exit") {
			t.Fatal("left while a message was on its way")
		}
		if !n.m.leaving {
			t.Fatal("not leaving")
		}
		if !n.deliver() {
			t.Fatal("did not leave once the message was out")
		}
		bob.pull("alice")
		msgs := bob.app().v.GetMessages("alice")
		if msgs[len(msgs)-1].Text != "last words" {
			t.Fatalf("bob's last message is %q", msgs[len(msgs)-1].Text)
		}
	})
}

func TestChatLines(t *testing.T) {
	in := vault.ChatMsg{Status: vault.StatusSent, Text: "one two three four five six seven eight nine ten"}
	got := chatLines("alice", "bob", in, 30)
	want := []string{"@bob  one two three four five", "      six seven eight nine", "      ten"}
	for i := range got {
		got[i] = plain(got[i])
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("incoming:\n%q\nwant\n%q", got, want)
	}
	out := vault.ChatMsg{IsOut: true, Status: vault.StatusQueued, Text: "hi"}
	if got := plain(strings.Join(chatLines("alice", "bob", out, 80), "|")); got != "(alice)@bob> hi [not out yet]" {
		t.Fatalf("outgoing, waiting: %q", got)
	}
	out.Status = vault.StatusFailed
	if got := plain(strings.Join(chatLines("alice", "bob", out, 80), "|")); got != "(alice)@bob> hi [not delivered]" {
		t.Fatalf("outgoing, failed: %q", got)
	}
	notice := vault.ChatMsg{IsSystem: true, Text: "@bob added a device (2 now). Same safety number."}
	if got := strings.Join(chatLines("alice", "bob", notice, 80), "|"); got != FgBrightBlk+notice.Text+Reset {
		t.Fatalf("notice, dim: %q", got)
	}
	// The alarm: what it is in red, the rest as it is (not dimmed).
	alarm := vault.ChatMsg{IsSystem: true, Text: "IDENTITY CHANGED: @bob has a new identity, not the one you verified."}
	got = chatLines("alice", "bob", alarm, 40)
	if !strings.HasPrefix(got[0], FgRed+"IDENTITY CHANGED:"+Reset+" ") || strings.Contains(strings.Join(got[1:], ""), "\x1b") {
		t.Fatalf("the identity alarm: %q", got)
	}
	number := vault.ChatMsg{IsSystem: true, Text: "64886 59598 90635 67516 63378 54725"}
	if got := chatLines("alice", "bob", number, 80); len(got) != 1 || got[0] != number.Text {
		t.Fatalf("a safety number is dimmed: %q", got)
	}
	// #channels and @users as in eets; @you in yellow. Not in what went out.
	hi := vault.ChatMsg{Status: vault.StatusSent, Text: "@alice see #vim, ask @mira (or not#this)"}
	want = []string{FgCyan + "@bob" + Reset + "  " + FgBrightYellow + "@alice" + Reset + " see " + FgMagenta + "#vim" + Reset +
		", ask " + FgCyan + "@mira" + Reset + " (or not#this)"}
	if got := chatLines("alice", "bob", hi, 80); !reflect.DeepEqual(got, want) {
		t.Fatalf("colours:\n%q\nwant\n%q", got, want)
	}
	hi.IsOut = true
	if got := chatLines("alice", "bob", hi, 80); len(got) != 1 || got[0] != "(alice)@bob> "+hi.Text {
		t.Fatalf("what went out is coloured: %q", got)
	}
}

// A stalled post-quantum ratchet is said once, in red, when the chat opens
// or when it happens; and again if it stalls again after a reset.
func TestChatStall(t *testing.T) {
	w := newWorld(t)
	alice := w.ready(t, "alice")
	w.ready(t, "bob")
	stalled := "ML-KEM: no new keys from @bob"
	c := newChatT(t, alice, "bob")
	c.m.contact = func(string) (vault.ContactInfo, bool) { return vault.ContactInfo{Stalled: stalled}, true }
	c.feed(tickMsg{})
	c.feed(tickMsg{})
	if n := strings.Count(c.screen(), "Stuck:"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, c.screen())
	}
	for _, l := range c.printed {
		if strings.Contains(plain(l), "Stuck:") && !strings.HasPrefix(l, FgRed+"Stuck:"+Reset) {
			t.Fatalf("not red: %q", l)
		}
	}
	c.want("/reset @bob starts") // "fresh." wraps
	stalled = ""
	c.feed(tickMsg{})
	stalled = "FrodoKEM: no new keys from @bob"
	c.feed(tickMsg{})
	if n := strings.Count(c.screen(), "Stuck:"); n != 2 {
		t.Fatalf("a second stall: said %d times in all:\n%s", n, c.screen())
	}

	// A chat that opens on a stalled ratchet says so right after its history.
	n := newChat(alice.app(), "bob", make(chan sendReq, 1), 100)
	n.contact = func(string) (vault.ContactInfo, bool) { return vault.ContactInfo{Stalled: "ML-KEM"}, true }
	h := n.history()
	if !strings.Contains(plain(strings.Join(h, " ")), "Stuck: the post-quantum ratchet with @bob (ML-KEM).") {
		t.Fatalf("history: %q", h)
	}
}

func TestOutside(t *testing.T) {
	for in, want := range map[string]string{
		"Compare it, then: /accept @bob":         "Compare it, then: itter accept @bob",
		"the new safety number (/sn @bob), then": "the new safety number (itter sn @bob), then",
		"/reset @bob and ask them":               "itter reset @bob and ask them",
		"see itter.sh/install and/or /tmp":       "see itter.sh/install and/or /tmp",
	} {
		if got := outside(in); got != want {
			t.Errorf("outside(%q) = %q, want %q", in, got, want)
		}
	}
}

// Before a first hello, dm says whether there is anyone to say it to.
func TestChatWithNobody(t *testing.T) {
	w := newWorld(t)
	alice := w.ready(t, "alice")
	w.account(t, "dave") // on itter, never typed dm
	alice.use()
	var out bytes.Buffer
	h := &dmHub{out: &out}
	a := alice.app()
	for target, want := range map[string]string{
		"ghost":  "There's no itter user @ghost. Are you making stuff up?",
		"@dave":  "@dave doesn't do DMs yet. Tell them: itter.sh/install, then dm.",
		"alice":  "You can't DM yourself.",
		"no way": "isn't an itter username",
	} {
		if err := h.chat(a, target); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("dm %s: %v, want %q", target, err, want)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("something was printed: %q", out.String())
	}
	h.news(a)
	if got := plain(out.String()); got != "Just...silence. Say hi to someone: dm @user\r\n" {
		t.Fatalf("dm printed %q", got)
	}
}

// The background loop must notice an outage, say so, and deliver what was
// queued as soon as the relay is back, without any help from the UI.
func TestPollLoopRecoversAndFlushes(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.ready(t, "alice"), w.ready(t, "bob")
	alice.mustSend("bob", "hi")
	bob.pull("alice")

	a := alice.app()
	down := &flaky{match: func(*http.Request) bool { return true }}
	a.rc.HC.Transport, a.rc.Long.Transport = down, down
	if out, err := a.send("bob", "written while offline"); err != nil || out.Status != vault.StatusQueued {
		t.Fatalf("send while offline: %+v, %v", out, err)
	}

	var mu sync.Mutex
	var seen []pollMsg
	go pollLoop(a, func(m tea.Msg) {
		if pm, ok := m.(pollMsg); ok {
			mu.Lock()
			seen = append(seen, pm)
			mu.Unlock()
		}
	})
	waitFor := func(what string, cond func([]pollMsg) bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			ok := cond(seen)
			mu.Unlock()
			if ok {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", what)
	}
	waitFor("the outage to be reported", func(s []pollMsg) bool { return len(s) > 0 && s[0].err != nil })
	if got := bob.pull("alice"); len(got) != 0 {
		t.Fatalf("bob got %q during the outage", got)
	}
	// While the loop knows the relay is away, a send is queued at once
	// instead of waiting for yet another connection attempt to fail.
	out, err := a.send("bob", "also written offline")
	if err != nil || out.Status != vault.StatusQueued || !strings.Contains(out.Note, "no connection") {
		t.Fatalf("send during a known outage: %+v, %v", out, err)
	}

	down.match = nil // the network is back
	bob.mustSend("alice", "are you there?")
	waitFor("a successful poll", func(s []pollMsg) bool { return s[len(s)-1].err == nil })
	expectTexts(t, bob.pull("alice"), "written while offline", "also written offline")
	waitFor("bob's message to arrive", func([]pollMsg) bool {
		msgs := a.v.GetMessages("bob")
		return msgs[len(msgs)-1].Text == "are you there?"
	})
	for _, m := range a.v.GetMessages("bob") {
		if m.IsOut && m.Status != vault.StatusSent {
			t.Fatalf("%q still has status %d", m.Text, m.Status)
		}
	}
}
