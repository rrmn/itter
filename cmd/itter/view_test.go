package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/muesli/cancelreader"
	"golang.org/x/crypto/ssh"

	"github.com/rrmn/itter-client/internal/relay"
)

func TestMarkerScanner(t *testing.T) {
	stream := "itter> " + markerStart + "dm;@bob\a" + "after" + markerStart + "dm\a" + "\x1b[31mred\x1b[0m"
	wantText := "itter> after\x1b[31mred\x1b[0m"
	wantMarkers := []string{"dm;@bob", "dm"}
	// In one piece, and split in two at every possible place.
	for cut := 0; cut <= len(stream); cut++ {
		var s markerScanner
		var text bytes.Buffer
		var markers []string
		feed := func(b string) {
			s.feed([]byte(b), func(p []byte) { text.Write(p) }, func(m string) { markers = append(markers, m) })
		}
		feed(stream[:cut])
		feed(stream[cut:])
		s.flush(func(p []byte) { text.Write(p) })
		if text.String() != wantText || strings.Join(markers, "|") != strings.Join(wantMarkers, "|") {
			t.Fatalf("cut at %d: text %q markers %q", cut, text.String(), markers)
		}
	}
	// Something that only starts like a marker is text, once it is clear.
	var s markerScanner
	var text bytes.Buffer
	s.feed([]byte("a\x1b]77"), func(p []byte) { text.Write(p) }, func(string) { t.Fatal("marker") })
	if text.String() != "a" {
		t.Fatalf("held back too little: %q", text.String())
	}
	s.feed([]byte("x;title\a"), func(p []byte) { text.Write(p) }, func(string) { t.Fatal("marker") })
	if text.String() != "a\x1b]77x;title\a" {
		t.Fatalf("got %q", text.String())
	}
	// A marker that never ends is text after all.
	text.Reset()
	long := markerStart + strings.Repeat("x", markerMax+10)
	s.feed([]byte(long), func(p []byte) { text.Write(p) }, func(string) { t.Fatal("marker") })
	if text.String() != long {
		t.Fatalf("long: %q", text.String())
	}
}

func TestParseMarker(t *testing.T) {
	for _, c := range []struct {
		in, target string
		ok         bool
	}{
		{"dm", "", true}, {"dm;@bob", "bob", true}, {"dm;bob", "bob", true},
		{"dm;@b o b", "", true}, {"rm -rf", "", false}, {"", "", false},
	} {
		if target, ok := parseMarker(c.in); target != c.target || ok != c.ok {
			t.Errorf("parseMarker(%q) = %q, %v", c.in, target, ok)
		}
	}
}

func TestANSITracker(t *testing.T) {
	for _, c := range []struct {
		in   string
		safe bool
	}{
		{"plain text", true},
		{"\x1b", false},
		{"\x1b[31", false},
		{"\x1b[31m", true},
		{"\x1b]0;title", false},
		{"\x1b]0;title\a", true},
		{"\x1b]0;title\x1b", false},
		{"\x1b]0;title\x1b\\", true},
		{"\x1bP1;2", false},
		{"\x1b(", false},
		{"\x1b(B", true},
		{"\xc3", false},
		{"\xc3\xa9", true},
		{"\xe2\x82", false},
		{"\xe2\x82\xac", true},
		{"\x1b7", true},
	} {
		var a ansiTracker
		a.feed([]byte(c.in))
		if a.safe() != c.safe {
			t.Errorf("%q: safe=%v", c.in, a.safe())
		}
	}
}

func TestClientVersion(t *testing.T) {
	saved := version
	defer func() { version = saved }()
	version = "v1.2.3"
	if got := clientVersion(); got != "SSH-2.0-itterclient_v1.2.3" {
		t.Fatalf("%q", got)
	}
	version = "dev-build x"
	if got := clientVersion(); strings.ContainsAny(got[len("SSH-2.0-"):], "- ") {
		t.Fatalf("%q has characters SSH does not allow there", got)
	}
}

// syncBuffer is a bytes.Buffer for several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// fakeKeys is a keyboard that can be stopped, like the real one.
type fakeKeys struct {
	typed  chan []byte
	cancel chan struct{}
	once   sync.Once
}

func (f *fakeKeys) Read(p []byte) (int, error) {
	select {
	case b := <-f.typed:
		return copy(p, b), nil
	case <-f.cancel:
		return 0, cancelreader.ErrCanceled
	}
}
func (f *fakeKeys) Cancel() bool { f.once.Do(func() { close(f.cancel) }); return true }
func (f *fakeKeys) Close() error { return nil }

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestViewSwitching(t *testing.T) {
	out, toItter := &syncBuffer{}, &syncBuffer{}
	v := newView(out, toItter)
	v.bell = true
	resizes := 0
	var rmu sync.Mutex
	v.resize = func() { rmu.Lock(); resizes++; rmu.Unlock() }
	typed := make(chan []byte)
	v.keys = func() (cancelreader.CancelReader, error) {
		return &fakeKeys{typed: typed, cancel: make(chan struct{})}, nil
	}
	opened := make(chan string)
	closeDMs := make(chan struct{})
	v.openDMs = func(target string) {
		opened <- target
		<-closeDMs
	}
	itterR, itterW := io.Pipe()
	go v.pumpItter(itterR)
	done := make(chan struct{})
	runErr := make(chan error, 1)
	go func() { runErr <- v.run(done, nil) }()

	// Typing goes to itter, itter's output to the screen.
	typed <- []byte("eet hello\r")
	eventually(t, "keys reach itter", func() bool { return toItter.String() == "eet hello\r" })
	io.WriteString(itterW, "(alice)itter> ")
	eventually(t, "itter output shown", func() bool { return strings.Contains(out.String(), "(alice)itter> ") })

	// The itter command dm: itter answers with a marker, the DMs open.
	io.WriteString(itterW, markerStart+"dm;@bob\a")
	if target := <-opened; target != "bob" {
		t.Fatalf("opened with %q", target)
	}
	if strings.Contains(out.String(), "7777") {
		t.Fatal("the marker reached the screen")
	}
	// From the marker on, itter's output is kept back: its next prompt comes
	// in the same breath, and the chat goes on the lines before it...
	io.WriteString(itterW, "new eet from carol")
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(out.String(), "carol") {
		t.Fatal("itter wrote into the chat")
	}
	// ...and shown after.
	closeDMs <- struct{}{}
	eventually(t, "held output shown", func() bool { return strings.Contains(out.String(), "new eet from carol") })
	eventually(t, "itter told the size", func() bool { rmu.Lock(); defer rmu.Unlock(); return resizes > 0 })

	// Ctrl-] types dm: the line being typed is dropped, and itter answers
	// like it does when the user types it.
	typed <- []byte("ab\x1dcd")
	eventually(t, "Ctrl-] typed dm", func() bool { return strings.HasSuffix(toItter.String(), "ab\x15dm\r") })
	shown := len(out.String())
	io.WriteString(itterW, "\r\n"+markerStart+"dm\a(alice)itter> ")
	if target := <-opened; target != "" {
		t.Fatalf("opened with %q", target)
	}
	if got := out.String()[shown:]; got != "\r\n" {
		t.Fatalf("on screen before the DMs: %q, want only the line break before the marker", got)
	}
	closeDMs <- struct{}{}
	eventually(t, "the prompt after the DMs", func() bool { return strings.Contains(out.String()[shown:], "(alice)itter> ") })

	// New DMs: the title says so, and the bell rings once.
	before := len(out.String())
	v.setUnread(2, nil)
	eventually(t, "title", func() bool {
		return strings.Contains(out.String()[before:], "\x1b]0;itter — 2 new DMs (type dm)\a\a")
	})
	// Not in the middle of an escape sequence from itter, though.
	io.WriteString(itterW, "\x1b[3")
	eventually(t, "partial sequence shown", func() bool { return strings.HasSuffix(out.String(), "\x1b[3") })
	v.setUnread(3, nil)
	time.Sleep(30 * time.Millisecond)
	if !strings.HasSuffix(out.String(), "\x1b[3") {
		t.Fatal("the title went into the middle of itter's escape sequence")
	}
	io.WriteString(itterW, "1m")
	eventually(t, "title after the sequence", func() bool {
		return strings.HasSuffix(out.String(), "\x1b[31m\x1b]0;itter — 3 new DMs (type dm)\a\a")
	})

	close(done)
	if err := <-runErr; err != nil {
		t.Fatal(err)
	}
	itterW.Close()
}

// fakeItter is an SSH server that behaves like itter where it matters here:
// logins by key, sign-up as "register:<name>", a word of explanation (banner)
// when a name is taken, and a shell. A name it doesn't know gets in without a
// key, and then gets no session.
type fakeItter struct {
	mu   sync.Mutex
	keys map[string]string // user -> authorized key
	addr string
}

func startFakeItter(t *testing.T) *fakeItter {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	f := &fakeItter{keys: map[string]string{"taken": "x"}}
	cfg := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(c ssh.ConnMetadata) (*ssh.Permissions, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if _, known := f.keys[c.User()]; known || strings.HasPrefix(c.User(), "register:") {
				return nil, errors.New("a key, please")
			}
			return &ssh.Permissions{Extensions: map[string]string{"nobody": "1"}}, nil
		},
		BannerCallback: func(c ssh.ConnMetadata) string {
			if c.User() == "register:taken" {
				return "Sorry, the username 'taken' is already taken.\r\n"
			}
			return ""
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if name, ok := strings.CutPrefix(c.User(), "register:"); ok {
				if _, exists := f.keys[name]; exists {
					return nil, errors.New("taken")
				}
				return &ssh.Permissions{Extensions: map[string]string{"register": name, "key": string(key.Marshal())}}, nil
			}
			if f.keys[c.User()] == string(key.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("no")
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if sc.Permissions.Extensions["nobody"] != "" {
						nc.Reject(ssh.Prohibited, "Session refused")
						continue
					}
					ch, creqs, _ := nc.Accept()
					go func() {
						for r := range creqs {
							r.Reply(true, nil)
							if r.Type == "shell" {
								if name := sc.Permissions.Extensions["register"]; name != "" {
									f.mu.Lock()
									f.keys[name] = sc.Permissions.Extensions["key"]
									f.mu.Unlock()
									io.WriteString(ch, "Success! Account '"+name+"' created.\r\n")
									ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{0}))
									ch.Close()
								}
							}
						}
					}()
				}
			}()
		}
	}()
	return f
}

func TestLoginOrSignUp(t *testing.T) {
	f := startFakeItter(t)
	tun := &relay.Tunnel{Addr: f.addr, PinFile: filepath.Join(t.TempDir(), "itter_host_key")}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	keys := &accountKeys{ready: []ssh.Signer{signer}}
	answers := func(s string) *prompter { return &prompter{in: bufio.NewReader(strings.NewReader(s)), out: io.Discard} }

	// itter lets a name it doesn't know in without a key: that is no login.
	if cli, err := login(context.Background(), tun, "carol", keys.all()); err == nil {
		cli.Close()
		t.Fatal("logged in without an account")
	}
	// A name this device used before is not signed up again, if itter has it.
	if _, err := loginOrSignUp(tun, "taken", keys, answers("y\n"), false); err == nil || !strings.Contains(err.Error(), "itter -u <user>") {
		t.Fatalf("a taken name, used here before: %v", err)
	}
	// If itter doesn't know it, it can be: declining creates nothing.
	if _, err := loginOrSignUp(tun, "carol", keys, answers("n\n"), false); err == nil || !strings.Contains(err.Error(), "no new account") {
		t.Fatalf("a name itter doesn't know, used here before: %v", err)
	}
	// A new name: declining creates nothing...
	if _, err := loginOrSignUp(tun, "carol", keys, answers("n\n"), true); err == nil {
		t.Fatal("logged in after declining")
	}
	// ...accepting creates the account with the key, and logs in.
	cli, err := loginOrSignUp(tun, "carol", keys, answers("y\n"), true)
	if err != nil {
		t.Fatal(err)
	}
	cli.Close()
	// From now on the key just works.
	if cli, err = tun.Login(context.Background(), "carol", clientVersion(), ssh.PublicKeys(signer)); err != nil {
		t.Fatal(err)
	}
	cli.Close()
	// A taken name: itter's explanation is passed on.
	_, err = loginOrSignUp(tun, "taken", keys, answers("y\n"), true)
	if err == nil || !strings.Contains(explainLocal(err), "already taken") {
		t.Fatalf("taken name: %v", err)
	}
}

// In watch, the number of new DMs goes next to the names in the sidebar,
// where itter's markers say they are; whoever else wrote goes below them.
func TestSidebarNumbers(t *testing.T) {
	mark := func(body string) string { return markerStart + body + "\a" }
	yellow := func(s string) string { return FgBrightYellow + s + Reset }
	watch := "\x1b[2J\x1b[H--- All Eets ---\r\n(the watch screen)\r\nLive updating All Eets...\r\n(alice)itter> " +
		mark("soul;4;alice") + mark("soul;5;bob") + mark("soul;6;mira") + mark("souls;76;25;4;25")

	var out bytes.Buffer
	v := newView(&out, io.Discard)
	itter := func(s string) { v.scan.feed([]byte(s), v.write, v.marker) }
	since := func(f func()) string {
		n := out.Len()
		f()
		return strings.ReplaceAll(out.String()[n:], "\x1b]0;"+titleText(v.unread)+"\a", "")
	}

	v.setUnread(4, map[string]int{"bob": 1, "mira": 2, "kim": 1})
	got := since(func() { itter(watch) })
	want := strings.ReplaceAll(strings.ReplaceAll(watch, markerStart, "\x00"), "\a", "") // the screen...
	want = want[:strings.Index(want, "\x00")] +
		"\x1b7" + // ...then the numbers
		"\x1b[5;82H" + yellow(" (1)") +
		"\x1b[6;83H" + yellow(" (2)") +
		"\x1b[8;76H" + FgBrightBlk + "  @kim" + Reset + yellow(" (1)") +
		"\x1b8"
	if got != want {
		t.Fatalf("watch with new DMs:\n%q\nwant\n%q", got, want)
	}

	// Read: what was there comes back, the rest is drawn again.
	got = since(func() { v.setUnread(2, map[string]int{"mira": 2}) })
	want = "\x1b7\x1b[5;82H    \x1b[6;83H    \x1b[8;76H          \x1b[6;83H" + yellow(" (2)") + "\x1b8"
	if got != want {
		t.Fatalf("after reading:\n%q\nwant\n%q", got, want)
	}

	// Typing at the prompt doesn't move the screen; Enter does: from then on,
	// nothing is drawn until itter draws watch again.
	itter("eet hi")
	if got := since(func() { v.setUnread(3, map[string]int{"mira": 3}) }); !strings.Contains(got, yellow(" (3)")) {
		t.Fatalf("while typing: %q", got)
	}
	itter("\r\nEet posted!")
	if got := since(func() { v.setUnread(4, map[string]int{"mira": 4}) }); got != "" {
		t.Fatalf("after the screen moved: %q", got)
	}
	if got := since(func() { itter(watch) }); !strings.HasSuffix(got, "\x1b7\x1b[6;83H"+yellow(" (4)")+"\x1b8") {
		t.Fatalf("watch drawn again: %q", got)
	}

	// A long name: the number goes over its end, and the end comes back.
	long := "abcdefghijklmnopqrst"
	v.setUnread(12, map[string]int{long: 12})
	got = since(func() {
		itter("\x1b[2J\x1b[H(watch)\r\n(alice)itter> " + mark("soul;4;"+long) + mark("souls;76;25;4;25"))
	})
	if !strings.HasSuffix(got, "\x1b7\x1b[4;95H"+yellow(" (12)")+"\x1b8") {
		t.Fatalf("long name: %q", got)
	}
	if got := since(func() { v.setUnread(0, nil) }); got != "\x1b7\x1b[4;95Hqrst \x1b8" {
		t.Fatalf("long name, read: %q", got)
	}

	// During a chat, watch is drawn again behind it: shown, with its numbers,
	// when the chat is over.
	v.setUnread(1, map[string]int{"bob": 1})
	v.mu.Lock()
	v.inDMs = true
	v.mu.Unlock()
	if got := since(func() { itter(watch) }); got != "" {
		t.Fatalf("written during a chat: %q", got)
	}
	if got := since(v.back); !strings.HasSuffix(got, "(alice)itter> \x1b7\x1b[5;82H"+yellow(" (1)")+"\x1b8") {
		t.Fatalf("after the chat: %q", got)
	}

	// Markers that make no sense are ignored.
	for _, arg := range []string{"x;bob", "4;b", "4;bob;x", "0;bob", "4;bob\x1b[2J"} {
		if s, ok := parseSoul(arg); ok {
			t.Errorf("soul %q accepted: %+v", arg, s)
		}
	}
	for _, arg := range []string{"76;25;4", "76;5;4;25", "0;25;4;25", "76;25;4;x", "76;25;4;25;1"} {
		if sb, ok := parseSidebar(arg, nil); ok {
			t.Errorf("sidebar %q accepted: %+v", arg, sb)
		}
	}
	// Names outside the sidebar's rows are not its names.
	sb, ok := parseSidebar("76;25;4;2", []soul{{3, "ann"}, {4, "bob"}, {5, "cat"}, {6, "dan"}})
	if !ok || !reflect.DeepEqual(sb.souls, []soul{{4, "bob"}, {5, "cat"}}) {
		t.Fatalf("sidebar: %+v", sb)
	}
}

// The numbers are only drawn while the names are where itter said: not once
// the prompt's line wrapped and moved the screen up, nor after a resize.
func TestSidebarMoved(t *testing.T) {
	mark := func(body string) string { return markerStart + body + "\a" }
	yellow := func(s string) string { return FgBrightYellow + s + Reset }
	prompt := "(alice)itter> "
	watch := func(typed string) string {
		return "\x1b[2J\x1b[H(the watch screen)\r\n" + prompt + typed + mark("soul;5;bob") + mark("souls;76;25;4;25")
	}

	var out bytes.Buffer
	v := newView(&out, io.Discard)
	v.resize = func() {}
	itter := func(s string) { v.scan.feed([]byte(s), v.write, v.marker) }
	title := regexp.MustCompile("\x1b\\]0;[^\a]*\a")
	drawn := func(f func()) string {
		n := out.Len()
		f()
		return title.ReplaceAllString(out.String()[n:], "")
	}
	bob := 0
	news := func() string { // bob writes again: what is drawn
		bob++
		return drawn(func() { v.setUnread(bob, map[string]int{"bob": bob}) })
	}
	number := func(n int) string { return fmt.Sprintf("\x1b[5;82H%s\x1b8", yellow(fmt.Sprintf(" (%d)", n))) }

	itter(watch(""))
	if got := news(); !strings.HasSuffix(got, number(1)) {
		t.Fatalf("watch: %q", got)
	}
	// Typing: itter draws the line again for each key.
	itter("\r" + prompt + "eet hi\x1b[K\x1b[2D")
	if got := news(); !strings.HasSuffix(got, number(2)) {
		t.Fatalf("typing: %q", got)
	}
	// At the last column the cursor waits to wrap: drawn once it's back.
	long := strings.Repeat("x", 100-len(prompt))
	itter("\r" + prompt + long + "\x1b[K")
	if got := news(); got != "" {
		t.Fatalf("at the last column: %q", got)
	}
	if got := drawn(func() { itter("\r" + prompt + long[1:] + "\x1b[K") }); !strings.HasSuffix(got, number(3)) {
		t.Fatalf("one back: %q", got)
	}
	// One more: the line wraps, the screen moves up.
	itter("\r" + prompt + long + "y\x1b[K")
	if got := news(); got != "" {
		t.Fatalf("after the line wrapped: %q", got)
	}
	// Watch drawn with that long line: nothing either.
	itter(watch(long + "y"))
	if got := news(); got != "" {
		t.Fatalf("watch with a wrapped line: %q", got)
	}
	// Drawn with a short one: there. Then a resize: gone.
	itter(watch("eet hi"))
	if got := news(); !strings.HasSuffix(got, number(6)) {
		t.Fatalf("watch again: %q", got)
	}
	v.resized()
	if got := news(); got != "" {
		t.Fatalf("after a resize: %q", got)
	}
}

func TestCursorColumn(t *testing.T) {
	for _, c := range []struct {
		in           string
		col, lineMax int
	}{
		{"abc", 3, 3},
		{"abc\r", 0, 3},
		{"abc\r\n", 0, 0},
		{"\x1b[31mab\x1b[0m", 2, 2},
		{"(alice)itter> eet hi\x1b[K\x1b[2D", 18, 20},
		{"über", 5, 5}, // maybe wide: counts 2
		{"ab\x1b[3Cc", 6, 6},
		{"abcdef\x1b[3G", 2, 6},
		{"abcdef\x1b[5;3H", 2, 2},
		{"ab\tc", 9, 9},
		{"abc\b\bx", 2, 3},
		{"abc\x1b]0;a title\aZ", 4, 4},
		{"abc\x1bEd", 1, 1},
	} {
		var a ansiTracker
		a.feed([]byte(c.in))
		if a.col != c.col || a.lineMax != c.lineMax {
			t.Errorf("%q: column %d, line to %d; want %d, %d", c.in, a.col, a.lineMax, c.col, c.lineMax)
		}
	}
}
