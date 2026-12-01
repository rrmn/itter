package main

// The itter view: `itter` shows itter itself, the way `ssh` would, logged in
// with the account's own SSH key, and keeps the DMs one keypress away.
//
// itter's screen is passed through untouched. Two things are added:
//
//   - The itter command `dm`: itter sees that this program is connected and
//     answers with a private marker instead of text (see markerStart). From
//     there on this program has the terminal: `dm` prints the new DMs,
//     `dm @user` is the chat with them, in the same terminal, on the lines
//     that follow. What itter sends in the meantime (its next prompt) is
//     shown when that is over. Ctrl-] types dm for the user.
//   - New DMs show in the terminal's title, with one ring of its bell. In
//     watch, the sidebar has the number of new DMs next to the names, as in
//     "@mira (2)": itter says where the names are (see sidebar), the program
//     writes the numbers there. itter never knows about DMs.
//
// Nothing about the DMs goes to itter: they are encrypted on this device and
// travel through the DM relay, as always.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/muesli/cancelreader"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/rrmn/itter/internal/api"
	"github.com/rrmn/itter/internal/relay"
	"github.com/rrmn/itter/internal/vault"
)

const (
	switchKey   = 0x1d // Ctrl-]
	markerStart = "\x1b]7777;itter-client;"
	markerMax   = 128     // longest marker body accepted
	heldLimit   = 4 << 20 // itter output kept while a chat is open
	accountFile = "account"
)

// clientVersion is how itter's server recognises this program (and which
// version it is). The SSH standard allows no '-' in this part.
func clientVersion() string {
	v := strings.Map(func(r rune) rune {
		if r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, version)
	return "SSH-2.0-itterclient_" + v
}

// --- finding the markers in itter's output ---

// markerScanner splits what itter sends into text for the screen and the
// markers meant for this program. A marker can arrive in two pieces; the
// start of one is held back until the rest is there (or until flush).
type markerScanner struct{ pending []byte }

func (s *markerScanner) feed(b []byte, text func([]byte), marker func(string)) {
	data := append(s.pending, b...)
	s.pending = nil
	for len(data) > 0 {
		i := bytes.Index(data, []byte(markerStart))
		if i < 0 {
			k := partialSuffix(data, markerStart)
			text(data[:len(data)-k])
			if k > 0 {
				s.pending = bytes.Clone(data[len(data)-k:])
			}
			return
		}
		text(data[:i])
		body := data[i+len(markerStart):]
		end := bytes.IndexByte(body, '\a')
		switch {
		case end >= 0 && end <= markerMax:
			marker(string(body[:end]))
			data = body[end+1:]
		case end < 0 && len(body) <= markerMax:
			s.pending = bytes.Clone(data[i:]) // the rest is still on its way
			return
		default: // too long to be one of ours: just text
			text(data[i : i+len(markerStart)])
			data = body
		}
	}
}

// flush gives up waiting for the rest of a marker: what was held is text.
func (s *markerScanner) flush(text func([]byte)) {
	if len(s.pending) > 0 {
		text(s.pending)
		s.pending = nil
	}
}

// partialSuffix is the length of the longest end of data that is the start
// of pat (shorter than pat itself).
func partialSuffix(data []byte, pat string) int {
	for k := min(len(data), len(pat)-1); k > 0; k-- {
		if bytes.HasSuffix(data, []byte(pat[:k])) {
			return k
		}
	}
	return 0
}

// parseMarker reads a marker body: "dm" or "dm;@user". ok is false for
// anything else, which is then ignored.
func parseMarker(body string) (target string, ok bool) {
	cmd, arg, _ := strings.Cut(body, ";")
	if cmd != "dm" {
		return "", false
	}
	if arg == "" {
		return "", true
	}
	name := stripAt(arg)
	if !api.ValidUsername(name) {
		return "", true
	}
	return name, true
}

// --- the numbers in watch's sidebar ---

// sidebar is the list of names that itter's watch screen shows on the right,
// where itter's markers say it is: "soul;<row>;<name>" for each name, then
// "souls;<column>;<width>;<top row>;<rows>". Rows and columns count from 1.
type sidebar struct {
	col, width, top, rows int
	souls                 []soul
}

// right is the sidebar's last column: the terminal's width.
func (sb *sidebar) right() int { return sb.col + sb.width - 1 }

type soul struct {
	row  int
	name string
}

// spot is a place in the sidebar that was written to, and what itter had
// there.
type spot struct {
	row, col int
	was      string
}

func parseSoul(arg string) (soul, bool) {
	r, name, _ := strings.Cut(arg, ";")
	row, err := strconv.Atoi(r)
	if err != nil || row < 1 || row > 1000 || !api.ValidUsername(name) {
		return soul{}, false
	}
	return soul{row, name}, true
}

func parseSidebar(arg string, souls []soul) (*sidebar, bool) {
	f := strings.Split(arg, ";")
	if len(f) != 4 {
		return nil, false
	}
	var n [4]int
	for i, s := range f {
		v, err := strconv.Atoi(s)
		if err != nil || v < 1 || v > 1000 {
			return nil, false
		}
		n[i] = v
	}
	sb := &sidebar{col: n[0], width: n[1], top: n[2], rows: n[3]}
	if sb.width < 12 {
		return nil, false
	}
	for _, s := range souls {
		if s.row >= sb.top && s.row < sb.top+sb.rows {
			sb.souls = append(sb.souls, s)
		}
	}
	return sb, true
}

// draw puts back what was drawn before, then the numbers: right after a name
// on the list, " (2)"; whoever else wrote below the list, after a blank row,
// as "  @kim (1)". The cursor ends where it was. "" when there is nothing to
// do.
func (sb *sidebar) draw(from map[string]int, before []spot) (string, []spot) {
	var b strings.Builder
	for _, s := range before {
		fmt.Fprintf(&b, "\x1b[%d;%dH%s", s.row, s.col, s.was)
	}
	count := map[string]int{}
	for name, n := range from {
		if n > 0 {
			count[strings.ToLower(name)] = n
		}
	}
	var drawn []spot
	last := sb.col + sb.width - 2 // itter keeps the sidebar's last column free
	bottom := sb.top - 1
	for _, s := range sb.souls {
		bottom = max(bottom, s.row)
		n := count[strings.ToLower(s.name)]
		delete(count, strings.ToLower(s.name))
		if n == 0 {
			continue
		}
		text := fmt.Sprintf(" (%d)", n)
		at := sb.col + 3 + len(s.name) // right after "* @name"
		if at+len(text)-1 > last {
			at = last - len(text) + 1 // a long name: over its end
		}
		row := "  @" + s.name + strings.Repeat(" ", sb.width)
		fmt.Fprintf(&b, "\x1b[%d;%dH%s%s%s", s.row, at, FgBrightYellow, text, Reset)
		drawn = append(drawn, spot{s.row, at, row[at-sb.col : at-sb.col+len(text)]})
	}
	var others []string
	for name := range count {
		others = append(others, name)
	}
	sort.Strings(others)
	row := bottom + 2
	if bottom < sb.top {
		row = sb.top
	}
	for _, name := range others {
		if row >= sb.top+sb.rows {
			break
		}
		for k, n := range from { // itter's spelling
			if strings.EqualFold(k, name) && n > 0 {
				name = k
			}
		}
		text := fmt.Sprintf(" (%d)", count[strings.ToLower(name)])
		label := "  @" + name
		if room := sb.width - 1 - len(text); len(label) > room {
			label = label[:room]
		}
		fmt.Fprintf(&b, "\x1b[%d;%dH%s%s%s%s%s%s", row, sb.col, FgBrightBlk, label, Reset, FgBrightYellow, text, Reset)
		drawn = append(drawn, spot{row, sb.col, strings.Repeat(" ", len(label)+len(text))})
		row++
	}
	if b.Len() == 0 {
		return "", drawn
	}
	return "\x1b7" + b.String() + "\x1b8", drawn
}

// moves is whether b moves what is on the screen: a new line, or clearing it.
func moves(b []byte) bool {
	return bytes.IndexByte(b, '\n') >= 0 || bytes.Contains(b, []byte("\x1b[2J")) || bytes.Contains(b, []byte("\x1bc"))
}

// --- where itter's output stands ---

// ansiTracker follows itter's output through escape sequences and UTF-8, so
// that the program only adds something of its own (the title) between two
// complete pieces, never in the middle of one.
type ansiTracker struct {
	state int
	utf8  int // continuation bytes still to come

	// The cursor's column on its line, as far as can be told (a character
	// that isn't ASCII counts as two: it may be a wide one), and how far
	// right the line went: past the terminal's width, it wrapped.
	col, lineMax int
	params       []byte // of the CSI sequence being read
}

const (
	stGround = iota
	stEsc
	stCSI
	stString    // OSC, DCS, APC, PM, SOS: up to BEL or ESC \
	stStringEsc // ESC inside one of those
	stOneMore   // ESC ( and friends: one more byte
)

func (a *ansiTracker) feed(b []byte) {
	for _, c := range b {
		switch a.state {
		case stGround:
			switch {
			case c == 0x1b:
				a.state, a.utf8 = stEsc, 0
			case c >= 0xc0 && c <= 0xdf:
				a.utf8 = 1
				a.advance(2)
			case c >= 0xe0 && c <= 0xef:
				a.utf8 = 2
				a.advance(2)
			case c >= 0xf0 && c <= 0xf7:
				a.utf8 = 3
				a.advance(2)
			case c >= 0x80 && c <= 0xbf:
				a.utf8 = max(0, a.utf8-1)
			default:
				a.utf8 = 0
				switch {
				case c >= 0x20 && c < 0x7f:
					a.advance(1)
				case c == '\r':
					a.col = 0
				case c == '\n' || c == 0x0b || c == 0x0c:
					a.lineMax = a.col // the next line
				case c == '\b':
					a.col = max(0, a.col-1)
				case c == '\t':
					a.advance(8 - a.col%8)
				}
			}
		case stEsc:
			switch c {
			case '[':
				a.state, a.params = stCSI, a.params[:0]
			case ']', 'P', 'X', '^', '_':
				a.state = stString
			case '(', ')', '*', '+', '-', '.', '/', '#', '%', ' ':
				a.state = stOneMore
			case 'c', 'E': // reset; the next line's start
				a.state, a.col, a.lineMax = stGround, 0, 0
			case 'D', 'M': // a line down, up
				a.state, a.lineMax = stGround, a.col
			default:
				a.state = stGround
			}
		case stCSI:
			if c >= 0x40 && c <= 0x7e {
				a.state = stGround
				a.csi(c)
			} else if len(a.params) < 32 {
				a.params = append(a.params, c)
			}
		case stString:
			switch c {
			case 0x07:
				a.state = stGround
			case 0x1b:
				a.state = stStringEsc
			}
		case stStringEsc:
			if c == '\\' {
				a.state = stGround
			} else {
				a.state = stString
			}
		case stOneMore:
			a.state = stGround
		}
	}
}

func (a *ansiTracker) safe() bool { return a.state == stGround && a.utf8 == 0 }

func (a *ansiTracker) advance(n int) {
	a.col += n
	a.lineMax = max(a.lineMax, a.col)
}

// csi follows the cursor through the CSI sequence that ends with c.
func (a *ansiTracker) csi(c byte) {
	n := func(i int) int { // its i-th number, 1 if none
		p := strings.Split(string(a.params), ";")
		if i < len(p) {
			if v, err := strconv.Atoi(p[i]); err == nil && v > 0 {
				return min(v, 1<<16)
			}
		}
		return 1
	}
	switch c {
	case 'C':
		a.col += n(0)
	case 'D':
		a.col = max(0, a.col-n(0))
	case 'G', '`':
		a.col = n(0) - 1
	case 'H', 'f':
		a.col = n(1) - 1
		a.lineMax = a.col
	case 'E', 'F':
		a.col, a.lineMax = 0, 0
	case 'A', 'B', 'd', 'e':
		a.lineMax = a.col
	}
}

// --- the view ---

// view connects the terminal with itter's session.
type view struct {
	out     io.Writer                                 // the terminal
	toItter io.Writer                                 // itter's input
	resize  func()                                    // tells itter the terminal's size
	keys    func() (cancelreader.CancelReader, error) // a new reader of the keyboard
	openDMs func(target string)                       // shows the DMs; returns when the user is back
	bell    bool

	mu         sync.Mutex
	inDMs      bool
	held       []byte
	dropped    bool
	ansi       ansiTracker
	scan       markerScanner
	unread     int
	titleDirty bool
	ring       bool

	// the number of new DMs next to the names in watch's sidebar
	from     map[string]int // new DMs, by who sent them
	souls    []soul         // what itter said so far about the next sidebar
	side     *sidebar       // where it is on screen now; nil: not there
	drawn    []spot         // what was written into it
	sideDue  bool           // the numbers are to be drawn when it can be done
	heldSide *sidebar       // came with what was held during the DMs, at heldAt
	heldAt   int

	switchCh chan string
}

func newView(out, toItter io.Writer) *view {
	return &view{out: out, toItter: toItter, switchCh: make(chan string, 1), titleDirty: true}
}

// write shows what itter sent, or keeps it while the DMs are open.
func (v *view) write(b []byte) {
	if len(b) == 0 {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.inDMs {
		if len(v.held)+len(b) > heldLimit {
			v.held, v.dropped = nil, true
		}
		v.held = append(v.held, b...)
		return
	}
	v.out.Write(b)
	v.ansi.feed(b)
	if v.side != nil && (moves(b) || v.ansi.lineMax > v.side.right()) {
		v.side, v.drawn = nil, nil // the sidebar isn't where it was anymore
	}
	v.maybeTitle()
	v.maybeSide()
}

// maybeTitle updates the title if it is due and the output is at a place
// where something can be added. v.mu is held.
func (v *view) maybeTitle() {
	if v.inDMs || !v.ansi.safe() || (!v.titleDirty && !v.ring) {
		return
	}
	var b strings.Builder
	if v.titleDirty {
		b.WriteString("\x1b]0;" + titleText(v.unread) + "\a")
		v.titleDirty = false
	}
	if v.ring && v.bell {
		b.WriteByte('\a')
	}
	v.ring = false
	io.WriteString(v.out, b.String())
}

// resized is told that the terminal changed size.
func (v *view) resized() {
	v.mu.Lock()
	v.side, v.drawn = nil, nil // the terminal may have moved things around
	v.mu.Unlock()
	v.resize()
}

// back shows what itter sent while the DMs were open, now that they are
// done: its next prompt, or the watch screen drawn again.
func (v *view) back() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.inDMs = false
	held, dropped, side := v.held, v.dropped, v.heldSide
	v.held, v.dropped, v.heldSide = nil, false, nil
	if dropped {
		io.WriteString(v.out, "\r\n[itter sent more than could be kept during that chat: type clear to redraw]\r\n")
	}
	v.out.Write(held)
	v.ansi.feed(held)
	if side != nil && !dropped && v.heldAt <= len(held) && !moves(held[v.heldAt:]) && v.ansi.lineMax <= side.right() {
		v.side, v.drawn, v.sideDue = side, nil, true
	}
	v.titleDirty = true
	v.maybeTitle()
	v.maybeSide()
}

func titleText(unread int) string {
	switch unread {
	case 0:
		return "itter"
	case 1:
		return "itter — 1 new DM (type dm)"
	}
	return fmt.Sprintf("itter — %d new DMs (type dm)", unread)
}

// setUnread is told how many DMs are unread, and from whom.
func (v *view) setUnread(n int, from map[string]int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !maps.Equal(from, v.from) {
		v.from, v.sideDue = maps.Clone(from), true
		v.maybeSide()
	}
	if n == v.unread {
		return
	}
	if n > v.unread {
		v.ring = true
	}
	v.unread, v.titleDirty = n, true
	v.maybeTitle()
}

// marker handles one marker from itter. What itter sends after it (its next
// prompt, usually in the same breath) is kept until the DMs are done: they
// go on the lines right below the command.
func (v *view) marker(body string) {
	if target, ok := parseMarker(body); ok {
		v.mu.Lock()
		v.inDMs = true
		v.side, v.drawn = nil, nil
		v.mu.Unlock()
		v.requestDMs(target)
		return
	}
	cmd, arg, _ := strings.Cut(body, ";")
	v.mu.Lock()
	defer v.mu.Unlock()
	switch cmd {
	case "soul":
		if s, ok := parseSoul(arg); ok && len(v.souls) < 1000 {
			v.souls = append(v.souls, s)
		}
	case "souls":
		sb, ok := parseSidebar(arg, v.souls)
		v.souls = nil
		switch {
		case !ok:
		case v.inDMs: // its screen is held back too
			v.heldSide, v.heldAt = sb, len(v.held)
		case v.ansi.lineMax > sb.right(): // the prompt's line wrapped: all moved up
		default:
			v.side, v.drawn, v.sideDue = sb, nil, true
			v.maybeSide()
		}
	}
}

// maybeSide writes the numbers into the sidebar if they are due and the
// output is at a place where something can be added. v.mu is held.
func (v *view) maybeSide() {
	if !v.sideDue || v.inDMs || v.side == nil || !v.ansi.safe() {
		return
	}
	if v.ansi.col >= v.side.right() {
		return // at the line's end the cursor is about to wrap: ESC 8 may lose that
	}
	v.sideDue = false
	var text string
	text, v.drawn = v.side.draw(v.from, v.drawn)
	io.WriteString(v.out, text)
}

func (v *view) requestDMs(target string) {
	select {
	case v.switchCh <- target:
	default: // one is already on its way
	}
}

// pumpItter shows what itter sends until it stops sending.
func (v *view) pumpItter(from io.Reader) {
	chunks := make(chan []byte, 4)
	go func() {
		defer close(chunks)
		buf := make([]byte, 32<<10)
		for {
			n, err := from.Read(buf)
			if n > 0 {
				chunks <- bytes.Clone(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	var wait <-chan time.Time
	for {
		select {
		case c, ok := <-chunks:
			if !ok {
				v.scan.flush(v.write)
				return
			}
			v.scan.feed(c, v.write, v.marker)
			wait = nil
			if len(v.scan.pending) > 0 {
				wait = time.After(150 * time.Millisecond)
			}
		case <-wait:
			v.scan.flush(v.write)
			wait = nil
		}
	}
}

// typeDM is what Ctrl-] types: it drops the line being typed (Ctrl-U) and
// enters dm.
const typeDM = "\x15dm\r"

// pumpKeys sends what is typed to itter until the reader is cancelled.
// Ctrl-] types dm.
func (v *view) pumpKeys(r io.Reader) {
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			b := buf[:n]
			if i := bytes.IndexByte(b, switchKey); i >= 0 {
				v.toItter.Write(append(bytes.Clone(b[:i]), typeDM...))
				// What was typed after it is dropped.
			} else {
				v.toItter.Write(b)
			}
		}
		if err != nil {
			return
		}
	}
}

// run passes the keyboard to itter until done is closed, opening the DMs
// whenever asked.
func (v *view) run(done <-chan struct{}, resized <-chan os.Signal) error {
	for {
		kr, err := v.keys()
		if err != nil {
			return err
		}
		keysDone := make(chan struct{})
		go func() { v.pumpKeys(kr); close(keysDone) }()

		var target string
		open := false
	wait:
		for {
			select {
			case <-done:
				kr.Cancel()
				<-keysDone
				kr.Close()
				return nil
			case <-resized:
				v.resized()
			case target = <-v.switchCh:
				open = true
				break wait
			}
		}
		kr.Cancel()
		<-keysDone
		kr.Close()
		if !open {
			continue
		}

		v.mu.Lock()
		v.inDMs = true
		v.side, v.drawn = nil, nil
		v.mu.Unlock()

		v.openDMs(target)

		v.back()
		v.resize() // the terminal may have changed size meanwhile
		select {
		case <-done:
			return nil
		default:
		}
	}
}

// --- the command ---

// currentAccount is the itter username this run is for: the one -u names,
// else the one this device uses, "" if it does not know one yet. remembered
// is true if the program logged in with it before (or has its DMs).
func currentAccount() (name string, remembered bool) {
	name = accountIn(configDir())
	if account != "" && !strings.EqualFold(name, account) {
		return account, false
	}
	return name, name != ""
}

// accountIn is the account whose place dir is: the one remembered there,
// else the one with DMs there. "" if none.
func accountIn(dir string) string {
	for _, f := range []string{filepath.Join(dir, accountFile), vault.UsernamePath(dir)} {
		if b, err := os.ReadFile(f); err == nil {
			if n := strings.TrimSpace(string(b)); api.ValidUsername(n) {
				return n
			}
		}
	}
	return ""
}

func rememberAccount(name string) {
	dir := configDir()
	if os.MkdirAll(dir, 0o700) == nil {
		_ = os.WriteFile(filepath.Join(dir, accountFile), []byte(name+"\n"), 0o600)
	}
}

func cmdItter() error {
	if !interactive() {
		return userErrf("itter needs a terminal. (In scripts: itter dm, itter read.)")
	}
	sayUpdateProblem()
	go selfUpdate()
	p := newPrompter(os.Stdin, os.Stdout)
	name, remembered := currentAccount()
	if name == "" {
		fmt.Println("Welcome to itter.sh! Social media for purists, now with DMs.")
		fmt.Println()
		n, err := p.line("Your itter username (or a new one, to sign up)", guessUsername())
		if err != nil {
			return err
		}
		name = stripAt(n)
		if !api.ValidUsername(name) {
			return userErrf("Invalid username. Must be 3-20 characters (letters, numbers, underscores).")
		}
	}
	keys, err := findAccountKeys()
	if err != nil {
		return err
	}
	t, err := itterTunnel()
	if err != nil {
		return err
	}
	cli, err := loginOrSignUp(t, name, keys, p, !remembered)
	if err != nil {
		return err
	}
	defer cli.Close()
	rememberAccount(name)
	return showItter(cli, name)
}

// loginOrSignUp logs in to itter. If that fails for a name this device has
// not used before, or one itter doesn't know, it offers to create the account
// with the user's key.
func loginOrSignUp(t *relay.Tunnel, name string, keys *accountKeys, p *prompter, mayCreate bool) (*ssh.Client, error) {
	ctx := context.Background()
	signers := keys.all()
	cli, err := login(ctx, t, name, signers)
	var ae *relay.AuthError
	if err == nil || !errors.As(err, &ae) {
		return cli, explainLogin(err)
	}
	if !mayCreate && !ae.Unknown {
		return nil, userErrf("itter didn't let @%s in with your SSH key. New key? Add it from a device that still gets in: settings key add <name> <public key>. Another account? itter -u <user>", name)
	}
	fmt.Printf("\nHm, itter doesn't know @%s with this SSH key.\n", name)
	fmt.Printf("Is @%s yours? Then add this key to it in itter: settings key add <name> <public key>\n", name)
	key := signers[0]
	if !p.yes(fmt.Sprintf("Is @%s new? Sign up now, with your key %s", name, ssh.FingerprintSHA256(key.PublicKey()))) {
		return nil, &byeErr{"Okay, no new account. Later!"}
	}
	reg, err := t.Login(ctx, "register:"+name, clientVersion(), ssh.PublicKeys(key))
	if errors.As(err, &ae) {
		return nil, userErrf("%s", strings.TrimSpace(ae.Error()))
	}
	if err != nil {
		return nil, explainLogin(err)
	}
	// itter creates the account in a session of its own and says so.
	if s, err := reg.NewSession(); err == nil {
		s.Stdout, s.Stderr = io.Discard, io.Discard
		if s.Shell() == nil {
			_ = s.Wait()
		}
	}
	reg.Close()
	cli, err = login(ctx, t, name, signers)
	if err != nil {
		return nil, userErrf("Couldn't create @%s (%v). The name may be taken, or we screwed up somehow. Try another one?", name, err)
	}
	fmt.Printf("Welcome to itter, @%s! Have fun & see you on the other side!\n", name)
	return cli, nil
}

// login logs in to itter as name. itter lets a name it doesn't know in
// without asking for a key, and then has no session for it: that is no
// login either.
func login(ctx context.Context, t *relay.Tunnel, name string, signers []ssh.Signer) (*ssh.Client, error) {
	asked := false
	cli, err := t.Login(ctx, name, clientVersion(), ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		asked = true
		return signers, nil
	}))
	if err == nil && !asked {
		cli.Close()
		return nil, &relay.AuthError{User: name, Unknown: true}
	}
	return cli, err
}

func explainLogin(err error) error {
	if err == nil {
		return nil
	}
	var he *relay.HostKeyError
	if errors.As(err, &he) {
		return userErrf("Whoa: itter's server shows a different SSH host key than the one on record (%s, in %s). Someone may be in between, so: not connecting.", he.Got, tilde(he.Record))
	}
	return userErrf("Can't reach itter (%v). Is the internet there?", err)
}

// showItter runs itter's session in this terminal until it ends.
func showItter(cli *ssh.Client, name string) error {
	sess, err := cli.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	toItter, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	fromItter, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	sess.Stderr = os.Stderr
	fd := int(os.Stdin.Fd())
	w, h, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		w, h = 80, 24
	}
	termType := os.Getenv("TERM")
	if termType == "" || termType == "dumb" {
		termType = "xterm-256color"
	}
	if err := sess.RequestPty(termType, h, w, ssh.TerminalModes{ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}); err != nil {
		return err
	}
	if err := sess.Shell(); err != nil {
		return err
	}

	cooked, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	restore := sync.OnceFunc(func() {
		_ = term.Restore(fd, cooked)
		os.Stdout.WriteString("\x1b]0;\a\x1b[23;0t") // the title as it was
	})
	defer restore()
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(quit)
	go func() {
		if _, ok := <-quit; ok {
			restore()
			os.Exit(1)
		}
	}()

	v := newView(os.Stdout, toItter)
	v.bell = os.Getenv("ITTER_BELL") != "0"
	v.resize = func() {
		if w, h, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
			_ = sess.WindowChange(h, w)
		}
	}
	v.keys = func() (cancelreader.CancelReader, error) { return cancelreader.NewReader(os.Stdin) }
	os.Stdout.WriteString("\x1b[22;0t") // keep the title, to put it back at the end
	hub := &dmHub{name: name, out: os.Stdout, embedded: true, onUnread: v.setUnread,
		cooked: func() { _ = term.Restore(fd, cooked) }, raw: func() { _, _ = term.MakeRaw(fd) }}
	hub.startIfReady()
	v.openDMs = hub.open

	done := make(chan struct{})
	var sessErr error
	go func() {
		v.pumpItter(fromItter)
		sessErr = sess.Wait()
		close(done)
	}()
	go keepAlive(cli, done)
	resized := make(chan os.Signal, 1)
	notifyResize(resized)
	defer signal.Stop(resized)

	err = v.run(done, resized)
	restore()
	var exitMissing *ssh.ExitMissingError
	switch {
	case err != nil:
		return err
	case sessErr == nil || errors.As(sessErr, &exitMissing):
		fmt.Println()
		return nil
	}
	return userErrf("\nLost the connection to itter (%v).", sessErr)
}

// keepAlive asks the server for a sign of life now and then, so that idle
// connections are not dropped on the way, and notices when one is gone.
func keepAlive(cli *ssh.Client, done <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if _, _, err := cli.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				cli.Close()
				return
			}
		}
	}
}
