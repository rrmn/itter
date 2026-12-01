package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/rrmn/itter-client/internal/vault"
)

// as makes the rest of the test run for name, the way -u does.
func as(t *testing.T, name string) {
	t.Helper()
	old := account
	account = name
	t.Cleanup(func() { account = old })
}

func TestAccountArgs(t *testing.T) {
	for _, c := range []struct{ in, name, rest, err string }{
		{"", "", "", ""},
		{"read", "", "read", ""},
		{"-u bob", "bob", "", ""},
		{"-u @bob read @alice", "bob", "read @alice", ""},
		{"--user bob status", "bob", "status", ""},
		{"--user=bob", "bob", "", ""},
		{"-u=@bob dm @alice hi", "bob", "dm @alice hi", ""},
		{"dm -u bob", "", "dm -u bob", ""}, // only in front
		{"-u", "", "", "usage: itter -u <user>"},
		{"-u x", "", "", "Invalid username"},
		// setup, link and recover name the account themselves.
		{"setup @carol", "carol", "setup @carol", ""},
		{"recover carol", "carol", "recover carol", ""},
		{"-u bob setup", "bob", "setup bob", ""},
		{"-u bob link @Bob", "bob", "link @Bob", ""},
		{"link", "", "link", ""},
		{"-u bob setup carol", "", "", "two accounts"},
	} {
		name, rest, err := accountArgs(strings.Fields(c.in))
		switch {
		case c.err != "":
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: %v, want an error with %q", c.in, err, c.err)
			}
		case err != nil || name != c.name || strings.Join(rest, " ") != c.rest:
			t.Errorf("%q: %q, %q, %v; want %q, %q", c.in, name, rest, err, c.name, c.rest)
		}
	}
}

func TestAccountPlaces(t *testing.T) {
	isolateHome(t)
	base := filepath.Join(t.TempDir(), "state")
	t.Setenv("ITTER_DIR", base)
	place := func(want, cmd string) {
		t.Helper()
		if got := configDir(); got != want {
			t.Fatalf("-u %q: place %s, want %s", account, got, want)
		}
		if got := itterCmd(); got != cmd {
			t.Fatalf("-u %q: texts say %q, want %q", account, got, cmd)
		}
	}

	// The first account on a computer gets the base directory, and keeps it.
	as(t, "bob")
	place(base, "itter")
	rememberAccount("bob")
	as(t, "Bob")
	place(base, "itter")
	if name, remembered := currentAccount(); name != "bob" || !remembered {
		t.Fatalf("-u Bob: %q, %v; want itter's spelling, remembered", name, remembered)
	}

	// Every other one gets a place of its own.
	alice := filepath.Join(base, "@alice")
	as(t, "alice")
	place(alice, "itter -u alice")
	if name, remembered := currentAccount(); name != "alice" || remembered {
		t.Fatalf("-u alice, new here: %q, %v", name, remembered)
	}
	rememberAccount("alice")
	if name, remembered := currentAccount(); name != "alice" || !remembered {
		t.Fatalf("-u alice, back: %q, %v", name, remembered)
	}

	// Without -u: the first one, as always.
	as(t, "")
	place(base, "itter")
	if name, _ := currentAccount(); name != "bob" {
		t.Fatalf("without -u: %q, want bob", name)
	}

	// itter's host key is on record once, for all of them.
	as(t, "alice")
	if tun, err := itterTunnel(); err != nil || tun.PinFile != filepath.Join(base, hostKeyFile) {
		t.Fatalf("host key on record in %v (%v)", tun, err)
	}

	// A place stays where it is.
	if err := os.Remove(filepath.Join(base, accountFile)); err != nil {
		t.Fatal(err)
	}
	place(alice, "itter -u alice")

	// The base directory is also taken by DMs set up there.
	if err := os.WriteFile(vault.UsernamePath(base), []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	as(t, "dora")
	place(filepath.Join(base, "@dora"), "itter -u dora")

	// What texts tell the user to type is for the same account.
	if _, err := openVault(); err == nil || !strings.Contains(err.Error(), "No DMs for @dora on this computer yet. Run itter -u dora and type dm.") {
		t.Fatalf("no vault: %v", err)
	}
	if got, want := outside("Same on @carol's screen? Then: /accept @carol"), "Same on @carol's screen? Then: itter -u dora accept @carol"; got != want {
		t.Fatalf("outside: %q, want %q", got, want)
	}
}

// Two itter accounts on one computer, with one SSH key: each has its own DMs,
// and they can write to each other.
func TestTwoAccountsOneComputer(t *testing.T) {
	w := newWorld(t)
	asked(t)
	_, key := w.account(t, "alice")
	pub, _ := ssh.NewPublicKey(key.Public())
	w.mem.AddUser("bob", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))))
	keyFile(t, "id_ed25519", key, "")
	t.Setenv("SSH_AUTH_SOCK", "")
	base := filepath.Join(t.TempDir(), "state")
	t.Setenv("ITTER_DIR", base)
	openAs := func(name string) *app {
		t.Helper()
		as(t, name)
		a, err := open()
		if err != nil {
			t.Fatalf("open as %s: %v", name, err)
		}
		if me, _ := a.v.Me(); me != name {
			t.Fatalf("-u %s opened the DMs of @%s", name, me)
		}
		return a
	}
	pull := func(a *app, peer string) []string {
		t.Helper()
		before := len(a.v.GetMessages(peer))
		if _, err := a.pull(0); err != nil {
			t.Fatal(err)
		}
		return render(a.v.GetMessages(peer)[before:])
	}

	as(t, "alice")
	if _, err := capture(func() error { return cmdSetup([]string{"alice"}) }); err != nil {
		t.Fatal(err)
	}
	as(t, "bob")
	out, err := capture(func() error { return cmdSetup([]string{"bob"}) })
	if err != nil {
		t.Fatalf("setup bob next to alice: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Run itter -u bob, then: dm @user") {
		t.Errorf("setup bob says\n%s", out)
	}
	if name, _ := vault.ReadUsername(base); name != "alice" || !vault.Exists(filepath.Join(base, "@bob")) {
		t.Fatalf("the base directory is @%s's; @bob has a place: %v", name, vault.Exists(filepath.Join(base, "@bob")))
	}

	if _, err := openAs("alice").send("bob", "hi bob"); err != nil {
		t.Fatal(err)
	}
	expectTexts(t, pull(openAs("bob"), "alice"), "hi bob")
	if _, err := openAs("bob").send("alice", "hi alice"); err != nil {
		t.Fatal(err)
	}
	expectTexts(t, pull(openAs("alice"), "bob"), "hi alice")

	// Burning one leaves the other alone.
	as(t, "bob")
	r, wr, _ := os.Pipe()
	fmt.Fprintln(wr, "BURN")
	wr.Close()
	stdin := os.Stdin
	os.Stdin = r
	_, err = capture(func() error { return cmdBurn(nil) })
	os.Stdin = stdin
	if err != nil {
		t.Fatal(err)
	}
	if vault.Exists(filepath.Join(base, "@bob")) || !vault.Exists(base) {
		t.Fatal("burning @bob took the wrong DMs")
	}
	if len(openAs("alice").v.GetMessages("bob")) == 0 {
		t.Fatal("@alice's DMs are gone")
	}
}
