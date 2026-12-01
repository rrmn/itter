package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/rrmn/itter/internal/api"
	"github.com/rrmn/itter/internal/pqc"
	"github.com/rrmn/itter/internal/relay"
	"github.com/rrmn/itter/internal/vault"
)

const usage = `itter: itter.sh in your terminal, now with DMs.

` + "`itter`" + ` is itter as you know it from ssh, logged in with your SSH key.
In there:
  dm                           your new DMs
  dm @<user>                   write to someone (exit comes back)

DMs are end-to-end encrypted on your computer, and post-quantum. No RSA
anywhere. The nerdy details: https://github.com/rrmn/itter

everyday:
  itter                        open itter
  itter -u <user> [<command>]  as another account, with its own DMs
  itter dm @<user> [<msg>]     write to someone; with <msg>: send it, done
  itter read [@<user>] [n]     new messages; with @user, the last n
  itter contacts               who you talk to, and who's verified
  itter status                 account, relay, unread and unsent messages
  itter ignore [@<user>]       no more DMs from someone (itter's ignore list)
  itter unignore @<user>       take that back

trust:
  itter sn [@<user>]           your fingerprint, or your safety number with someone
  itter verify @<user>         you compared safety numbers, and they matched
  itter unverify @<user>       take that back
  itter accept @<user>         someone has a new identity: accept it
  itter reset @<user>          chat stuck? start a fresh session

account and devices:
  itter setup <username>       make this the account's first device (what
                               the first dm does; no RSA keys)
  itter link <username>        add this device to an account with DMs
                               elsewhere; shows a code for...
  itter approve <code>         ...the first device, which lets the new one in
  itter devices                your devices
  itter unlink <device id>     remove a device (on the first device)
  itter recovery-code          show your recovery code again
  itter recover <username>     first device lost? free the account with that code
  itter burn [--force]         wipe this device (on the first device, also
                               the account's DM identity)

this program:
  itter version                its version, and the release key it trusts
  itter update [--check]       get the newest release now (only if signed with
                               that key). itter does this once a day by itself

env:
  ITTER_HOST    itter's SSH server (default app.itter.sh:22)
  ITTER_KEY     your itter SSH key, if itter doesn't find it by itself (a .pub
                file works too: then only that key is used, from your agent)
  ITTER_DIR     where itter keeps its stuff (default ~/.itter; other accounts
                in ~/.itter/@<user>)
  ITTER_RELAY   talk to a relay directly at this http(s) address
  ITTER_UPDATE  0: itter doesn't update itself (itter update still works)
`

func main() {
	name, args, err := accountArgs(os.Args[1:])
	if err != nil {
		os.Exit(report(err))
	}
	account = name
	if len(args) == 0 {
		os.Exit(report(cmdItter()))
	}
	cmd := args[0]
	args = args[1:]
	switch cmd {
	case "dms": // what it was called before a chat was a prompt
		err = cmdRead(args)
	case "version", "--version", "-v":
		err = cmdVersion()
	case "update":
		err = cmdUpdate(args)
	case "setup":
		err = cmdSetup(args)
	case "burn":
		err = cmdBurn(args)
	case "recover":
		err = cmdRecover(args)
	case "recovery-code":
		err = cmdRecoveryCode()
	case "dm":
		err = cmdDM(args)
	case "read":
		err = cmdRead(args)
	case "contacts":
		err = cmdContacts()
	case "status":
		err = cmdStatus()
	case "link":
		err = cmdLink(args)
	case "approve":
		err = cmdApprove(args)
	case "devices":
		err = cmdDevices()
	case "unlink":
		err = cmdUnlink(args)
	case "ignore":
		err = cmdIgnore(args, true)
	case "unignore":
		err = cmdIgnore(args, false)
	case "safety-number", "sn":
		err = cmdSafetyNumber(args)
	case "verify", "pin":
		err = cmdTrust(args, "verify")
	case "unverify", "unpin":
		err = cmdTrust(args, "unverify")
	case "accept":
		err = cmdTrust(args, "accept")
	case "reset":
		err = cmdTrust(args, "reset")
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "Sorry, unknown command: %q. Are you making stuff up? Try: itter help\n", cmd)
		os.Exit(2)
	}
	os.Exit(report(err))
}

// accountArgs takes -u <user> off the front of the command line. setup, link
// and recover name an account themselves: that one counts too, and without
// a name they get -u's.
func accountArgs(args []string) (name string, rest []string, err error) {
	rest = args
	if len(rest) > 0 {
		if flag, val, inline := strings.Cut(rest[0], "="); flag == "-u" || flag == "--user" {
			rest = rest[1:]
			if !inline {
				if len(rest) == 0 {
					return "", nil, userErrf("usage: itter -u <user> [<command>]")
				}
				val, rest = rest[0], rest[1:]
			}
			if name = stripAt(val); !api.ValidUsername(name) {
				return "", nil, userErrf("Invalid username. Must be 3-20 characters (letters, numbers, underscores).")
			}
		}
	}
	if len(rest) > 0 && (rest[0] == "setup" || rest[0] == "link" || rest[0] == "recover") {
		switch {
		case len(rest) == 1:
			if name != "" {
				rest = []string{rest[0], name}
			}
		case name == "":
			if n := stripAt(rest[1]); api.ValidUsername(n) {
				name = n
			}
		case !strings.EqualFold(stripAt(rest[1]), name):
			return "", nil, userErrf("That's two accounts: -u @%s and %s @%s. One at a time.", name, rest[0], stripAt(rest[1]))
		}
	}
	return name, rest, nil
}

func report(err error) int {
	if err == nil {
		return 0
	}
	var bye *byeErr
	if errors.As(err, &bye) {
		fmt.Fprintln(os.Stderr, bye.msg)
		return 1
	}
	label := "Error:"
	if term.IsTerminal(int(os.Stderr.Fd())) && os.Getenv("NO_COLOR") == "" {
		label = FgRed + label + Reset
	}
	fmt.Fprintf(os.Stderr, "%s %s\n", label, outside(sentence(explainLocal(err))))
	return 1
}

// sentence starts a message with a capital letter (but leaves itter's name
// alone).
func sentence(s string) string {
	if s == "" || strings.HasPrefix(s, "itter") {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	if !unicode.IsLower(r) {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// explainLocal is explain for errors that may not involve the relay at all.
func explainLocal(err error) string {
	var he *relay.HTTPError
	var ue *userErr
	var ne net.Error
	if errors.As(err, &he) || errors.As(err, &ue) || errors.As(err, &ne) {
		return explain(err)
	}
	return err.Error()
}

// account is the itter account this run is for, as -u (or setup, link,
// recover) named it. "" is this computer's usual one.
var account string

// baseDir is where itter keeps its stuff: the usual account's, the host key
// of itter's server, and a place for every other account.
func baseDir() string {
	if d := os.Getenv("ITTER_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".itter")
	// Devices set up before the program was called itter-client keep their
	// state where it was.
	if old := filepath.Join(home, ".itter-cli"); !exists(dir) && exists(old) {
		return old
	}
	return dir
}

// configDir is the place of the account this run is for. The first account
// on a computer has the base directory, every other one a folder in it:
// ~/.itter/@bob. Each has its own DMs.
func configDir() string {
	base := baseDir()
	if account == "" {
		return base
	}
	own := filepath.Join(base, "@"+strings.ToLower(account))
	if exists(own) {
		return own
	}
	if name := accountIn(base); name == "" || strings.EqualFold(name, account) {
		return base
	}
	return own
}

// itterCmd is this program the way texts tell the user to run it: "itter",
// or "itter -u bob" for an account with a place of its own.
func itterCmd() string {
	if account == "" || configDir() == baseDir() {
		return "itter"
	}
	return "itter -u " + account
}

// openVault opens the vault of the account this run is for.
func openVault() (*vault.Vault, error) {
	dir := configDir()
	if !vault.Exists(dir) && account != "" {
		return nil, userErrf("No DMs for @%s on this computer yet. Run %s and type dm.", account, itterCmd())
	}
	return vault.Open(dir)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// defaultHost is where itter's SSH server is found when ITTER_HOST does not
// say otherwise. DMs travel through that same port (see relay.Tunnel), so
// users need no second address.
const defaultHost = "app.itter.sh:22"

// hostKeyFile, in the state directory, remembers the SSH host key of itter's
// server.
const hostKeyFile = "itter_host_key"

// itterHost returns the address of itter's SSH server.
func itterHost() (string, error) {
	raw := strings.TrimSpace(os.Getenv("ITTER_HOST"))
	if raw == "" {
		raw = defaultHost
	}
	addr := raw
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "22")
	}
	host, port, err := net.SplitHostPort(addr)
	if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
		return "", userErrf("ITTER_HOST %q is not a host or host:port", raw)
	}
	return addr, nil
}

// newRelay returns the way to the DM relay. Normally that is itter's own SSH
// port. ITTER_RELAY names a relay to talk to directly instead, by its
// http(s) address: for a relay on this machine, and for the tests.
func newRelay() (*relay.Client, error) {
	if os.Getenv("ITTER_RELAY") != "" {
		base, err := relayURL()
		if err != nil {
			return nil, err
		}
		return relay.New(base), nil
	}
	t, err := itterTunnel()
	if err != nil {
		return nil, err
	}
	return relay.NewSSH(t), nil
}

// itterTunnel is the way to itter's SSH server, with its host key check:
// the one on record for this device (for all its accounts), else the user's
// own known_hosts, else trust on first use.
func itterTunnel() (*relay.Tunnel, error) {
	addr, err := itterHost()
	if err != nil {
		return nil, err
	}
	t := &relay.Tunnel{Addr: addr, PinFile: filepath.Join(baseDir(), hostKeyFile)}
	if home, err := os.UserHomeDir(); err == nil {
		t.KnownHosts = []string{filepath.Join(home, ".ssh", "known_hosts")}
	}
	return t, nil
}

// relayURL returns the relay ITTER_RELAY names. Plain http is only accepted
// for this machine: anywhere else it would show every passer-by who writes
// to whom, and let them meddle with the answers.
func relayURL() (string, error) {
	raw := strings.TrimRight(os.Getenv("ITTER_RELAY"), "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", userErrf("ITTER_RELAY %q is not a valid http(s) URL", raw)
	}
	if u.Scheme == "http" && os.Getenv("ITTER_ALLOW_HTTP") != "1" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", userErrf("Not talking to %s over plain http. Use https (or ITTER_ALLOW_HTTP=1, if you really mean it).", u.Host)
		}
	}
	return raw, nil
}

// open loads the vault and connects it to the relay.
func open() (*app, error) {
	rc, err := newRelay()
	if err != nil {
		return nil, err
	}
	v, err := openVault()
	if err != nil {
		return nil, err
	}
	if reg, keys := v.SetupState(); !reg || !keys {
		me, _ := v.Me()
		if v.IsLinked() {
			return nil, userErrf("Linking this device to @%s didn't finish. Run `itter link %s` again.", me, me)
		}
		return nil, userErrf("Setup for @%s didn't finish. Run `itter setup %s` again.", me, me)
	}
	linkedDevice.Store(v.IsLinked())
	return newApp(v, rc), nil
}

func randID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// --- setup, burn, recover ---

func printRecovery(code []byte) {
	fmt.Println()
	fmt.Println("  Your RECOVERY CODE. Write it down, and keep it somewhere else than here:")
	fmt.Println()
	fmt.Println("    " + api.FormatRecovery(code))
	fmt.Println()
	fmt.Println("  Lose this computer, and this code is the only way to set up DMs for")
	fmt.Println("  your account again (itter recover). Seriously.")
	fmt.Printf("  %s recovery-code shows it again.\n", itterCmd())
	fmt.Println()
}

// alreadySetUp is what setup reports when the account has a DM identity on
// another device.
type alreadySetUp struct{ msg string }

func (e *alreadySetUp) Error() string { return e.msg }
func (e *alreadySetUp) Unwrap() error { return &userErr{e.msg} }

func errAlreadySetUp(username string) error {
	return &alreadySetUp{fmt.Sprintf("@%s already has DMs on another device. Use this one too: `itter link %s`. Move them here instead: `itter burn` on the other device (gone? `itter recover %s` with your recovery code), then set up again.", username, username, username)}
}

func errNoSuchUser(username string) error {
	return userErrf("There's no itter user @%s. Sign up first: `itter -u %s` (or ssh register:%s@app.itter.sh).", username, username, username)
}

func cmdSetup(args []string) error {
	if len(args) < 1 {
		return userErrf("Usage: itter setup <username>")
	}
	username := stripAt(args[0])
	if !api.ValidUsername(username) {
		return userErrf("Invalid username. Must be 3-20 characters (letters, numbers, underscores).")
	}
	done, err := setupDevice(username, false)
	if err != nil || !done {
		return err
	}
	fmt.Printf("Run %s, then: dm @user\n", itterCmd())
	return nil
}

// setupDevice makes this the first device of an account, or finishes a
// setup that was interrupted. done is false if there was nothing to do.
//
// `itter setup` says what it does as it goes and shows the recovery code.
// The first dm (quiet) does not: it says that it makes keys, and where the
// recovery code is.
func setupDevice(username string, quiet bool) (done bool, err error) {
	say := func(format string, args ...any) {
		if !quiet {
			fmt.Printf(format, args...)
		}
	}
	rc, err := newRelay()
	if err != nil {
		return false, err
	}
	dir := configDir()

	var v *vault.Vault
	if vault.Exists(dir) {
		if v, err = vault.Open(dir); err != nil {
			return false, err
		}
		me, _ := v.Me()
		if !strings.EqualFold(me, username) {
			return false, userErrf("This device is set up for @%s. To switch accounts: `%s burn` first.", me, itterCmd())
		}
		if v.IsLinked() {
			return false, userErrf("This device is linked (or being linked) to @%s. Finish with `itter link %s`, or `%s burn` to start over.", me, me, itterCmd())
		}
		if reg, keys := v.SetupState(); reg && keys {
			fmt.Printf("Already set up as @%s. Nothing to do.\n", me)
			return false, nil
		}
		say("Resuming setup for @%s...\n", me)
	}
	a := newApp(v, rc)
	if v == nil || !registered(v) {
		keys, err := findAccountKeys()
		if err != nil {
			return false, err
		}
		if v == nil {
			// Before anything is generated (and a recovery code shown that
			// would be worth nothing): is there something to set up?
			switch _, err := rc.Directory(username); {
			case err == nil:
				return false, errAlreadySetUp(username)
			case relay.Status(err) == http.StatusNotFound:
				return false, errNoSuchUser(username)
			case relay.Status(err) != http.StatusGone:
				return false, userErrf("%s Nothing was set up.", ended(explain(err)))
			}
			say("Making your identity (Ed25519 + ML-DSA-87 + SLH-DSA, X25519)...\n")
			if quiet {
				fmt.Println("Making your keys (post-quantum, of course)...")
			}
			if v, err = vault.Create(dir, username); err != nil {
				return false, err
			}
			a.setVault(v)
		}
		if err := a.register(username, keys, quiet); err != nil {
			return false, err
		}
	}
	name, id := v.Me()

	say("Making prekeys (X25519 + ML-KEM-1024 + FrodoKEM-1344)...\n")
	if err := a.publishPreKeys(v.LatestSPK() == nil, otpkBatch); err != nil {
		return false, userErrf("Couldn't publish prekeys: %s Run `itter setup %s` again to finish.", ended(explainLocal(err)), name)
	}
	err = v.Update(func() error {
		v.SetSetupState(true, true)
		v.SetKeyCheck(time.Now().Unix())
		return nil
	})
	if err != nil {
		return false, err
	}
	say("\nDone! This computer is @%s now.\nFingerprint: %s\n\n", name, pqc.Fingerprint(id.Pub.Encode()))
	if quiet {
		fmt.Printf("Done! One thing: write down your recovery code. %s recovery-code shows it.\n", itterCmd())
	}
	return true, nil
}

// register binds this device's new identity to the itter account: a
// signature from an SSH key of the account, and the identity's own.
func (a *app) register(username string, keys *accountKeys, quiet bool) error {
	v := a.v
	_, id := v.Me()
	var code []byte
	if err := v.Update(func() (err error) { code, err = v.RecoveryCode(); return }); err != nil {
		return err
	}
	// Shown BEFORE registering: once the relay has the identity, this code is
	// the only way back in without this vault. (The first dm does not show it:
	// it says where it is, and the vault has it for as long as it exists.)
	if !quiet {
		printRecovery(code)
	}

	idEnc := id.Pub.Encode()
	recKey, err := pqc.RecoveryPublic(code)
	if err != nil {
		return err
	}
	var name string
	if !quiet {
		fmt.Println("Telling the DM relay...")
	}
	err = keys.withAccountKeys(func(signers []ssh.Signer) error {
		ts := time.Now().Unix()
		payload := api.RegPayload(username, idEnc, recKey, ts)
		sigs, err := sshSigs(signers, payload, rand.Reader)
		if err != nil {
			return err
		}
		if len(sigs) == 0 {
			return userErrf("Your SSH key didn't sign. (Did you say no in 1Password, or to your agent?)")
		}
		idSig, err := id.Sign.SignFull(payload, "dm-binding")
		if err != nil {
			return err
		}
		name, err = a.rc.Register(&api.RegReq{Username: username, Identity: idEnc, SSHSigs: sigs, IDSig: idSig, RecoveryKey: recKey, TS: ts})
		return err
	})
	if err != nil {
		if relay.Status(err) == 0 && isUserErr(err) {
			// A key that would not sign, a wrong passphrase: nothing reached the relay.
			return userErrf("%s Your new identity is kept: run `itter setup %s` again.", ended(explain(err)), username)
		}
		if retryable(err) || relay.Status(err) == http.StatusUnauthorized { // 401 here means: wrong clock
			// The relay may or may not have stored the identity. Keep it, so
			// that running setup again completes instead of locking us out.
			return userErrf("%s Nothing is lost: run `itter setup %s` again to finish.", ended(explain(err)), username)
		}
		_ = v.Burn() // definitively refused: this identity was never registered
		switch relay.Status(err) {
		case http.StatusConflict:
			return errAlreadySetUp(username)
		case http.StatusNotFound:
			return errNoSuchUser(username)
		case http.StatusForbidden:
			return userErrf("None of your SSH keys belongs to @%s on itter (RSA keys don't count). Looked in: %s. The right one is somewhere else? Try: ITTER_KEY=/path/to/key %s", username, strings.Join(keys.looked, ", "), itterCmd())
		}
		return userErrf("Registration failed: %s", explain(err))
	}
	if !api.ValidUsername(name) || !strings.EqualFold(name, username) {
		name = username
	}
	return v.Update(func() error {
		v.SetSetupState(true, false)
		if me, _ := v.Me(); me != name {
			return v.SetUsername(name)
		}
		return nil
	})
}

func confirm(prompt, word string) bool {
	line, _ := newPrompter(os.Stdin, os.Stdout).read(prompt)
	return strings.TrimSpace(line) == word
}

func cmdBurn(args []string) error {
	force := len(args) > 0 && args[0] == "--force"
	rc, err := newRelay()
	if err != nil {
		return err
	}
	v, err := openVault()
	legacy := errors.Is(err, vault.ErrLegacy)
	if err != nil && !legacy {
		return err
	}
	me, id := v.Me()
	if !legacy && v.IsLinked() {
		// A linked device only takes itself out; the account stays.
		if !confirm(fmt.Sprintf("This wipes all local messages and keys of @%s on THIS device. Your other devices keep working.\nType BURN to confirm: ", me), "BURN") {
			return &byeErr{"Okay, nothing was deleted."}
		}
		if reg, _ := v.SetupState(); reg {
			err := rc.RetireDevice(relay.Auth{Username: me, ID: id})
			switch {
			case relay.Status(err) == http.StatusUnauthorized:
				// Unlinked already (or the account was set up from scratch).
			case err != nil && !force:
				return userErrf("could not tell the relay that this device is going away (%s). Nothing was deleted. Try again when the relay is reachable, or `%s burn --force`", explain(err), itterCmd())
			default:
				fmt.Println("Take it off your list too: `itter unlink " + short(v.DeviceID()) + "` on your first device.")
			}
		}
		if err := v.Burn(); err != nil {
			return err
		}
		fmt.Println("Local data shredded, keychain entry removed.")
		return nil
	}
	if !confirm(fmt.Sprintf("This releases @%s's DM identity and wipes all local messages and keys. Linked devices stop working too.\nType BURN to confirm: ", me), "BURN") {
		return &byeErr{"Okay, nothing was deleted."}
	}
	if registered, _ := v.SetupState(); registered && !legacy {
		err := rc.Release(relay.Auth{Username: me, ID: id})
		if relay.Status(err) == http.StatusForbidden {
			// The relay refused our signature. If it holds a different identity
			// for the account by now (a recovery, the operator), there is
			// nothing of ours left to release.
			if d, derr := rc.Directory(me); derr == nil && !pqc.IdentityEqual(d.Identity, id.Pub.Encode()) {
				fmt.Printf("@%s has a different DM identity by now; this device's was no longer in use.\n", me)
				err = nil
			}
		}
		if err != nil {
			if !force {
				return userErrf("Couldn't release @%s on the relay (%s). Nothing was deleted. Try again when the relay is reachable, or `%s burn --force` (after that, only your recovery code can free the account).", me, explain(err), itterCmd())
			}
			fmt.Printf("Warning: @%s is still registered on the relay (%s).\n", me, explain(err))
			if code, _ := v.RecoveryCode(); len(code) == 32 {
				fmt.Printf("To free the account later: `itter recover %s` with this code:\n  %s\n", me, api.FormatRecovery(code))
			}
		}
	}
	if err := v.Burn(); err != nil {
		return err
	}
	fmt.Println("Local data shredded, keychain entry removed.")
	return nil
}

func cmdRecoveryCode() error {
	v, err := openVault()
	if err != nil {
		return err
	}
	if v.IsLinked() {
		return userErrf("The recovery code lives on the account's first device. Run this there.")
	}
	if reg, keys := v.SetupState(); !reg || !keys {
		return userErrf("Setup didn't finish. Run `itter setup <username>` again: it shows the recovery code.")
	}
	var code []byte
	if err := v.Update(func() (err error) { code, err = v.RecoveryCode(); return }); err != nil {
		return err
	}
	printRecovery(code)
	return nil
}

func cmdRecover(args []string) error {
	if len(args) < 1 {
		return userErrf("usage: itter recover <username>")
	}
	username := stripAt(args[0])
	if !api.ValidUsername(username) {
		return userErrf("%q is not a valid itter username", username)
	}
	rc, err := newRelay()
	if err != nil {
		return err
	}
	if vault.Exists(configDir()) {
		if name, err := vault.ReadUsername(configDir()); err == nil && strings.EqualFold(name, username) {
			return userErrf("This device still holds @%s's identity. Use `%s burn` instead.", name, itterCmd())
		}
	}
	fmt.Printf("This releases @%s's DM identity on the relay. The device that holds it\nstops working for DMs, and messages still waiting for it are deleted.\n", username)
	line, _ := newPrompter(os.Stdin, os.Stdout).read("Recovery code: ")
	code, err := api.ParseRecovery(line)
	if err != nil {
		return &userErr{err.Error()}
	}
	// The code itself goes nowhere: it makes a signature, which is sent.
	err = rc.ReleaseWithCode(username, code)
	switch {
	case relay.Status(err) == http.StatusForbidden:
		return userErrf("that is not the recovery code for @%s", username)
	case relay.Status(err) == http.StatusNotFound:
		return userErrf("there is no itter user @%s", username)
	case err != nil:
		return err
	}
	fmt.Printf("Released. Now run `%s` on the device you want to use @%s on: it sets it up.\n", itterCmd(), username)
	return nil
}

// --- trust ---

func cmdSafetyNumber(args []string) error {
	if len(args) == 0 {
		v, err := openVault()
		if err != nil {
			return err
		}
		me, _ := v.Me()
		if len(v.AccountIdentity()) == 0 {
			return userErrf("Linking this device to @%s didn't finish. Run `itter link %s` again.", me, me)
		}
		fmt.Printf("Fingerprint of @%s (the same on all your devices):\n  %s\n", me, pqc.Fingerprint(v.AccountIdentity()))
		return nil
	}
	a, err := open()
	if err != nil {
		return err
	}
	for _, line := range a.safetyReport(args[0]) {
		fmt.Println(outside(line))
	}
	return nil
}

// safetyReport describes the identity situation with one contact.
func (a *app) safetyReport(who string) []string {
	peer := a.resolve(who)
	if !api.ValidUsername(peer) {
		return []string{fmt.Sprintf("%q is not a valid itter username", peer)}
	}
	info, known := a.v.ContactInfo(peer)
	dir, berr := a.directory(peer)
	var out []string
	if !known {
		switch {
		case berr != nil:
			return []string{fmt.Sprintf("No chat with @%s yet. %s", peer, ended(explain(berr)))}
		case dir == nil:
			return []string{fmt.Sprintf("@%s doesn't do DMs yet (or isn't on itter).", peer)}
		}
		return []string{
			fmt.Sprintf("No chat with @%s yet. Start one, and this will be your safety number:", dir.name),
			"  " + a.safetyNumber(dir.identity),
		}
	}
	if info.Verified {
		out = append(out, fmt.Sprintf("Your safety number with @%s (verified: it's really them):", peer),
			"  "+a.safetyNumber(info.Identity))
	} else {
		out = append(out, fmt.Sprintf("Your safety number with @%s:", peer),
			"  "+a.safetyNumber(info.Identity),
			fmt.Sprintf("Same on @%s's screen? Then it's really them: /verify @%s", peer, peer))
	}
	if info.Devices > 1 {
		out = append(out, fmt.Sprintf("@%s has %d devices. One number for all of them.", peer, info.Devices))
	}
	if info.HasSession {
		out = append(out, fmt.Sprintf("Post-quantum ratchet so far: ML-KEM %d steps, FrodoKEM %d.", info.MLKEM, info.Frodo))
		if info.Stalled != "" {
			out = append(out, stallLine(peer, info.Stalled))
		}
	}
	if len(info.Pending) > 0 {
		out = append(out,
			fmt.Sprintf("%s someone new says they're @%s (%d message(s) wait). Their safety number:", identityAlarm, peer, info.Held),
			"  "+a.safetyNumber(info.Pending),
			fmt.Sprintf("Same on @%s's screen? Then: /accept @%s", peer, peer))
	} else if berr == nil && dir != nil && !pqc.IdentityEqual(dir.identity, info.Identity) {
		out = append(out,
			fmt.Sprintf("Note: the relay now lists a different identity for @%s. Its safety number would be:", peer),
			"  "+a.safetyNumber(dir.identity))
	}
	return out
}

func cmdTrust(args []string, what string) error {
	if len(args) < 1 {
		return userErrf("usage: itter %s @<user>", what)
	}
	a, err := open()
	if err != nil {
		return err
	}
	var msg string
	switch what {
	case "verify":
		peer := a.resolve(args[0])
		info, known := a.v.ContactInfo(peer)
		if !known {
			return userErrf("No chat with @%s yet. Say hi first.", peer)
		}
		if !(len(args) > 1 && args[1] == "--yes") {
			// Verifying means: this exact number was compared. Show it.
			fmt.Printf("Your safety number with @%s:\n  %s\n", peer, a.safetyNumber(info.Identity))
			if !confirm(fmt.Sprintf("Does @%s see exactly the same number on their device? Type YES: ", peer), "YES") {
				return &byeErr{"Okay, not marked as verified."}
			}
		}
		msg, err = a.setVerified(peer, true)
	case "unverify":
		msg, err = a.setVerified(args[0], false)
	case "reset":
		msg, err = a.reset(args[0])
	case "accept":
		msg, err = a.accept(args[0])
	}
	if err != nil {
		return err
	}
	fmt.Println(outside(msg))
	return nil
}

func contactLine(c vault.ContactInfo) string {
	state := "unverified"
	switch {
	case len(c.Pending) > 0:
		state = "IDENTITY CHANGE PENDING"
	case c.Verified:
		state = "verified"
	case len(c.Identity) == 0:
		state = "no session"
	}
	last := "-"
	if c.LastTS > 0 {
		last = timeAgo(c.LastTS)
	}
	return fmt.Sprintf("@%-20s  %-24s  last message: %s", c.Name, state, last)
}

func cmdContacts() error {
	v, err := openVault()
	if err != nil {
		return err
	}
	list := v.ContactList()
	if len(list) == 0 {
		fmt.Printf("No conversations yet. Start one: %s dm @user hello\n", itterCmd())
		return nil
	}
	for _, c := range list {
		fmt.Println(contactLine(c))
	}
	return nil
}

// cmdStatus answers "is everything all right?" in a few lines.
func cmdStatus() error {
	a, err := open()
	if err != nil {
		return err
	}
	me, _ := a.v.Me()
	fmt.Printf("Account:      @%s\n", me)
	fmt.Printf("Fingerprint:  %s\n", pqc.Fingerprint(a.v.AccountIdentity()))
	role, others := "first device (holds the account identity)", 0
	if a.v.IsLinked() {
		role = "linked device"
	}
	if l := a.v.OwnDevices(); l != nil {
		others = len(l.Keys)
	}
	fmt.Printf("This device:  %s, %s", short(a.v.DeviceID()), role)
	if others > 0 {
		fmt.Printf(" — %d devices on the account (itter devices)", others+1)
	}
	fmt.Println()
	fmt.Printf("State:        %s\n", a.v.Dir())
	fmt.Printf("Relay:        %s — ", a.rc.Where())
	var ferr error
	if left, err := a.rc.KeyCount(a.auth()); err != nil {
		ferr = err
		fmt.Printf("PROBLEM: %s\n", explain(err))
	} else {
		fmt.Printf("connected, it knows this device (%d one-time prekeys left)\n", left)
		if t := a.rc.Tunnel; t != nil && t.KeyExchange() != "" {
			// For the curious. DMs are protected end to end either way.
			kind := "classical"
			if t.KeyExchange() == relay.PostQuantumKex {
				kind = "post-quantum"
			}
			fmt.Printf("Connection:   SSH, %s key exchange (%s)\n", kind, t.KeyExchange())
		}
		ferr = a.flush() // anything still waiting goes out now
	}
	var unverified, pending []string
	list := a.v.ContactList()
	for _, c := range list {
		switch {
		case len(c.Pending) > 0:
			pending = append(pending, "@"+c.Name)
		case len(c.Identity) > 0 && !c.Verified:
			unverified = append(unverified, "@"+c.Name)
		}
	}
	fmt.Printf("Contacts:     %d", len(list))
	if len(unverified) > 0 {
		fmt.Printf(", %d not verified", len(unverified))
	}
	fmt.Println()
	for _, name := range pending {
		fmt.Printf("DECISION NEEDED: %[1]s shows a new identity. Compare `%[2]s sn %[1]s`, then `%[2]s accept %[1]s`.\n", name, itterCmd())
	}
	read, unread := a.v.ReadCounts(), 0
	for name, msgs := range a.v.GetAllMessages() {
		for i := min(read[name], len(msgs)); i < len(msgs); i++ {
			if !msgs[i].IsOut {
				unread++
			}
		}
	}
	if unread > 0 {
		fmt.Printf("Unread:       %d — %s read\n", unread, itterCmd())
	}
	unsent := 0
	for _, q := range a.v.OutboxSnapshot() {
		if q.Target != me { // copies for one's own devices do not count
			unsent++
		}
	}
	if unsent > 0 {
		why := ""
		if ferr != nil {
			why = " (" + explain(ferr) + ")"
		}
		fmt.Printf("Not sent yet: %d message(s)%s. They go out the next time itter reaches the relay (read, dm, status or the open DMs).\n", unsent, why)
	}
	return nil
}

// --- one-shot messaging ---

func cmdDM(args []string) error {
	if len(args) == 1 && interactive() {
		return cmdChat(args[0])
	}
	if len(args) < 2 {
		return userErrf("usage: itter dm @<user> [<msg>]")
	}
	a, err := open()
	if err != nil {
		return err
	}
	// Catch up first: replies move the ratchets forward (and end the phase in
	// which every message has to carry the 120 KB handshake).
	if n, perr := a.pull(0); perr == nil {
		_ = a.maintain()
		if n > 0 {
			defer fmt.Printf("You have new messages: %s read\n", itterCmd())
		}
	}
	out, err := a.send(args[0], strings.Join(args[1:], " "))
	if err != nil {
		return err
	}
	switch out.Status {
	case vault.StatusSent:
		fmt.Printf("Sent to @%s!\n", out.Target)
	case vault.StatusQueued:
		fmt.Printf("Queued for @%s: %s It goes out the next time itter runs.\n", out.Target, ended(out.Note))
	default:
		// The notices that came with the failure say why and what to do.
		msgs := a.v.GetMessages(out.Target)
		i := len(msgs)
		for i > 0 && msgs[i-1].IsSystem {
			i--
		}
		for _, m := range msgs[i:] {
			fmt.Println(outside(clean(m.Text)))
		}
		return userErrf("NOT delivered to @%s", out.Target)
	}
	return nil
}

func termWidth() int {
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 20 {
		return w
	}
	return 100
}

// say prints a line of one-shot output: coloured on a terminal, plain when
// piped (itter read | grep …) or when NO_COLOR is set.
func say(line string) {
	if !term.IsTerminal(int(os.Stdout.Fd())) || os.Getenv("NO_COLOR") != "" {
		line = plain(line)
	}
	fmt.Println(outside(line))
}

// cmdChat is `itter dm @user` without a message: the chat, without itter
// around it.
func cmdChat(target string) error {
	if needsFirstRun() {
		if err := firstRun(os.Stdin, os.Stdout); err != nil {
			return err
		}
	}
	a, err := open()
	if err != nil {
		return err
	}
	h := &dmHub{out: os.Stdout, cooked: func() {}, raw: func() {}}
	h.start(a)
	if err := h.chat(a, target); err != nil {
		return err
	}
	fmt.Println("Later!")
	return nil
}

func cmdRead(args []string) error {
	a, err := open()
	if err != nil {
		return err
	}
	me, _ := a.v.Me()
	perr := a.flush()
	if perr == nil || relay.Status(perr) != 0 { // unless the relay cannot be reached at all
		if _, perr = a.pull(0); perr == nil {
			_ = a.maintain()
		}
	}
	width := termWidth()
	show := func(peer string, msgs []vault.ChatMsg) {
		userW := labelWidth("@"+peer, "@"+me)
		for _, m := range msgs {
			label := "@" + peer
			if m.IsOut {
				label = "@" + me
			}
			for _, line := range formatEetLines(label, m.IsOut, m, userW, width) {
				say(line)
			}
		}
	}
	all := a.v.GetAllMessages()
	read := a.v.ReadCounts()
	seen := map[string]int{}
	if len(args) > 0 {
		peer := a.resolve(args[0])
		n := 20
		if len(args) > 1 {
			if v, err := strconv.Atoi(args[1]); err == nil && v > 0 {
				n = v
			}
		}
		msgs := all[peer]
		if len(msgs) == 0 {
			fmt.Printf("No messages with @%s.\n", peer)
		}
		seen[peer] = len(msgs)
		if unread := len(msgs) - read[peer]; unread > n {
			n = unread // never hide something new
		}
		if len(msgs) > n {
			msgs = msgs[len(msgs)-n:]
		}
		show(peer, msgs)
	} else {
		var names []string
		for name, msgs := range all {
			news := false
			for _, m := range msgs[min(read[name], len(msgs)):] {
				news = news || !m.IsOut // what I sent myself is not news
			}
			if news {
				names = append(names, name)
			} else if len(msgs) > read[name] {
				seen[name] = len(msgs)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			say(fmt.Sprintf("%s--- @%s ---%s", Bold, clean(name), Reset))
			show(name, all[name][min(read[name], len(all[name])):])
			seen[name] = len(all[name])
		}
		if len(names) == 0 && perr == nil {
			fmt.Println("No new messages.")
		}
	}
	if len(seen) > 0 {
		if err := a.v.Update(func() error { a.v.MarkRead(seen); return nil }); err != nil {
			return err
		}
	}
	if perr != nil {
		return userErrf("Couldn't check for new messages: %s", explain(perr))
	}
	return nil
}
