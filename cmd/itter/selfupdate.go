package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/rrmn/itter/internal/release"
)

// itter updates itself. When it starts, at most once a day, it looks for a
// newer release in the background and installs it the way `itter update`
// does: only a release signed with the release key, never an older one. The
// new version runs from the next start on. It says nothing, unless something
// is wrong: a release that doesn't check out gets one line, at the next
// start. ITTER_UPDATE=0 turns it off.

const (
	updateEvery = 24 * time.Hour
	updateFile  = "update.json" // in the base directory
)

// unsignedNote is what itter says when the newest release doesn't check out.
const unsignedNote = "Whoa: the newest itter release is NOT signed with itter's release key, so it wasn't installed. If this keeps happening, tell us: contact@itter.sh"

// updateState is what the update remembers between runs.
type updateState struct {
	Checked int64  `json:"checked,omitempty"` // when a look last got an answer (unix time)
	Problem string `json:"problem,omitempty"` // to say at the next start, once
}

func updatePath() string { return filepath.Join(baseDir(), updateFile) }

func readUpdateState() updateState {
	var st updateState
	if b, err := os.ReadFile(updatePath()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// writeUpdateState saves st, but only in a place itter has already: making
// it is the first run's job (and an old ~/.itter-cli stays in use only as
// long as there is no ~/.itter).
func writeUpdateState(st updateState) {
	dir := baseDir()
	if !exists(dir) {
		return
	}
	b, _ := json.Marshal(st)
	tmp, err := os.CreateTemp(dir, ".update-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), updatePath()) != nil {
		os.Remove(tmp.Name())
	}
}

// due says whether it's time to look again. A time in the future (a clock
// that was off) counts as long ago.
func (st updateState) due(now time.Time) bool {
	last := time.Unix(st.Checked, 0)
	return st.Checked == 0 || now.Sub(last) >= updateEvery || last.After(now.Add(time.Hour))
}

// sayUpdateProblem tells about what the last look found wrong, once.
func sayUpdateProblem() {
	st := readUpdateState()
	if st.Problem == "" {
		return
	}
	fmt.Println(st.Problem)
	fmt.Println()
	st.Problem = ""
	writeUpdateState(st)
}

// selfExe is where the running program lives (a variable for the tests).
var selfExe = release.Executable

// selfUpdatable returns the program to update, or why it doesn't update
// itself.
func selfUpdatable() (exe, why string) {
	switch {
	case os.Getenv("ITTER_UPDATE") == "0":
		return "", "ITTER_UPDATE=0"
	case !release.ValidVersion(version):
		return "", "a homemade build"
	case release.Fingerprint() == "":
		return "", "no release key"
	}
	exe, err := selfExe()
	if err != nil {
		return "", err.Error()
	}
	if strings.Contains(exe, "/Cellar/") {
		return "", "Homebrew does that"
	}
	// Replacing the program takes writing next to it.
	probe, err := os.CreateTemp(filepath.Dir(exe), ".itter-update-*")
	if err != nil {
		return "", "can't write to " + tilde(filepath.Dir(exe))
	}
	probe.Close()
	os.Remove(probe.Name())
	return exe, ""
}

// selfUpdate is the look `itter` starts in the background.
func selfUpdate() {
	exe, why := selfUpdatable()
	if why != "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	autoUpdate(ctx, releaseFetcher(), exe, time.Now())
}

// autoUpdate looks for a newer release, if it's time, and installs it over
// exe.
func autoUpdate(ctx context.Context, f *release.Fetcher, exe string, now time.Time) {
	if !readUpdateState().due(now) {
		return
	}
	problem, answered := installNewer(ctx, f, exe)
	if !answered {
		return // no internet, say: the next start looks again
	}
	st := readUpdateState()
	st.Checked = now.Unix()
	if problem != "" {
		st.Problem = problem
	}
	writeUpdateState(st)
}

// installNewer installs the newest release over exe if it's newer than this
// program. answered is false if there was nothing to go by (no internet,
// say); problem is set if the release doesn't check out.
func installNewer(ctx context.Context, f *release.Fetcher, exe string) (problem string, answered bool) {
	r, err := f.Latest(ctx)
	switch {
	case errors.Is(err, release.ErrSignature), errors.Is(err, release.ErrMismatch):
		return unsignedNote, true
	case err != nil:
		return "", false
	case !release.Newer(r.Version, version):
		return "", true
	}
	bin, err := f.Binary(ctx, r, runtime.GOOS, runtime.GOARCH)
	switch {
	case errors.Is(err, release.ErrMismatch):
		return unsignedNote, true
	case err != nil:
		return "", false
	}
	// A signed release that doesn't run here leaves everything as it is, and
	// the next look is in a day.
	_ = release.Replace(exe, bin, r.Version)
	return "", true
}

// updatesLine says, for `itter version`, how this program gets updates.
func updatesLine() string {
	if _, why := selfUpdatable(); why != "" {
		return "updates: only with itter update (" + why + ")"
	}
	return "updates: by itself, once a day"
}
