package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rrmn/itter/internal/pqc"
	"github.com/rrmn/itter/internal/release"
)

// fakeReleases serves one release, v9.9.9, the way GitHub does, signed with
// a key of its own. Its program says "itter v9.9.9" when asked.
type fakeReleases struct {
	mu    sync.Mutex
	files map[string][]byte
	hits  int
}

func (f *fakeReleases) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	if name, ok := strings.CutPrefix(r.URL.Path, "/releases/latest/download/"); ok {
		if data, ok := f.files[name]; ok {
			w.Write(data)
			return
		}
	}
	http.NotFound(w, r)
}

func (f *fakeReleases) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.hits }

const fakeProgram = "#!/bin/sh\necho 'itter v9.9.9 (test)'\n"

func newFakeReleases(t *testing.T) (*fakeReleases, *pqc.VerifyingKey) {
	t.Helper()
	sk, vk, err := pqc.GenerateReleaseKey()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	tw.WriteHeader(&tar.Header{Name: "itter", Mode: 0o755, Size: int64(len(fakeProgram)), Typeflag: tar.TypeReg})
	io.WriteString(tw, fakeProgram)
	tw.Close()
	zw.Close()
	files := map[string][]byte{
		release.VersionFile:                             []byte("v9.9.9\n"),
		release.AssetName(runtime.GOOS, runtime.GOARCH): buf.Bytes(),
		release.InstallFile:                             []byte("#!/bin/sh\n"),
	}
	sums := release.Sums{}
	for n, d := range files {
		sums[n] = sha256.Sum256(d)
	}
	files[release.SumsFile] = sums.Format()
	if files[release.SigFile], err = sk.SignRelease(files[release.SumsFile]); err != nil {
		t.Fatal(err)
	}
	return &fakeReleases{files: files}, vk
}

// asRelease makes this test program a release, vX.Y.Z, while the test runs.
func asRelease(t *testing.T, v string) {
	t.Helper()
	saved := version
	version = v
	t.Cleanup(func() { version = saved })
}

func TestSelfUpdatable(t *testing.T) {
	asRelease(t, "v1.0.0")
	t.Setenv("ITTER_UPDATE", "")
	bin := t.TempDir()
	exe := filepath.Join(bin, "itter")
	os.WriteFile(exe, []byte("old"), 0o755)
	savedExe := selfExe
	t.Cleanup(func() { selfExe = savedExe })
	selfExe = func() (string, error) { return exe, nil }

	if got, why := selfUpdatable(); got != exe || why != "" {
		t.Fatalf("a release in a folder of its own: %q, %q", got, why)
	}
	if left, _ := filepath.Glob(filepath.Join(bin, ".itter-update-*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	if !strings.Contains(updatesLine(), "by itself") {
		t.Fatalf("version says %q", updatesLine())
	}

	t.Setenv("ITTER_UPDATE", "0")
	if _, why := selfUpdatable(); why == "" {
		t.Fatal("ITTER_UPDATE=0 is ignored")
	}
	if !strings.Contains(updatesLine(), "ITTER_UPDATE=0") {
		t.Fatalf("version says %q", updatesLine())
	}
	t.Setenv("ITTER_UPDATE", "")

	asRelease(t, "dev")
	if _, why := selfUpdatable(); why == "" {
		t.Fatal("a homemade build updates itself")
	}
	asRelease(t, "v1.0.0")

	cellar := filepath.Join(t.TempDir(), "Cellar", "itter", "1.0.0", "bin")
	os.MkdirAll(cellar, 0o755)
	selfExe = func() (string, error) { return filepath.Join(cellar, "itter"), nil }
	if _, why := selfUpdatable(); why == "" {
		t.Fatal("a Homebrew install updates itself")
	}

	if os.Geteuid() != 0 { // root can write anywhere
		locked := t.TempDir()
		os.Chmod(locked, 0o555)
		t.Cleanup(func() { os.Chmod(locked, 0o755) })
		selfExe = func() (string, error) { return filepath.Join(locked, "itter"), nil }
		if _, why := selfUpdatable(); !strings.Contains(why, "can't write") {
			t.Fatalf("an unwritable folder: %q", why)
		}
	}
}

func TestUpdateDue(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		checked time.Time
		due     bool
	}{
		{time.Time{}, true},
		{now.Add(-time.Hour), false},
		{now.Add(-23 * time.Hour), false},
		{now.Add(-25 * time.Hour), true},
		{now.Add(48 * time.Hour), true}, // a clock that was off
	} {
		st := updateState{}
		if !c.checked.IsZero() {
			st.Checked = c.checked.Unix()
		}
		if st.due(now) != c.due {
			t.Errorf("checked %v: due %v", c.checked, !c.due)
		}
	}
}

func TestAutoUpdate(t *testing.T) {
	fake, vk := newFakeReleases(t)
	srv := httptest.NewServer(fake)
	defer srv.Close()
	f := &release.Fetcher{Base: srv.URL + "/releases", Key: vk}
	ctx := context.Background()
	t.Setenv("ITTER_DIR", t.TempDir())
	asRelease(t, "v1.0.0")
	exe := filepath.Join(t.TempDir(), "itter")
	old := []byte("#!/bin/sh\necho 'itter v1.0.0 (test)'\n")
	os.WriteFile(exe, old, 0o755)
	now := time.Now()

	// A newer release: installed, and the look is on record.
	autoUpdate(ctx, f, exe, now)
	if got, _ := os.ReadFile(exe); string(got) != fakeProgram {
		t.Fatalf("not updated: %q", got)
	}
	if st := readUpdateState(); st.Checked != now.Unix() || st.Problem != "" {
		t.Fatalf("state %+v", st)
	}

	// The same day, no look at all.
	hits := fake.count()
	os.WriteFile(exe, old, 0o755)
	autoUpdate(ctx, f, exe, now.Add(time.Hour))
	if fake.count() != hits {
		t.Fatal("looked twice in a day")
	}

	// A day later, with this program the newest: nothing to do.
	asRelease(t, "v9.9.9")
	autoUpdate(ctx, f, exe, now.Add(25*time.Hour))
	if fake.count() == hits {
		t.Fatal("no look after a day")
	}
	if got, _ := os.ReadFile(exe); !bytes.Equal(got, old) {
		t.Fatal("replaced by the same version")
	}
	asRelease(t, "v1.0.0")

	// Signed with another key: nothing installed, and one line next time.
	_, otherKey := newFakeReleases(t)
	evil := &release.Fetcher{Base: srv.URL + "/releases", Key: otherKey}
	autoUpdate(ctx, evil, exe, now.Add(50*time.Hour))
	if got, _ := os.ReadFile(exe); !bytes.Equal(got, old) {
		t.Fatal("a release signed with another key was installed")
	}
	if st := readUpdateState(); st.Problem == "" {
		t.Fatal("nothing to say about it")
	}
	out := captureStdout(t, sayUpdateProblem)
	if !strings.Contains(out, "NOT signed") {
		t.Fatalf("said %q", out)
	}
	if out := captureStdout(t, sayUpdateProblem); out != "" {
		t.Fatalf("said it twice: %q", out)
	}

	// No internet: nothing on record, so the next start looks again.
	srv.Close()
	before := readUpdateState().Checked
	autoUpdate(ctx, f, exe, now.Add(100*time.Hour))
	if readUpdateState().Checked != before {
		t.Fatal("a look without an answer counted")
	}
}

// TestUpdateStateStaysOut: the update never makes itter's folder itself. (An
// old ~/.itter-cli is used only while there is no ~/.itter.)
func TestUpdateStateStaysOut(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not-yet")
	t.Setenv("ITTER_DIR", dir)
	writeUpdateState(updateState{Checked: 1})
	if exists(dir) {
		t.Fatal("the update made itter's folder")
	}
	sayUpdateProblem()
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	fn()
	os.Stdout = saved
	w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}
