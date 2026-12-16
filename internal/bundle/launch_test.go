//go:build linux

package bundle

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Only the opt-in handoff suite in the core repository executes programs.
// Here the callback checks the final descriptor at the point of replacement.
func TestSelectedProgram(t *testing.T) {
	src, store := testStore(t)
	pub, key := testKeys(t)
	defer clear(key)
	dir := filepath.Join(store, first)
	arch := runtime.GOARCH
	requireOK(t, Pack(src, dir, first, arch, key.Seed()))
	manifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	requireOK(t, err)
	pin := checksum(manifest)
	never := func(*os.File) error {
		t.Fatal("invalid build reached launch")
		return nil
	}
	reject(t, withSelected(store, first, arch, pub, pin, "567bot", never))
	requireOK(t, Select(store, "none", first, arch, pub, false))
	state, err := os.ReadFile(filepath.Join(store, stateName))
	requireOK(t, err)
	for _, bad := range []string{"", checksum(nil), strings.ToUpper(pin)} {
		reject(t, withSelected(store, first, arch, pub, bad, "567bot", never))
	}
	// Even a matching pin and selector must match the actual signed manifest.
	wrong := checksum(nil)
	replaced := bytes.Replace(state, []byte(pin), []byte(wrong), 1)
	requireOK(t, os.WriteFile(filepath.Join(store, stateName), replaced, 0644))
	reject(t, withSelected(store, first, arch, pub, wrong, "567bot", never))
	requireOK(t, os.WriteFile(filepath.Join(store, stateName), state, 0644))
	alt, private := testKeys(t)
	clear(private)
	reject(t, withSelected(store, first, arch, alt, pin, "567bot", never))
	reject(t, withSelected(store, second, arch, pub, pin, "567bot", never))
	requireOK(t, os.Chmod(dir, 0755))
	reject(t, withSelected(store, first, arch, pub, pin, "567bot", never))
	requireOK(t, os.Chmod(dir, 0700))
	root, err := openDir(store)
	requireOK(t, err)
	defer root.Close()
	fd := int(root.Fd())
	requireOK(t, unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
	reject(t, withSelected(store, first, arch, pub, pin, "567bot", never))
	requireOK(t, unix.Flock(fd, unix.LOCK_UN))
	for _, name := range binaryNames {
		path := filepath.Join(dir, name)
		binary, err := os.OpenFile(path, os.O_RDWR, 0)
		requireOK(t, err)
		var b [1]byte
		_, err = binary.ReadAt(b[:], 128)
		requireOK(t, err)
		_, err = binary.WriteAt([]byte{b[0] ^ 1}, 128)
		requireOK(t, err)
		reject(t, withSelected(store, first, arch, pub, pin, "567bot", never))
		_, err = binary.WriteAt(b[:], 128)
		requireOK(t, err)
		requireOK(t, binary.Close())
	}
	path := filepath.Join(dir, "567bot")
	original, err := os.Stat(path)
	requireOK(t, err)
	var held *os.File
	requireOK(t, withSelected(store, first, arch, pub, pin, "567bot", func(f *os.File) error {
		held = f
		if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
			t.Fatal("store unlocked during launch")
		}
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		requireOK(t, err)
		if flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("program file would be inherited")
		}
		requireOK(t, os.Rename(path, filepath.Join(store, "original")))
		requireOK(t, os.WriteFile(path, []byte("replacement"), 0755))
		got, err := f.Stat()
		requireOK(t, err)
		if !os.SameFile(got, original) {
			t.Fatal("verified file was reopened")
		}
		return nil
	}))
	if held == nil || held.Fd() != ^uintptr(0) {
		t.Fatal("descriptor not released")
	}
	requireOK(t, unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
	requireOK(t, unix.Flock(fd, unix.LOCK_UN))
	reject(t, withSelected(store, first, arch, pub, pin, "567bot", never))
	after, err := os.ReadFile(filepath.Join(store, stateName))
	requireOK(t, err)
	if !bytes.Equal(state, after) {
		t.Fatal("launch changed selection")
	}
}

func TestLaunchPreflight(t *testing.T) {
	pub, key := testKeys(t)
	clear(key)
	store := t.TempDir()
	for _, argv := range [][]string{nil, {""}, {"../567bot"}, {"/bin/sh"}, {"567bot-relay"}, {"other"}} {
		if Launch(store, first, runtime.GOARCH, pub, checksum(nil), argv, nil) != errLaunch {
			t.Fatal("accepted unsupported program")
		}
	}
	if Launch(store, first, "other", pub, checksum(nil), []string{"567bot"}, nil) != errLaunch ||
		Launch(store, first, runtime.GOARCH, pub, "", []string{"567bot"}, nil) != errLaunch {
		t.Fatal("missing pin or invalid architecture")
	}
}
