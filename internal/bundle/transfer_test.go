//go:build linux

package bundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTransferRehearsal(t *testing.T) {
	src, dist := testStore(t)
	_, store := testStore(t)
	pub, key := testKeys(t)
	defer clear(key)
	other, _ := testKeys(t)
	arch := runtime.GOARCH
	build := filepath.Join(dist, second)
	requireOK(t, Pack(src, build, second, arch, key.Seed()))
	out := filepath.Join(dist, "candidate.tar.gz")
	for _, path := range []string{filepath.Join(build, "inside.tar.gz"), out + ".tmp"} {
		_, err := Export(build, path, second, arch, pub)
		reject(t, err)
	}
	_, err := Export(build, out, second, arch, other)
	reject(t, err)
	receipt, err := Export(build, out, second, arch, pub)
	requireOK(t, err)
	f, err := os.Open(out)
	requireOK(t, err)
	hash := sha256.New()
	n, err := io.Copy(hash, f)
	requireOK(t, err)
	requireOK(t, f.Close())
	raw, err := os.ReadFile(filepath.Join(build, "manifest.json"))
	requireOK(t, err)
	if receipt != (Receipt{second, arch, n, hex.EncodeToString(hash.Sum(nil)), checksum(raw)}) {
		t.Fatal("receipt differs from archive")
	}
	_, err = Export(build, out, second, arch, pub)
	reject(t, err)
	again, err := Export(build, filepath.Join(dist, "repeat.tar.gz"), second, arch, pub)
	requireOK(t, err)
	if receipt != again {
		t.Fatal("packaging same signed build produced different bytes")
	}
	t.Log("compressed archive bytes", n)
	for _, tc := range []struct {
		pub     ed25519.PublicKey
		version string
		hash    string
	}{
		{other, second, receipt.SHA256},
		{pub, first, receipt.SHA256},
		{pub, second, strings.Repeat("0", 64)},
		{pub, second, strings.Repeat("z", 64)},
	} {
		_, err := Import(out, store, tc.version, arch, tc.pub, tc.hash)
		reject(t, err)
		if entries, err := os.ReadDir(store); err != nil || len(entries) != 0 {
			t.Fatal("unverified contents appeared in store")
		}
	}
	requireOK(t, Pack(src, filepath.Join(store, first), first, arch, key.Seed()))
	requireOK(t, Select(store, "none", first, arch, pub, false))
	before, err := os.ReadFile(filepath.Join(store, stateName))
	requireOK(t, err)
	got, err := Import(out, store, second, arch, pub, receipt.SHA256)
	requireOK(t, err)
	after, err := os.ReadFile(filepath.Join(store, stateName))
	requireOK(t, err)
	if got != receipt || !bytes.Equal(before, after) {
		t.Fatal("import receipt or selected build changed")
	}
	_, err = Import(out, store, second, arch, pub, receipt.SHA256)
	reject(t, err)
	requireOK(t, Current(store, first, arch, pub))
	requireOK(t, Select(store, first, second, arch, pub, false))
	requireOK(t, Current(store, second, arch, pub))
	requireOK(t, Select(store, second, first, arch, pub, true))
	requireOK(t, os.Rename(filepath.Join(store, second), filepath.Join(store, "quarantined")))
	_, err = Import(out, store, second, arch, pub, receipt.SHA256)
	if err != errSelection {
		t.Fatal("re-import bypassed high-water mark", err)
	}
	requireOK(t, Current(store, first, arch, pub))
}

func TestTransferPreflight(t *testing.T) {
	dir := t.TempDir()
	requireOK(t, os.Chmod(dir, 0700))
	pub, _ := testKeys(t)
	alias := filepath.Join(t.TempDir(), "link")
	requireOK(t, os.Symlink(dir, alias))
	target := filepath.Join(dir, first)
	requireOK(t, os.Mkdir(target, 0700))
	digest := checksum([]byte("sample"))
	for _, tc := range []struct{ store, version, sha string }{
		{dir, first, digest}, {dir, "../escape", digest}, {dir, second, "invalid"},
		{alias, second, digest}, {filepath.Join(alias, first), second, digest},
	} {
		_, err := receive(t.Context(), tc.store, tc.version, "amd64", pub, tc.sha, func() (io.ReadCloser, error) {
			t.Fatal("started download despite invalid input")
			return nil, nil
		})
		reject(t, err)
	}
	pipe := filepath.Join(dir, "pipe")
	requireOK(t, unix.Mkfifo(pipe, 0600))
	for _, path := range []string{pipe, target, alias} {
		_, err := Import(path, dir, second, "amd64", pub, digest)
		reject(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, err := receive(ctx, dir, second, "amd64", pub, digest, func() (io.ReadCloser, error) {
		cancel()
		return io.NopCloser(strings.NewReader("sample")), nil
	})
	if err != context.Canceled {
		t.Fatal("ignored cancellation", err)
	}
}

func TestTransferStoreChanged(t *testing.T) {
	src, parent := testStore(t)
	store, moved := filepath.Join(parent, "store"), filepath.Join(parent, "moved")
	requireOK(t, os.Mkdir(store, 0700))
	pub, key := testKeys(t)
	defer clear(key)
	arch := runtime.GOARCH
	build := filepath.Join(parent, "signed")
	requireOK(t, Pack(src, build, first, arch, key.Seed()))
	path := filepath.Join(parent, "release.tar.gz")
	receipt, err := Export(build, path, first, arch, pub)
	requireOK(t, err)
	// Run the other operator's action after preflight, before any bytes arrive.
	during := func(change func()) error {
		_, err := receive(t.Context(), store, first, arch, pub, receipt.SHA256, func() (io.ReadCloser, error) {
			change()
			return os.Open(path)
		})
		return err
	}
	if err := during(func() {
		requireOK(t, os.Rename(store, moved))
		requireOK(t, os.Mkdir(store, 0700))
	}); err != errOutput {
		t.Fatal("accepted a replaced destination", err)
	}
	for _, d := range []string{store, moved} {
		if entries, err := os.ReadDir(d); err != nil || len(entries) != 0 {
			t.Fatal("wrote to a stale destination", err)
		}
	}
	requireOK(t, Pack(src, filepath.Join(store, second), second, arch, key.Seed()))
	if err := during(func() {
		requireOK(t, Select(store, "none", second, arch, pub, false))
	}); err != errSelection {
		t.Fatal("missed higher selection made during transfer", err)
	}
	requireOK(t, Current(store, second, arch, pub))
	if entries, err := os.ReadDir(store); err != nil || len(entries) != 2 {
		t.Fatal("stale transfer left files in store", err)
	}
}
