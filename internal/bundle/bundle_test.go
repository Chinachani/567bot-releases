//go:build linux

package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

const first = "0.1.0-dev.1"
const second = "0.1.0-dev.2"

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("invalid candidate accepted")
	}
}

func TestSignedManifest(t *testing.T) {
	pub, key := testKeys(t)
	wrong, _ := testKeys(t)
	m := manifest{Schema: 1, Version: first, Arch: "amd64", OS: "linux", Toolchain: "go1.27.5", KeyID: fingerprint(pub)}
	for _, name := range binaryNames {
		m.Files = append(m.Files, artifact{name, 12, strings.Repeat("0", 64)})
	}
	sign := func(raw []byte) []byte { return ed25519.Sign(key, append([]byte(domain), raw...)) }
	raw := m.encode()
	sig := sign(raw)
	_, err := decode(raw, sig, pub, first, "amd64")
	requireOK(t, err)
	for _, bad := range [][]byte{nil, append(bytes.Clone(raw), ' '), bytes.Replace(raw, []byte("{"), []byte(`{"schema":1,`), 1), bytes.Replace(raw, []byte("{"), []byte(`{"new":true,`), 1), bytes.Replace(raw, []byte("567bot-relay"), []byte("567bot"), 1), bytes.Replace(raw, []byte("onebot11"), []byte("../file"), 1), bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":2`), 1)} {
		_, err := decode(bad, sign(bad), pub, first, "amd64")
		reject(t, err)
	}
	for _, bad := range [][]byte{sig[:63], ed25519.Sign(key, raw), ed25519.Sign(key, append([]byte("567bot.plugin.release.v1\x00"), raw...))} {
		_, err := decode(raw, bad, pub, first, "amd64")
		reject(t, err)
	}
	for _, k := range []ed25519.PublicKey{nil, wrong} {
		_, err := decode(raw, sig, k, first, "amd64")
		reject(t, err)
	}
	_, err = decode(raw, sig, pub, second, "amd64")
	reject(t, err)
	_, err = decode(raw, sig, pub, first, "arm64")
	reject(t, err)
	for _, v := range []string{"0.1.0", "0.1.0-dev.0", "0.1.0-dev.01", "0.1.0-dev.1000000000", "../0.1.0-dev.2", "0.1.0-dev.2/"} {
		if target(v, "amd64") {
			t.Fatal(v)
		}
	}
}

func TestBundleFileTypes(t *testing.T) {
	path := t.TempDir()
	dir, err := openDir(path)
	requireOK(t, err)
	defer dir.Close()
	requireOK(t, os.WriteFile(filepath.Join(path, "ordinary"), []byte("ok"), 0644))
	requireOK(t, os.Symlink("ordinary", filepath.Join(path, "symlink")))
	requireOK(t, os.Link(filepath.Join(path, "ordinary"), filepath.Join(path, "hardlink")))
	requireOK(t, unix.Mkfifo(filepath.Join(path, "pipe"), 0600))
	for _, name := range []string{"symlink", "hardlink", "pipe", "absent"} {
		_, _, err = member(dir, name, 100, 0)
		reject(t, err)
	}
}

func testStore(t *testing.T) (string, string) {
	t.Helper()
	src := os.Getenv("BOT567_TEST_BIN")
	if src == "" {
		t.Skip("set BOT567_TEST_BIN to a built Linux bin directory")
	}
	store := t.TempDir()
	requireOK(t, os.Chmod(store, 0700))
	return src, store
}

func TestBundleRehearsal(t *testing.T) {
	src, store := testStore(t)
	pub, key := testKeys(t)
	other, _ := testKeys(t)
	arch := runtime.GOARCH
	v1 := filepath.Join(store, first)
	v2 := filepath.Join(store, second)
	requireOK(t, Pack(src, v1, first, arch, key.Seed()))
	reject(t, Pack(src, v1, first, arch, key.Seed()))
	requireOK(t, Verify(v1, first, arch, pub))
	reject(t, Verify(v1, first, arch, other))
	reject(t, Verify(v1, second, arch, pub))
	reject(t, Verify(v1, first, "386", pub))
	requireOK(t, Select(store, "none", first, arch, pub, false))
	state := func() []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(store, stateName))
		requireOK(t, err)
		return b
	}
	original := state()
	requireOK(t, Current(store, first, arch, pub))
	reject(t, Current(store, first, arch, other))
	reject(t, Current(store, second, arch, pub))
	reject(t, Select(store, "none", first, arch, pub, false))
	reject(t, Select(store, first, second, arch, pub, false))
	var wg sync.WaitGroup
	var success atomic.Int32
	for range 2 {
		wg.Go(func() {
			if Pack(src, v2, second, arch, key.Seed()) == nil {
				success.Add(1)
			}
		})
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("pack race", success.Load())
	}
	requireOK(t, Verify(v2, second, arch, pub))
	reject(t, Select(store, first, second, arch, other, false))
	reject(t, Select(store, second, first, arch, pub, true))
	alter := func(name string, at int64) func() {
		f, err := os.OpenFile(filepath.Join(v2, name), os.O_RDWR, 0)
		requireOK(t, err)
		var b [1]byte
		_, err = f.ReadAt(b[:], at)
		requireOK(t, err)
		_, err = f.WriteAt([]byte{b[0] ^ 1}, at)
		requireOK(t, err)
		return func() { _, err = f.WriteAt(b[:], at); requireOK(t, err); requireOK(t, f.Close()) }
	}
	for _, name := range []string{"manifest.json", "manifest.sig", "567bot", "567bot-launcher", "567bot-relay", "onebot11"} {
		restore := alter(name, 10)
		reject(t, Verify(v2, second, arch, pub))
		reject(t, Select(store, first, second, arch, pub, false))
		restore()
	}
	requireOK(t, os.WriteFile(filepath.Join(v2, "extra"), []byte("unexpected"), 0600))
	reject(t, Verify(v2, second, arch, pub))
	requireOK(t, os.Rename(filepath.Join(v2, "extra"), filepath.Join(store, "extra")))
	if !bytes.Equal(state(), original) {
		t.Fatal("rejected operation changed selected version")
	}
	success.Store(0)
	for range 4 {
		wg.Go(func() {
			if Select(store, first, second, arch, pub, false) == nil {
				success.Add(1)
			}
		})
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("selector race", success.Load())
	}
	reject(t, Select(store, second, first, arch, pub, false))
	old := filepath.Join(v1, "567bot")
	requireOK(t, os.Rename(old, filepath.Join(store, "old")))
	reject(t, Select(store, second, first, arch, pub, true))
	requireOK(t, os.Symlink(filepath.Join(store, "old"), old))
	reject(t, Select(store, second, first, arch, pub, true))
	requireOK(t, os.Rename(old, filepath.Join(store, "link")))
	requireOK(t, os.Rename(filepath.Join(store, "old"), old))
	requireOK(t, Current(store, second, arch, pub))
	restore := alter("567bot", 100)
	reject(t, Current(store, second, arch, pub))
	requireOK(t, Select(store, second, first, arch, pub, true))
	restore()
	reject(t, Select(store, first, second, arch, pub, false))
	reject(t, Select(store, second, first, arch, pub, true))
	var s selection
	requireOK(t, Current(store, first, arch, pub))
	reject(t, Current(store, second, arch, pub))
	requireOK(t, json.Unmarshal(state(), &s))
	if s.Current.Version != first || s.Highest != 2 || s.Previous != nil {
		t.Fatal("unexpected rollback result")
	}
	t.Log("two signed builds, concurrent pack and selection, corruption of six members, exact previous version and high-water checks passed")
}

func TestPackInvalidInputs(t *testing.T) {
	_, key := testKeys(t)
	src, root := t.TempDir(), t.TempDir()
	requireOK(t, os.Chmod(root, 0700))
	dest := filepath.Join(root, first)
	for _, name := range binaryNames {
		requireOK(t, os.WriteFile(filepath.Join(src, name), []byte("fixture"), 0600))
	}
	reject(t, Pack(src, dest, first, "amd64", key.Seed()))
	requireOK(t, os.WriteFile(filepath.Join(src, "unexpected"), []byte("extra"), 0600))
	reject(t, Pack(src, dest, first, "amd64", key.Seed()))
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("failed pack exposed a candidate")
	}
}
