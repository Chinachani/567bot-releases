//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Chinachani/567bot-releases/internal/bundle"
)

// Exercise the installed command, including its trust store, proxy and output
// boundaries. Only the receiving subprocess trusts the loopback certificate.
func TestTransferCLI(t *testing.T) {
	cli, src := os.Getenv("BOT567_TEST_RELEASE"), os.Getenv("BOT567_TEST_BIN")
	if cli == "" || src == "" {
		t.Skip("requires the built release tool and four local programs")
	}
	const version = "0.1.0-dev.1"
	arch := runtime.GOARCH
	privDir := func() string {
		t.Helper()
		d := t.TempDir()
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	parent, store, offline := privDir(), privDir(), privDir()
	build, archive := filepath.Join(parent, "signed"), filepath.Join(parent, "bundle.tar.gz")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	public := hex.EncodeToString(pub)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	run := func(env []string, args ...string) ([]byte, error) {
		t.Helper()
		stderr.Reset()
		cmd := exec.CommandContext(ctx, cli, args...)
		cmd.Env = append([]string{"GOMAXPROCS=1", "GOMEMLIMIT=64MiB", "SSL_CERT_DIR=/nonexistent"}, env...)
		cmd.Stderr = &stderr
		if args[0] == "pack" {
			seed := key.Seed()
			defer clear(seed)
			cmd.Stdin = bytes.NewReader(seed)
		}
		return cmd.Output()
	}
	ok := func(env []string, args ...string) []byte {
		t.Helper()
		out, err := run(env, args...)
		if err != nil || stderr.Len() != 0 {
			t.Fatal(args[0], err, stderr.String())
		}
		return out
	}
	ok(nil, "pack", src, build, version, arch)
	clear(key)
	exported := ok(nil, "export", build, archive, version, arch, public)
	file, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil || size < 2 {
		t.Fatal("cannot hash archive", err)
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	manifest, err := os.ReadFile(filepath.Join(build, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m := sha256.Sum256(manifest)
	var receipt bundle.Receipt
	if json.Unmarshal(exported, &receipt) != nil || receipt != (bundle.Receipt{
		Version: version, Arch: arch, Bytes: size, SHA256: sum, Manifest: hex.EncodeToString(m[:]),
	}) {
		t.Fatal("receipt differs from local archive or manifest")
	}

	var requests, connects atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Accept-Encoding") != "identity" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected archive request")
		}
		n := size
		switch r.URL.Path {
		case "/private-redirect":
			w.Header().Set("Location", "/private-bundle")
			http.Error(w, "private-body", http.StatusFound)
			return
		case "/private-short":
			n--
		case "/private-bundle":
		default:
			t.Error("unexpected download path")
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		if _, err := io.Copy(w, io.NewSectionReader(file, 0, n)); err != nil {
			t.Error(err)
		}
	}))
	defer source.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connects.Add(1)
		if r.Method != http.MethodConnect || r.Host != source.Listener.Addr().String() {
			t.Error("unexpected proxy request")
		}
		http.Error(w, "private-body", http.StatusForbidden)
	}))
	defer proxy.Close()
	cert := filepath.Join(parent, "loopback.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: source.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	trust := []string{"SSL_CERT_FILE=" + cert}
	denied := func(env []string, path, k, digest string, hits int32) {
		t.Helper()
		start := requests.Load()
		out, err := run(env, "fetch", source.URL+path, store, version, arch, k, digest)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || stderr.Len() == 0 ||
			requests.Load()-start != hits {
			t.Fatalf("unexpected rejection for %s: %v (%d requests)", path, err, requests.Load()-start)
		}
		for _, s := range []string{"private-", source.URL, proxy.URL, k, digest} {
			if strings.Contains(stderr.String(), s) {
				t.Fatal("download failure disclosed private detail")
			}
		}
	}
	const path = "/private-bundle"
	denied([]string{"SSL_CERT_FILE=/nonexistent"}, path, public, sum, 0)
	denied([]string{trust[0], "BOT567_PROXY=" + proxy.URL}, path, public, sum, 0)
	if connects.Load() != 1 {
		t.Fatal("explicit proxy was not used exactly once")
	}
	denied(trust, "/private-redirect", public, sum, 1)
	denied(trust, "/private-short", public, sum, 1)
	denied(trust, path, public, strings.Repeat("0", 64), 1)
	denied(trust, path, strings.Repeat("0", 64), sum, 1)
	if entries, err := os.ReadDir(store); err != nil || len(entries) != 0 {
		t.Fatal("unverified downloads left files in the store", err)
	}
	fetched := ok(trust, "fetch", source.URL+path, store, version, arch, public, sum)
	imported := ok(nil, "import", archive, offline, version, arch, public, sum)
	if !bytes.Equal(fetched, exported) || !bytes.Equal(imported, exported) || requests.Load() != 5 {
		t.Fatal("unexpected requests or inconsistent transfer receipts")
	}
	for _, dir := range []string{store, offline} {
		ok(nil, "verify", filepath.Join(dir, version), version, arch, public)
		if _, err := os.Lstat(filepath.Join(dir, "selection.json")); !os.IsNotExist(err) {
			t.Fatal("import selected a release")
		}
	}
	ok(nil, "select", store, "none", version, arch, public)
	denied(trust, path, public, sum, 0)
	ok(nil, "current", store, version, arch, public)
}
