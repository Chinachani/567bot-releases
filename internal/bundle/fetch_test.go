//go:build linux

package bundle

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTransferEndpoints(t *testing.T) {
	for _, raw := range []string{
		"", "http://host/build", "https://user:secret@host/build", "https://host:0/x",
		"https://host:65536/x", "https://host:/a", "https://host/a?key=secret",
		"https://host/a#", "https://host/a b", "https://host/%0d", "https:///nohost",
		"https://host/a\\b", "https://host/" + strings.Repeat("a", 2048),
	} {
		if _, err := endpoint(raw, false); err != errSource {
			t.Fatal("unsafe source accepted")
		}
	}
	for _, raw := range []string{"https://host/archive.tar.gz", "https://[::1]:8080/test", "https://localhost/a%20b"} {
		if _, err := endpoint(raw, false); err != nil {
			t.Fatal("valid source rejected")
		}
	}
	for _, raw := range []string{"", "http://host", "http://user@host:80", "socks5://host:0", "https://host:8080/path", "ftp://host:21"} {
		if _, err := endpoint(raw, true); err != errProxy {
			t.Fatal("invalid proxy accepted")
		}
	}
	for _, raw := range []string{"http://host:80", "https://[::1]:443/", "socks5://host:1234", "socks5h://test:sample@host:8080"} {
		if _, err := endpoint(raw, true); err != nil {
			t.Fatal("valid proxy rejected")
		}
	}
}

func TestFetchProxyDenial(t *testing.T) {
	var connects, direct atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		direct.Add(1)
	}))
	defer target.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target.Listener.Addr().String() {
			t.Error("unexpected proxy request")
		}
		connects.Add(1)
		http.Error(w, "private error", 403)
	}))
	defer proxy.Close()
	pub, _ := testKeys(t)
	dir := t.TempDir()
	requireOK(t, os.Chmod(dir, 0700))
	_, err := Fetch(t.Context(), target.URL, dir, first, "amd64", pub, checksum(nil), &proxy.URL)
	if err != errFetch || connects.Load() != 1 || direct.Load() != 0 {
		t.Fatal("unexpected proxy failure path", err)
	}
}

func TestFetchResponse(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("unexpected request")
		}
		switch r.URL.Path {
		case "/range":
			w.Header().Set("Content-Range", "bytes 1-2/8")
		case "/oversize":
			w.Header().Set("Content-Length", fmt.Sprint(maxArchive+1))
		case "/encoding":
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "gzip")
		case "/empty":
			return
		case "/partial":
			w.WriteHeader(206)
		case "/busy":
			w.WriteHeader(503)
		case "/chunked":
			w.(http.Flusher).Flush()
		}
		_, _ = io.WriteString(w, "body")
	}))
	defer s.Close()
	for _, path := range []string{"/oversize", "/encoding", "/partial", "/range", "/empty", "/busy"} {
		body, err := requestArchive(t.Context(), s.Client(), s.URL+path)
		if body != nil || err != errFetch {
			t.Fatal(path, err)
		}
	}
	body, err := requestArchive(t.Context(), s.Client(), s.URL+"/chunked")
	requireOK(t, err)
	content, err := io.ReadAll(body)
	requireOK(t, err)
	requireOK(t, body.Close())
	if string(content) != "body" {
		t.Fatal("lost chunked data")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := requestArchive(ctx, s.Client(), s.URL); err != errFetch {
		t.Fatal("request not cancelled")
	}
}
