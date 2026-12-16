//go:build linux

package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveLayout(t *testing.T) {
	pub, key := testKeys(t)
	defer clear(key)
	payload := []byte("small test fixture")
	m := manifest{Schema: 1, Version: first, Arch: "amd64", OS: "linux", Toolchain: "go1.27.5", KeyID: fingerprint(pub)}
	for _, name := range binaryNames {
		m.Files = append(m.Files, artifact{name, int64(len(payload)), checksum(payload)})
	}
	raw := m.encode()
	sig := ed25519.Sign(key, append([]byte(domain), raw...))
	var stream bytes.Buffer
	writer := tar.NewWriter(&stream)
	add := func(h *tar.Header, data []byte) {
		t.Helper()
		requireOK(t, writer.WriteHeader(h))
		_, err := writer.Write(data)
		requireOK(t, err)
	}
	add(header("manifest.json", 0644, int64(len(raw))), raw)
	add(header("manifest.sig", 0644, int64(len(sig))), sig)
	firstHeader := stream.Len() + 512 - len(sig)
	for _, file := range m.Files {
		add(header(file.Name, 0755, file.Bytes), payload)
	}
	requireOK(t, writer.Close())
	plain := stream.Bytes()
	compress := func(data []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, err := w.Write(data)
		requireOK(t, err)
		requireOK(t, w.Close())
		return buf.Bytes()
	}
	original := compress(plain)
	alter := func(at int) []byte {
		modified := bytes.Clone(plain)
		modified[at] ^= 1
		return compress(modified)
	}
	for _, tc := range []struct {
		name string
		body []byte
		want error
	}{
		{"not-elf", original, errInvalid},
		{"wrong-manifest", alter(514), errTrust},
		{"payload", alter(firstHeader + 512), errArchive},
		{"pad", alter(firstHeader + 512 + len(payload)), errArchive},
		{"end-marker", alter(len(plain) - 1), errArchive},
		{"short-trailer", original[:len(original)-3], errArchive},
		{"second-stream", bytes.Join([][]byte{original, original}, nil), errArchive},
		{"trailing-byte", append(bytes.Clone(original), 0), errArchive},
		{"missing-end-block", compress(plain[:len(plain)-512]), errArchive},
		{"extra-end-block", compress(append(bytes.Clone(plain), make([]byte, 512)...)), errArchive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			requireOK(t, os.Chmod(root, 0700))
			// Even a matching transport digest cannot authorize bad contents.
			_, err := receive(t.Context(), root, first, "amd64", pub, checksum(tc.body), func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(tc.body)), nil
			})
			if err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if _, err := os.Lstat(filepath.Join(root, first)); !os.IsNotExist(err) {
				t.Fatal("exposed rejected candidate")
			}
		})
	}
}

func TestArchiveHeaders(t *testing.T) {
	for _, change := range []func(*tar.Header){
		func(h *tar.Header) { h.Name = "../other" },
		func(h *tar.Header) { h.Name = "/567bot" },
		func(h *tar.Header) { h.Name = "onebot11" },
		func(h *tar.Header) { h.Typeflag, h.Size, h.Linkname = tar.TypeSymlink, 0, "another" },
		func(h *tar.Header) { h.Typeflag, h.Size, h.Linkname = tar.TypeLink, 0, "another" },
		func(h *tar.Header) { h.Mode = 04755 },
		func(h *tar.Header) { h.Size = maxBinary + 1 },
		func(h *tar.Header) { h.Format = tar.FormatGNU },
		func(h *tar.Header) { h.Uid = 10 },
	} {
		h := header("567bot", 0755, 512)
		change(h)
		var block bytes.Buffer
		requireOK(t, tar.NewWriter(&block).WriteHeader(h))
		_, err := readHeader(&block, "567bot", 0755, 512)
		reject(t, err)
	}
	for _, n := range []int64{0, maxManifest + 1, 1 << 32} {
		var block bytes.Buffer
		requireOK(t, tar.NewWriter(&block).WriteHeader(header("manifest.json", 0644, n)))
		_, err := readHeader(&block, "manifest.json", 0644, 0)
		reject(t, err)
	}
	_, err := readHeader(strings.NewReader("short"), "manifest.json", 0644, 0)
	reject(t, err)
}
