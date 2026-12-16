//go:build linux

package bundle

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"
)

// Allow space for tar framing and incompressible data at the binary limit.
const maxArchive = int64(len(binaryNames)*maxBinary + 1<<20)

var errArchive = errors.New("发行归档的摘要、长度或文件布局不符，请核对来源及完整性")

func validDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func checksum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func header(name string, mode, size int64) *tar.Header {
	return &tar.Header{
		Format: tar.FormatUSTAR, Typeflag: tar.TypeReg, Name: name, Mode: mode,
		Size: size, ModTime: time.Unix(0, 0).UTC(),
	}
}

// Stream only the signed bytes. An earlier directory check alone cannot
// detect a change to a member between verification and compression.
func writeArchive(out io.Writer, src *os.File, m manifest, raw, sig []byte) error {
	gz, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return errOutput
	}
	tw := tar.NewWriter(gz)
	for _, control := range []struct {
		name string
		data []byte
	}{{"manifest.json", raw}, {"manifest.sig", sig}} {
		if tw.WriteHeader(header(control.name, 0644, int64(len(control.data)))) != nil {
			return errOutput
		}
		if _, err := tw.Write(control.data); err != nil {
			return errOutput
		}
	}
	for _, a := range m.Files {
		if tw.WriteHeader(header(a.Name, 0755, a.Bytes)) != nil {
			return errOutput
		}
		f, size, err := member(src, a.Name, maxBinary, 0755)
		if err != nil {
			return errInvalid
		}
		hash := sha256.New()
		n, err := io.Copy(io.MultiWriter(tw, hash), io.LimitReader(f, a.Bytes+1))
		f.Close()
		if err != nil {
			return errOutput
		}
		if n != a.Bytes || size != n || hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
			return errInvalid
		}
	}
	if tw.Close() != nil || gz.Close() != nil {
		return errOutput
	}
	return nil
}

// This is a fixed six-member transport, not a general-purpose extractor.
// Compare the entire USTAR header before consuming data, including the first
// header whose size is not known yet. Never use an archive-supplied path.
func readHeader(in io.Reader, name string, mode, size int64) (int64, error) {
	var block [512]byte
	if _, err := io.ReadFull(in, block[:]); err != nil {
		return 0, errArchive
	}
	if name == "manifest.json" {
		h, err := tar.NewReader(bytes.NewReader(block[:])).Next()
		if err != nil || h.Size <= 0 || h.Size > maxManifest {
			return 0, errArchive
		}
		size = h.Size
	}
	var expected bytes.Buffer
	if tar.NewWriter(&expected).WriteHeader(header(name, mode, size)) != nil || !bytes.Equal(block[:], expected.Bytes()) {
		return 0, errArchive
	}
	return size, nil
}

func zeroes(in io.Reader, n int64) bool {
	var buf [1024]byte
	var zero [1024]byte
	_, err := io.ReadFull(in, buf[:n])
	return err == nil && buf == zero
}

func readSmall(in io.Reader, name string, size int64) ([]byte, error) {
	n, err := readHeader(in, name, 0644, size)
	if err != nil {
		return nil, err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(in, b); err != nil || !zeroes(in, (-n)&511) {
		return nil, errArchive
	}
	return b, nil
}

func unpack(in io.Reader, root *os.File, version, arch string, pub ed25519.PublicKey) (string, string, error) {
	buf := bufio.NewReader(in)
	gz, err := gzip.NewReader(buf)
	if err != nil {
		return "", "", errArchive
	}
	defer gz.Close()
	gz.Multistream(false)
	raw, err := readSmall(gz, "manifest.json", 0)
	if err != nil {
		return "", "", err
	}
	sig, err := readSmall(gz, "manifest.sig", ed25519.SignatureSize)
	if err != nil {
		return "", "", err
	}
	m, err := decode(raw, sig, pub, version, arch)
	if err != nil {
		return "", "", err
	}
	dst, stage, err := newStage(root)
	if err != nil {
		return "", "", err
	}
	defer dst.Close()
	if writeFile(dst, "manifest.json", 0644, bytes.NewReader(raw), int64(len(raw))) != nil ||
		writeFile(dst, "manifest.sig", 0644, bytes.NewReader(sig), int64(len(sig))) != nil {
		return "", "", errOutput
	}
	for i, name := range binaryNames {
		a := m.Files[i]
		if _, err := readHeader(gz, name, 0755, a.Bytes); err != nil {
			return "", "", err
		}
		hash := sha256.New()
		content := io.TeeReader(io.LimitReader(gz, a.Bytes), hash)
		if err := writeFile(dst, name, 0600, content, a.Bytes); err != nil {
			return "", "", err
		}
		if !zeroes(gz, (-a.Bytes)&511) || hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
			return "", "", errArchive
		}
		f, _, err := member(dst, name, maxBinary, 0600)
		if err != nil {
			return "", "", errInvalid
		}
		err = f.Chmod(0755)
		if err == nil {
			err = f.Sync()
		}
		f.Close()
		if err != nil {
			return "", "", errOutput
		}
	}
	// Exactly two tar end blocks, a valid gzip trailer and no second stream.
	if !zeroes(gz, 1024) {
		return "", "", errArchive
	}
	var tail [1]byte
	if _, err := io.ReadFull(gz, tail[:]); err != io.EOF {
		return "", "", errArchive
	}
	if _, err := buf.ReadByte(); err != io.EOF {
		return "", "", errArchive
	}
	var digest string
	if err := verifyDir(dst, version, arch, pub, &digest); err != nil {
		return "", "", err
	}
	if digest != checksum(raw) || dst.Sync() != nil {
		return "", "", errOutput
	}
	return stage, digest, nil
}
