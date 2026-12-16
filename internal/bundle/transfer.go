//go:build linux

package bundle

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Receipt identifies the transferred bytes, never the selected release.
type Receipt struct {
	Version  string `json:"version"`
	Arch     string `json:"arch"`
	Bytes    int64  `json:"bytes"`
	SHA256   string `json:"sha256"`
	Manifest string `json:"manifest_sha256"`
}

var errSpool = errors.New("无法暂存归档，请检查发行目录的磁盘空间与匿名临时文件支持")

func newStage(root *os.File) (*os.File, string, error) {
	name := ".567bot-stage-" + rand.Text()
	parent := int(root.Fd())
	if unix.Mkdirat(parent, name, 0700) != nil {
		return nil, "", errOutput
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", errOutput
	}
	dir := os.NewFile(uintptr(fd), name)
	if !privateDir(dir) {
		dir.Close()
		return nil, "", errOutput
	}
	return dir, name, nil
}

func absent(dir *os.File, name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT
}

func publish(root *os.File, stage, name string) error {
	fd := int(root.Fd())
	if unix.Renameat2(fd, stage, fd, name, unix.RENAME_NOREPLACE) != nil || root.Sync() != nil {
		return errOutput
	}
	return nil
}

// Export never adds credentials, keys, source files or arbitrary directory
// members. It seals the tar stream in a private file before publishing it.
func Export(path, out, version, arch string, pub ed25519.PublicKey) (Receipt, error) {
	parent, name := filepath.Split(out)
	if !strings.HasSuffix(name, ".tar.gz") {
		return Receipt{}, errOutput
	}
	if parent == "" {
		parent = "."
	}
	src, err := openDir(path)
	if err != nil {
		return Receipt{}, err
	}
	defer src.Close()
	root, err := openDir(parent)
	if err != nil {
		return Receipt{}, errOutput
	}
	defer root.Close()
	srcInfo, srcErr := src.Stat()
	rootInfo, rootErr := root.Stat()
	if !privateDir(root) || srcErr != nil || rootErr != nil || os.SameFile(srcInfo, rootInfo) || !absent(root, name) {
		return Receipt{}, errOutput
	}
	result := Receipt{Version: version, Arch: arch}
	if err := verifyDir(src, version, arch, pub, &result.Manifest); err != nil {
		return Receipt{}, err
	}
	raw, err := readControl(src, "manifest.json", maxManifest)
	if err != nil || checksum(raw) != result.Manifest {
		return Receipt{}, errInvalid
	}
	sig, err := readControl(src, "manifest.sig", ed25519.SignatureSize)
	if err != nil {
		return Receipt{}, err
	}
	m, err := decode(raw, sig, pub, version, arch)
	if err != nil {
		return Receipt{}, err
	}
	stage := ".567bot-export-" + rand.Text()
	fd, err := unix.Openat(int(root.Fd()), stage, unix.O_RDWR|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return Receipt{}, errOutput
	}
	f := os.NewFile(uintptr(fd), stage)
	defer f.Close()
	hash := sha256.New()
	if err := writeArchive(io.MultiWriter(f, hash), src, m, raw, sig); err != nil {
		return Receipt{}, err
	}
	result.SHA256 = hex.EncodeToString(hash.Sum(nil))
	if f.Sync() != nil {
		return Receipt{}, errOutput
	}
	result.Bytes, err = f.Seek(0, io.SeekCurrent)
	if err != nil || result.Bytes < 1 || result.Bytes > maxArchive {
		return Receipt{}, errOutput
	}
	hash.Reset()
	n, err := io.Copy(hash, io.NewSectionReader(f, 0, result.Bytes))
	if err != nil || n != result.Bytes || hex.EncodeToString(hash.Sum(nil)) != result.SHA256 {
		return Receipt{}, errOutput
	}
	if err := publish(root, stage, name); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// Import and Fetch share the same verification and publication boundary.
// The store never becomes a source of network addresses or trusted keys.
func Import(path, store, version, arch string, pub ed25519.PublicKey, expected string) (Receipt, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return Receipt{}, errArchive
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size < 1 || st.Size > maxArchive {
		return Receipt{}, errArchive
	}
	return receive(context.Background(), store, version, arch, pub, expected, func() (io.ReadCloser, error) {
		return io.NopCloser(f), nil
	})
}

// Prepare a candidate only. Do not hold a lock against running services
// during the download. Check the selection again just before publication.
func canAdd(root *os.File, version, arch string, pub ed25519.PublicKey) error {
	if !privateDir(root) || !absent(root, version) {
		return errOutput
	}
	if !absent(root, stateName) {
		s, err := readSelection(root, arch, fingerprint(pub))
		if err != nil || number(version) <= s.Highest {
			return errSelection
		}
	}
	return nil
}

func receive(ctx context.Context, store, version, arch string, pub ed25519.PublicKey, expected string, source func() (io.ReadCloser, error)) (Receipt, error) {
	if !target(version, arch) || len(pub) != ed25519.PublicKeySize || !validDigest(expected) {
		return Receipt{}, errInvalid
	}
	root, err := openDir(store)
	if err != nil {
		return Receipt{}, errOutput
	}
	defer root.Close()
	if err := canAdd(root, version, arch, pub); err != nil {
		return Receipt{}, err
	}
	// The original descriptor stays valid even when another operator moves
	// the store. Do not report a candidate at a path which now points elsewhere.
	checkDestination := func() error {
		current, err := openDir(store)
		if err != nil {
			return errOutput
		}
		defer current.Close()
		before, err1 := root.Stat()
		now, err2 := current.Stat()
		if err1 != nil || err2 != nil || !os.SameFile(before, now) {
			return errOutput
		}
		return canAdd(root, version, arch, pub)
	}
	// Untrusted downloads have no filename and disappear on close or crash.
	fd, err := unix.Openat(int(root.Fd()), ".", unix.O_RDWR|unix.O_CLOEXEC|unix.O_TMPFILE|unix.O_EXCL, 0600)
	if err != nil {
		return Receipt{}, errSpool
	}
	tmp := os.NewFile(uintptr(fd), "archive")
	defer tmp.Close()
	body, err := source()
	if err != nil {
		return Receipt{}, err
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(body, maxArchive+1))
	closeErr := body.Close()
	if errors.Is(copyErr, unix.ENOSPC) || errors.Is(copyErr, unix.EDQUOT) {
		return Receipt{}, errSpool
	}
	if copyErr != nil || closeErr != nil || n < 1 || n > maxArchive || hex.EncodeToString(hash.Sum(nil)) != expected {
		return Receipt{}, errArchive
	}
	if ctx.Err() != nil {
		return Receipt{}, ctx.Err()
	}
	if err := checkDestination(); err != nil {
		return Receipt{}, err
	}
	stage, digest, err := unpack(io.NewSectionReader(tmp, 0, n), root, version, arch, pub)
	if err != nil {
		return Receipt{}, err
	}
	if unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return Receipt{}, errSelection
	}
	if err := checkDestination(); err != nil {
		return Receipt{}, err
	}
	if ctx.Err() != nil {
		return Receipt{}, ctx.Err()
	}
	if err := publish(root, stage, version); err != nil {
		return Receipt{}, err
	}
	return Receipt{Version: version, Arch: arch, SHA256: expected, Bytes: n, Manifest: digest}, nil
}
