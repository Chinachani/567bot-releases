//go:build linux

// Package bundle seals, transfers and verifies Linux development builds.
// Launch requires an explicitly selected revision and a separate manifest pin.
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"golang.org/x/sys/unix"
)

const (
	domain      = "567bot.binary.development.v1\x00"
	maxBinary   = 128 << 20
	maxManifest = 8192
)

var (
	binaryNames = [...]string{"567bot", "567bot-launcher", "567bot-relay", "onebot11"}
	devVersion  = regexp.MustCompile(`^0\.1\.0-dev\.[1-9][0-9]{0,8}$`)
	errInvalid  = errors.New("发行包内容、版本或架构不匹配")
	errTrust    = errors.New("发行包签名或信任公钥无效")
	errOutput   = errors.New("输出目录不可用、已存在或写入未确认，请核对原目录")
)

type artifact struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	Schema    int        `json:"schema"`
	Version   string     `json:"version"`
	OS        string     `json:"os"`
	Arch      string     `json:"arch"`
	Toolchain string     `json:"toolchain"`
	KeyID     string     `json:"key_id"`
	Files     []artifact `json:"files"`
}

func target(version, arch string) bool {
	return devVersion.MatchString(version) && (arch == "amd64" || arch == "arm64")
}

func fingerprint(pub ed25519.PublicKey) string {
	digest := sha256.Sum256(pub)
	return hex.EncodeToString(digest[:])
}

func (m manifest) encode() []byte {
	raw, _ := json.Marshal(m)
	return append(raw, '\n')
}

// Keep the directory open for every lookup and never follow a member link.
func openDir(path string) (*os.File, error) {
	return openDirAt(unix.AT_FDCWD, path)
}

func openDirAt(parent int, path string) (*os.File, error) {
	fd, err := unix.Openat2(parent, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, errInvalid
	}
	return os.NewFile(uintptr(fd), path), nil
}

func member(dir *os.File, name string, limit int64, mode os.FileMode) (*os.File, int64, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, errInvalid
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size <= 0 || st.Size > limit || (mode != 0 && os.FileMode(st.Mode&07777) != mode) {
		f.Close()
		return nil, 0, errInvalid
	}
	return f, st.Size, nil
}

func readControl(dir *os.File, name string, limit int64) ([]byte, error) {
	f, size, err := member(dir, name, limit, 0644)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != size {
		return nil, errInvalid
	}
	return b, nil
}

func decode(raw, sig []byte, pub ed25519.PublicKey, version, arch string) (manifest, error) {
	var m manifest
	if len(pub) != ed25519.PublicKeySize || len(raw) > maxManifest || !ed25519.Verify(pub, append([]byte(domain), raw...), sig) {
		return m, errTrust
	}
	if !target(version, arch) || json.Unmarshal(raw, &m) != nil || !bytes.Equal(raw, m.encode()) || m.Schema != 1 || m.OS != "linux" || m.Arch != arch || m.Version != version || m.KeyID != fingerprint(pub) || len(m.Files) != len(binaryNames) {
		return manifest{}, errInvalid
	}
	for i, a := range m.Files {
		if a.Name != binaryNames[i] || a.Bytes < 1 || a.Bytes > maxBinary || !validDigest(a.SHA256) {
			return manifest{}, errInvalid
		}
	}
	return m, nil
}

// Check the signed digest before inspecting metadata on a received file.
func inspect(f *os.File, size int64, arch string, want *artifact) (artifact, string, error) {
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, maxBinary+1))
	a := artifact{f.Name(), size, hex.EncodeToString(hash.Sum(nil))}
	if err != nil || n != size || want != nil && a != *want {
		return artifact{}, "", errInvalid
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return artifact{}, "", errInvalid
	}
	toolchain, err := inspectBinary(f, f.Name(), arch)
	if err != nil || toolchain == "" {
		return artifact{}, "", errInvalid
	}
	return a, toolchain, nil
}

// Verify requires an out-of-band key and the exact requested build, including
// on rollback. The bundle is never used as a source of trust.
func Verify(path, version, arch string, pub ed25519.PublicKey) error {
	dir, err := openDir(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return verifyDir(dir, version, arch, pub, nil)
}

func verifyDir(dir *os.File, version, arch string, pub ed25519.PublicKey, digest *string) error {
	_, sum, err := verifyBuild(dir, version, arch, pub, "")
	if err == nil && digest != nil {
		*digest = sum
	}
	return err
}

// The launch path keeps the exact descriptor read by inspect. It must never
// reopen a program by name between checking its digest and executing it.
func verifyBuild(dir *os.File, version, arch string, pub ed25519.PublicKey, keep string) (*os.File, string, error) {
	entries, err := dir.Readdirnames(len(binaryNames) + 3)
	if err != nil || len(entries) != len(binaryNames)+2 {
		return nil, "", errInvalid
	}
	raw, err := readControl(dir, "manifest.json", maxManifest)
	if err != nil {
		return nil, "", err
	}
	sig, err := readControl(dir, "manifest.sig", ed25519.SignatureSize)
	if err != nil {
		return nil, "", err
	}
	m, err := decode(raw, sig, pub, version, arch)
	if err != nil {
		return nil, "", err
	}
	// Verify the program being started last so nothing else needs to be
	// opened after it, even if checking a sibling fails.
	var selected *artifact
	for i := range m.Files {
		a := &m.Files[i]
		if a.Name == keep {
			selected = a
			continue
		}
		f, err := verifiedMember(dir, m, a)
		if err != nil {
			return nil, "", err
		}
		f.Close()
	}
	if keep == "" {
		return nil, checksum(raw), nil
	}
	if selected == nil {
		return nil, "", errInvalid
	}
	f, err := verifiedMember(dir, m, selected)
	return f, checksum(raw), err
}

func verifiedMember(dir *os.File, m manifest, a *artifact) (*os.File, error) {
	f, size, err := member(dir, a.Name, maxBinary, 0755)
	if err != nil {
		return nil, err
	}
	_, toolchain, err := inspect(f, size, m.Arch, a)
	if err != nil || toolchain != m.Toolchain {
		f.Close()
		return nil, errInvalid
	}
	return f, nil
}

func writeFile(dir *os.File, name string, mode os.FileMode, src io.Reader, size int64) error {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return errOutput
	}
	f := os.NewFile(uintptr(fd), name)
	n, err := io.Copy(f, io.LimitReader(src, size+1))
	if err != nil || n != size || f.Chmod(mode) != nil || f.Sync() != nil {
		f.Close()
		return errOutput
	}
	if f.Close() != nil {
		return errOutput
	}
	return nil
}

func stageBinary(src, dst *os.File, name, arch string) (artifact, string, error) {
	f, size, err := member(src, name, maxBinary, 0)
	if err != nil {
		return artifact{}, "", err
	}
	defer f.Close()
	if err = writeFile(dst, name, 0755, f, size); err != nil {
		return artifact{}, "", err
	}
	copied, n, err := member(dst, name, maxBinary, 0755)
	if err != nil {
		return artifact{}, "", err
	}
	defer copied.Close()
	return inspect(copied, n, arch, nil)
}

// Pack uses a new private directory on the destination filesystem. Interrupted
// stages are not releases. Never replace an existing candidate, even an empty one.
func Pack(srcPath, out, version, arch string, seed []byte) error {
	if !target(version, arch) || len(seed) != ed25519.SeedSize {
		return errInvalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	pub := key.Public().(ed25519.PublicKey)
	src, err := openDir(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	names, err := src.Readdirnames(len(binaryNames) + 1)
	slices.Sort(names)
	if err != nil || !slices.Equal(names, binaryNames[:]) {
		return errInvalid
	}
	root, name := filepath.Split(out)
	if root == "" {
		root = "."
	}
	parent, err := openDir(root)
	if err != nil {
		return errOutput
	}
	defer parent.Close()
	if !privateDir(parent) {
		return errOutput
	}
	if name == "" || !absent(parent, name) {
		return errOutput
	}
	dst, stage, err := newStage(parent)
	if err != nil {
		return errOutput
	}
	defer dst.Close()
	m := manifest{Schema: 1, Version: version, OS: "linux", Arch: arch, KeyID: fingerprint(pub)}
	for _, name := range binaryNames {
		a, tc, err := stageBinary(src, dst, name, arch)
		if err != nil {
			return err
		}
		if m.Toolchain != "" && m.Toolchain != tc {
			return errInvalid
		}
		m.Toolchain = tc
		m.Files = append(m.Files, a)
	}
	raw := m.encode()
	sig := ed25519.Sign(key, append([]byte(domain), raw...))
	if writeFile(dst, "manifest.json", 0644, bytes.NewReader(raw), int64(len(raw))) != nil || writeFile(dst, "manifest.sig", 0644, bytes.NewReader(sig), int64(len(sig))) != nil || dst.Sync() != nil {
		return errOutput
	}
	if err = verifyDir(dst, version, arch, pub, nil); err != nil {
		return err
	}
	return publish(parent, stage, name)
}
