//go:build linux

package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// A store belongs to a single user, development key and architecture. Only
// this local selector is updated. No service, plugin, volume or DB is touched.
type revision struct {
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
}

type selection struct {
	Arch     string    `json:"arch"`
	KeyID    string    `json:"key_id"`
	Highest  int       `json:"highest"`
	Current  revision  `json:"current"`
	Previous *revision `json:"previous,omitempty"`
}

const stateName = "selection.json"

var errSelection = errors.New("开发包选择与预期不一致，或回滚目标未经确认")

func privateDir(f *os.File) bool {
	var st unix.Stat_t
	return unix.Fstat(int(f.Fd()), &st) == nil && st.Uid == uint32(os.Geteuid()) && st.Mode&0777 == 0700
}

func number(version string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(version, "0.1.0-dev."))
	return n
}

func readSelection(root *os.File, arch, key string) (selection, error) {
	var s selection
	raw, err := readControl(root, stateName, maxManifest)
	if err != nil || json.Unmarshal(raw, &s) != nil {
		return selection{}, errSelection
	}
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(raw, canonical) || s.Arch != arch || s.KeyID != key || !target(s.Current.Version, arch) || !validDigest(s.Current.Manifest) || s.Highest < number(s.Current.Version) || s.Highest > 999999999 {
		return selection{}, errSelection
	}
	if p := s.Previous; p != nil && (!target(p.Version, arch) || number(p.Version) >= number(s.Current.Version) || !validDigest(p.Manifest)) {
		return selection{}, errSelection
	}
	return s, nil
}

// Current validates the exact manifest selected by the local operator. The
// caller must independently pin the expected build, key and architecture.
func Current(store, expected, arch string, pub ed25519.PublicKey) error {
	if !target(expected, arch) || len(pub) != ed25519.PublicKeySize {
		return errSelection
	}
	root, err := openDir(store)
	if err != nil {
		return errSelection
	}
	defer root.Close()
	if !privateDir(root) || unix.Flock(int(root.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil {
		return errSelection
	}
	s, err := readSelection(root, arch, fingerprint(pub))
	if err != nil || s.Current.Version != expected {
		return errSelection
	}
	return verifyRevision(store, s.Current, arch, pub)
}

func verifyRevision(store string, rev revision, arch string, pub ed25519.PublicKey) error {
	var digest string
	if err := verify(filepath.Join(store, rev.Version), rev.Version, arch, pub, &digest); err != nil {
		return err
	}
	if digest != rev.Manifest {
		return errSelection
	}
	return nil
}

// Select serializes cooperating writers and compares the expected old version.
// The previous release must match its originally recorded manifest on rollback,
// even if a different binary set has since been signed with the same label.
func Select(store, expected, next, arch string, pub ed25519.PublicKey, rollback bool) error {
	if !target(next, arch) || len(pub) != ed25519.PublicKeySize {
		return errSelection
	}
	root, err := openDir(store)
	if err != nil {
		return errSelection
	}
	defer root.Close()
	fd := int(root.Fd())
	if !privateDir(root) || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errSelection
	}
	key := fingerprint(pub)
	s := selection{Arch: arch, KeyID: key}
	if expected == "none" {
		if rollback {
			return errSelection
		}
		if _, err := os.Lstat(filepath.Join(store, stateName)); !os.IsNotExist(err) {
			return errSelection
		}
	} else {
		s, err = readSelection(root, arch, key)
		if err != nil || s.Current.Version != expected {
			return errSelection
		}
	}
	candidate := revision{Version: next}
	if rollback {
		if s.Previous == nil || s.Previous.Version != next {
			return errSelection
		}
	} else if number(next) <= s.Highest {
		return errSelection
	}
	if err := verify(filepath.Join(store, next), next, arch, pub, &candidate.Manifest); err != nil {
		return err
	}
	if rollback {
		if candidate != *s.Previous {
			return errSelection
		}
		s.Previous = nil
	} else {
		if expected != "none" {
			prev := s.Current
			if err := verifyRevision(store, prev, arch, pub); err != nil {
				return errSelection
			}
			s.Previous = &prev
		}
		s.Highest = number(next)
	}
	s.Current = candidate
	raw, _ := json.Marshal(s)
	f, err := os.CreateTemp(store, ".567bot-select-")
	if err != nil {
		return errOutput
	}
	if _, err = f.Write(raw); err != nil || f.Chmod(0644) != nil || f.Sync() != nil {
		f.Close()
		return errOutput
	}
	if f.Close() != nil {
		return errOutput
	}
	flags := uint(0)
	if expected == "none" {
		flags = unix.RENAME_NOREPLACE
	}
	if unix.Renameat2(fd, filepath.Base(f.Name()), fd, stateName, flags) != nil || root.Sync() != nil {
		return errOutput
	}
	return nil
}
