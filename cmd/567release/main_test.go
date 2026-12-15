//go:build linux

package main

import (
	"os"
	"testing"
)

func TestSeedHandling(t *testing.T) {
	args := []string{"pack", "absent", "unused", "0.1.0-dev.1", "amd64"}
	for _, n := range []int{0, 31, 32, 33} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		w.Close()
		err = run(args, r)
		r.Close()
		if err == nil || (n == 32) == (err == usage) {
			t.Fatal("seed input validation", n, err)
		}
	}
	f, err := os.CreateTemp(t.TempDir(), "sample")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteAt(make([]byte, 32), 0); err != nil {
		t.Fatal(err)
	}
	if err = f.Chmod(0644); err != nil {
		t.Fatal(err)
	}
	if run(args, f) != usage {
		t.Fatal("readable key file accepted")
	}
	if run([]string{"verify", "dir", "0.1.0-dev.1", "amd64", "invalid"}, nil) != usage {
		t.Fatal("invalid key")
	}
}
