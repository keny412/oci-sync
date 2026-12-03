// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOneBuilderPerDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockDir(dir); err == nil {
		t.Fatal("a second builder started")
	}
	if u, err := lockDir(t.TempDir()); err != nil {
		t.Errorf("another directory: %v", err)
	} else {
		u()
	}
	unlock()
	again, err := lockDir(dir)
	if err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
	again()
	closed := t.TempDir()
	if err := os.Chmod(closed, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	if _, err := lockDir(closed); err == nil && os.Getuid() != 0 {
		t.Error("a directory that is not writable")
	}
}
