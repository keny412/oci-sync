// SPDX-License-Identifier: Apache-2.0

package scantest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io/fs"
	"sort"
	"strings"
	"testing"

	checks "github.com/aquasecurity/trivy-checks"
)

// Tar packs files as tar+gzip, in a fixed order.
func Tar(t testing.TB, files map[string]string) []byte {
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: n, Mode: 0o644, Size: int64(len(files[n]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(files[n]))
	}
	_ = tw.Close()
	_ = zw.Close()
	return out.Bytes()
}

// Checks is a bundle as Trivy publishes it: the Kubernetes checks and libraries.
func Checks(t testing.TB, extra map[string]string) []byte {
	files := map[string]string{".manifest": `{"revision":"test","roots":[""]}`}
	for _, f := range []fs.FS{checks.EmbeddedPolicyFileSystem, checks.EmbeddedLibraryFileSystem} {
		err := fs.WalkDir(f, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasPrefix(p, "checks/kubernetes/") && !strings.HasPrefix(p, "lib/") || !strings.HasSuffix(p, ".rego") || strings.HasSuffix(p, "_test.rego") {
				return err
			}
			b, err := fs.ReadFile(f, p)
			files["policies/"+p] = string(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for n, b := range extra {
		files[n] = b
	}
	return Tar(t, files)
}
