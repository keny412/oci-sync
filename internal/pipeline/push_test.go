// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"ocisync/internal/scan/scantest"
)

func TestSuffixes(t *testing.T) {
	for in, want := range map[string]string{
		"linux/amd64 linux/arm64":                 "amd64 arm64",
		"linux/arm/v6 linux/arm/v7":               "arm-v6 arm-v7",
		"linux/arm64/v8 linux/amd64":              "arm64 amd64",
		"linux/amd64 windows/amd64":               "linux-amd64 windows-amd64",
		"linux/arm/v7 linux/arm64/v8 linux/amd64": "arm arm64 amd64",
	} {
		if got := strings.Join(suffixes(strings.Fields(in)), " "); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	// Two platforms never share a tag.
	for range 5000 {
		var p []string
		for range 1 + rand.IntN(6) {
			s := []string{"linux", "windows"}[rand.IntN(2)] + "/" + []string{"amd64", "arm", "arm64"}[rand.IntN(3)] + []string{"", "/v7", "/v8"}[rand.IntN(3)]
			if !slices.Contains(p, s) {
				p = append(p, s)
			}
		}
		out := suffixes(p)
		if len(out) != len(p) || len(slices.Compact(slices.Sorted(slices.Values(out)))) != len(p) {
			t.Fatalf("%v: %v", p, out)
		}
	}
}

func TestNewest(t *testing.T) {
	tags := []string{"1.0.0", "1.10.0", "1.9.0", "2.0.0", "1.11.0-rc.1", "latest", "v1.12.0", "1.2", "1.10.0_a"}
	for k, want := range map[string]string{"^1.0": "v1.12.0", "~1.9": "1.9.0", "2": "2.0.0", "9": "", "": "", "junk(": "", ">=1.11.0-0 <1.12": "1.11.0-rc.1", "1.0.0": "1.0.0"} {
		if got := newest(k, tags, false); got != want {
			t.Errorf("%q: %q, want %q", k, got, want)
		}
	}
	if got := newest("^1.0", []string{"1.0.0_build.2"}, true); got != "1.0.0+build.2" {
		t.Error(got)
	}
	if chartTag("1.0.0+a+b") != "1.0.0_a_b" {
		t.Error("tag")
	}
}

func TestRepackage(t *testing.T) {
	files := map[string]string{"app/Chart.yaml": "x", "app/a.txt": "\x00\xff\r\n", "app/charts/dep-1.0.0.tgz": "stale"}
	in := scantest.Tar(t, files)
	out, err := repackage(in, "app", map[string][]byte{"charts/dep-1.0.0.tgz": []byte("fresh"), "charts/b-1.0.0.tgz": []byte("b")})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	z, _ := gzip.NewReader(bytes.NewReader(out))
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err != nil {
			break
		}
		if _, dup := got[h.Name]; dup {
			t.Errorf("%s is there twice", h.Name)
		}
		b, _ := io.ReadAll(r)
		got[h.Name] = string(b)
	}
	files["app/charts/dep-1.0.0.tgz"], files["app/charts/b-1.0.0.tgz"] = "fresh", "b"
	if len(got) != len(files) {
		t.Errorf("%v", got)
	}
	for n, b := range files {
		if got[n] != b {
			t.Errorf("%s: %q", n, got[n])
		}
	}
	for name, h := range map[string]tar.Header{"escape": {Name: "../x", Typeflag: tar.TypeReg}, "absolute": {Name: "/x", Typeflag: tar.TypeReg}, "link": {Name: "app/x", Typeflag: tar.TypeSymlink, Linkname: "/etc"}, "device": {Name: "app/x", Typeflag: tar.TypeChar}} {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		tw := tar.NewWriter(zw)
		_ = tw.WriteHeader(&h)
		_ = tw.Close()
		_ = zw.Close()
		if _, err := repackage(b.Bytes(), "app", nil); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, b := range map[string][]byte{"garbage": []byte("x"), "cut short": in[:len(in)/2], "empty": nil} {
		if _, err := repackage(b, "app", nil); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	var bomb bytes.Buffer
	zw := gzip.NewWriter(&bomb)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "app/big", Typeflag: tar.TypeReg, Size: maxUnpackChart + 1})
	_, _ = io.CopyN(tw, zeros{}, maxUnpackChart+1)
	_ = tw.Close()
	_ = zw.Close()
	if _, err := repackage(bomb.Bytes(), "app", nil); err == nil || !strings.Contains(err.Error(), "more than allowed") {
		t.Errorf("a bomb was unpacked: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
