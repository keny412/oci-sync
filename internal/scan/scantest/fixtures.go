// SPDX-License-Identifier: Apache-2.0

// Package scantest builds images and vulnerability databases for tests, from
// nothing: no network, no real images.
package scantest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"go.etcd.io/bbolt"

	javadb "github.com/aquasecurity/trivy-java-db/pkg/db"
	javatypes "github.com/aquasecurity/trivy-java-db/pkg/types"
)

// Files maps paths to contents.
type Files map[string]string

// Alpine is an Alpine 3.18 base with openssl and two binary packages from it.
func Alpine() Files {
	return Files{
		"etc/os-release":     "ID=alpine\nVERSION_ID=3.18.4\nPRETTY_NAME=\"Alpine Linux v3.18\"\n",
		"etc/alpine-release": "3.18.4\n",
		"lib/apk/db/installed": "P:libcrypto3\nV:3.1.0-r0\nA:x86_64\no:openssl\nL:Apache-2.0\n\n" +
			"P:libssl3\nV:3.1.0-r0\nA:x86_64\no:openssl\nL:Apache-2.0\n\nP:musl\nV:1.2.4-r0\nA:x86_64\no:musl\nL:MIT\n\n",
	}
}

// Node adds an installed npm package.
func Node(f Files, name, version string) Files {
	f["usr/lib/node_modules/"+name+"/package.json"] = fmt.Sprintf(`{"name":%q,"version":%q}`, name, version)
	return f
}

// POM is a project with one dependency.
func POM(group, artifact, version, dep string) string {
	s := fmt.Sprintf(`<project><modelVersion>4.0.0</modelVersion><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version>`, group, artifact, version)
	if dep != "" {
		s += fmt.Sprintf(`<dependencies><dependency><groupId>org.dep</groupId><artifactId>%s</artifactId><version>1.0</version></dependency></dependencies>`, dep)
	}
	return s + `</project>`
}

// Jar is an archive with Maven metadata, and a dependency it does not contain.
func Jar(group, artifact, version, dep string) string {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	base := "META-INF/maven/" + group + "/" + artifact + "/"
	for _, f := range [][2]string{{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"},
		{base + "pom.properties", fmt.Sprintf("groupId=%s\nartifactId=%s\nversion=%s\n", group, artifact, version)},
		{base + "pom.xml", POM(group, artifact, version, dep)}} {
		w, _ := z.Create(f[0])
		_, _ = io.WriteString(w, f[1])
	}
	_ = z.Close()
	return b.String()
}

// Image builds a one-layer image.
func Image(t testing.TB, files Files) v1.Image {
	t.Helper()
	return ImageFrom(t, empty.Image, files)
}

// ImageFrom adds a layer to base.
func ImageFrom(t testing.TB, base v1.Image, files Files) v1.Image {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for name, body := range files {
		mode := int64(0o644)
		if len(body) > 4 && body[:4] == "\x7fELF" {
			mode = 0o755
		}
		_ = w.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = io.WriteString(w, body)
	}
	_ = w.Close()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b.Bytes())), nil })
	must(t, err)
	img, err := mutate.AppendLayers(base, l)
	must(t, err)
	cfg, err := img.ConfigFile()
	must(t, err)
	cfg = cfg.DeepCopy()
	cfg.OS, cfg.Architecture, cfg.Created = "linux", "amd64", v1.Time{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	img, err = mutate.ConfigFile(img, cfg)
	must(t, err)
	return img
}

// Layout writes an image as an OCI layout and returns its directory.
func Layout(t testing.TB, img v1.Image) string {
	t.Helper()
	dir := t.TempDir()
	_, err := layout.Write(dir, mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: img}))
	must(t, err)
	return dir
}

// Advisory is one entry of both databases.
// A severity such as "nvd:HIGH" is one that Trivy copied from NVD.
type Advisory struct{ ID, Ecosystem, Package, Fixed, Severity string }

// Adv is shorthand for an Advisory.
func Adv(id, eco, pkg, fixed, severity string) Advisory {
	return Advisory{ID: id, Ecosystem: eco, Package: pkg, Fixed: fixed, Severity: severity}
}

// TrivyDB writes a Trivy database. Ecosystem is a bucket, such as "alpine 3.18"
// or "npm::GitHub Security Advisory npm".
func TrivyDB(t testing.TB, updated time.Time, list ...Advisory) string {
	t.Helper()
	dir := t.TempDir()
	WriteTrivyDB(t, dir, updated, list...)
	return dir
}

func WriteTrivyDB(t testing.TB, dir string, updated time.Time, list ...Advisory) {
	t.Helper()
	db, err := bbolt.Open(filepath.Join(dir, "trivy.db"), 0o644, nil)
	must(t, err)
	must(t, db.Update(func(tx *bbolt.Tx) error {
		ds, _ := tx.CreateBucketIfNotExists([]byte("data-source"))
		vb, _ := tx.CreateBucketIfNotExists([]byte("vulnerability"))
		for _, a := range list {
			_ = ds.Put([]byte(a.Ecosystem), []byte(`{"ID":"test","Name":"Test"}`))
			eco, _ := tx.CreateBucketIfNotExists([]byte(a.Ecosystem))
			pkg, _ := eco.CreateBucketIfNotExists([]byte(a.Package))
			v := map[string]any{"FixedVersion": a.Fixed}
			if bytes.Contains([]byte(a.Ecosystem), []byte("::")) {
				v = map[string]any{"VulnerableVersions": []string{"<" + a.Fixed}, "PatchedVersions": []string{a.Fixed}}
			}
			raw, _ := json.Marshal(v)
			_ = pkg.Put([]byte(a.ID), raw)
			rating, vendor := a.Severity, "test"
			if v, ok := strings.CutPrefix(rating, "nvd:"); ok {
				rating, vendor = v, "nvd"
			}
			sev := map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}[rating]
			detail := map[string]any{"Title": "About " + a.ID}
			if sev > 0 {
				detail["VendorSeverity"] = map[string]int{vendor: sev}
			}
			raw, _ = json.Marshal(detail)
			_ = vb.Put([]byte(a.ID), raw)
		}
		return nil
	}))
	must(t, db.Close())
	meta, _ := json.Marshal(map[string]any{"Version": 2, "UpdatedAt": updated, "NextUpdate": updated.Add(24 * time.Hour)})
	must(t, os.WriteFile(filepath.Join(dir, "metadata.json"), meta, 0o644))
}

// JavaDB writes a Java database that knows one archive by its SHA-1.
func JavaDB(t testing.TB, updated time.Time, group, artifact, version, jar string) string {
	t.Helper()
	dir := t.TempDir()
	d := filepath.Join(dir, "java-db")
	must(t, os.MkdirAll(d, 0o755))
	db, err := javadb.New(d)
	must(t, err)
	must(t, db.Init())
	sum := sha1.Sum([]byte(jar))
	must(t, db.InsertIndexes([]javatypes.Index{{GroupID: group, ArtifactID: artifact, Version: version, SHA1: sum[:], ArchiveType: javatypes.JarType}}))
	must(t, db.Close())
	meta := javadb.NewMetadata(d)
	must(t, meta.Update(javadb.Metadata{Version: javadb.SchemaVersion, UpdatedAt: updated, NextUpdate: updated.Add(72 * time.Hour)}))
	return dir
}

// OSVRecord is an advisory as OSV publishes it.
func OSVRecord(id, eco, pkg, fixed, extra string) string {
	return fmt.Sprintf(`{"schema_version":"1.6.0","id":%q,"modified":"2026-01-01T00:00:00Z","summary":"About %s"%s,"affected":[{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
		id, id, extra, eco, pkg, fixed)
}

// Zip packs records the way OSV does.
func Zip(records ...string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, r := range records {
		w, _ := z.Create(fmt.Sprintf("%d.json", i))
		_, _ = io.WriteString(w, r)
	}
	_ = z.Close()
	return b.Bytes()
}

// OSVDB writes an offline database from ecosystem to records.
func OSVDB(t testing.TB, dbs map[string][]string) string {
	t.Helper()
	dir := t.TempDir()
	for eco, records := range dbs {
		d := filepath.Join(dir, "osv-scalibr", eco)
		must(t, os.MkdirAll(d, 0o755))
		must(t, os.WriteFile(filepath.Join(d, "all.zip"), Zip(records...), 0o644))
	}
	return dir
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
