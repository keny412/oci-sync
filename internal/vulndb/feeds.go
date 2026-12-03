// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	javadb "github.com/aquasecurity/trivy-java-db/pkg/db"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/opencontainers/go-digest"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"
	"go.etcd.io/bbolt"
	"google.golang.org/protobuf/encoding/protojson"
	_ "modernc.org/sqlite" // driver for the Java database

	"ocisync/internal/db/gen"
)

const maxUnpacked = 16 << 30

// fetchTrivy downloads one of Trivy's databases from an OCI registry. Only the
// exact media type is accepted: the namespace also publishes images, and was
// used to distribute malicious ones in March 2026.
func (m *Mirror) fetchTrivy(ctx context.Context, source, mediaType, dir string, check func(string) (time.Time, int64, error)) (*content, error) {
	r, err := ref.New(source)
	if err != nil {
		return nil, err
	}
	o := m.Options
	o.MaxBytes = maxBytes
	c, err := m.Egress.Client(o)
	if err != nil {
		return nil, err
	}
	defer func() { m.note(ctx, c.Hosts()) }()
	rc := newClient(r.Registry, "", "", c.Client)
	man, err := rc.ManifestGet(ctx, r)
	if err != nil {
		return nil, err
	}
	img, ok := man.(manifest.Imager)
	if !ok {
		return nil, errors.New("rejected: not a database artifact")
	}
	layers, err := img.GetLayers()
	if err != nil {
		return nil, err
	}
	if len(layers) != 1 || layers[0].MediaType != mediaType {
		return nil, errors.New("rejected: not a database artifact")
	}
	path := filepath.Join(dir, "db.tar.gz")
	if err := saveBlob(ctx, rc, r, layers[0], path); err != nil {
		return nil, err
	}
	out := filepath.Join(dir, "check")
	open := untar
	if mediaType == checksType {
		open = untarChecks
	}
	if err := open(path, out); err != nil {
		return nil, err
	}
	updated, n, err := check(out)
	if err != nil {
		return nil, fmt.Errorf("rejected: %w", err)
	}
	return &content{files: []file{{"db.tar.gz", path}}, updated: updated, records: n}, nil
}

const (
	checksType = "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip"
	maxChecks  = 64 << 20
)

// untarChecks unpacks a bundle of checks. It has directories, unlike databases.
func untarChecks(path, out string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return errors.New("rejected: not a gzip archive")
	}
	t := tar.NewReader(gz)
	left := int64(maxChecks)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		} else if err != nil {
			return errors.New("rejected: the archive is damaged")
		}
		name := filepath.Clean(strings.TrimPrefix(strings.TrimPrefix(h.Name, "./"), "/"))
		if h.Typeflag == tar.TypeDir || filepath.Base(name) == ".manifest" {
			continue
		}
		if h.Typeflag != tar.TypeReg || !filepath.IsLocal(name) {
			return errors.New("rejected: the archive holds something unexpected")
		}
		if err := os.MkdirAll(filepath.Join(out, filepath.Dir(name)), 0o700); err != nil {
			return err
		}
		w, err := os.OpenFile(filepath.Join(out, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return errors.New("rejected: the archive holds something twice")
		}
		n, err := io.Copy(w, io.LimitReader(t, left+1))
		if err = errors.Join(err, w.Close()); err != nil {
			return err
		}
		if left -= n; left < 0 {
			return errors.New("rejected: the archive is too large")
		}
	}
}

// checkChecks parses every check. A bundle carries no date of its own, so it is
// as new as it was when it arrived.
func (m *Mirror) checkChecks(dir string) (time.Time, int64, error) {
	var n int64
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".rego") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		mod, err := ast.ParseModule(filepath.Base(path), string(b))
		if err != nil || mod == nil {
			return errors.New("a check cannot be parsed")
		}
		n++
		return nil
	})
	return m.Now(), n, err
}

type meta struct {
	Version   int
	UpdatedAt time.Time
}

func readMeta(dir string, version int) (time.Time, error) {
	b, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return time.Time{}, errors.New("there is no metadata")
	}
	var m meta
	if err := json.Unmarshal(b, &m); err != nil || m.UpdatedAt.IsZero() {
		return time.Time{}, errors.New("the metadata is not readable")
	}
	if m.Version != version {
		return time.Time{}, fmt.Errorf("the schema version is %d, expected %d", m.Version, version)
	}
	return m.UpdatedAt, nil
}

const trivySchema = 2

func checkTrivyDB(dir string) (at time.Time, n int64, err error) {
	if at, err = readMeta(dir, trivySchema); err != nil {
		return at, 0, err
	}
	// bbolt panics on some damaged files.
	defer func() {
		if recover() != nil {
			err = errors.New("the database is damaged")
		}
	}()
	b, err := bbolt.Open(filepath.Join(dir, "trivy.db"), 0o600, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return at, 0, errors.New("the database does not open")
	}
	defer b.Close()
	err = b.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket([]byte("vulnerability"))
		if v == nil || tx.Bucket([]byte("data-source")) == nil {
			return errors.New("the database has no vulnerabilities")
		}
		c := v.Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			n++
		}
		return nil
	})
	return at, n, err
}

func checkJavaDB(dir string) (time.Time, int64, error) {
	at, err := readMeta(dir, javadb.SchemaVersion)
	if err != nil {
		return at, 0, err
	}
	d, err := javadb.New(dir)
	if err != nil {
		return at, 0, errors.New("the database does not open")
	}
	defer d.Close()
	// Any query proves the schema; the count is its size in pages.
	if _, err := d.SelectIndexBySha1(strings.Repeat("0", 40)); err != nil {
		return at, 0, errors.New("the database cannot be queried")
	}
	st, err := os.Stat(filepath.Join(dir, "trivy-java.db"))
	if err != nil {
		return at, 0, err
	}
	return at, max(st.Size()/4096, 1), nil
}

// untar accepts only plain files at the top level.
func untar(path, out string) error {
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return errors.New("rejected: not a gzip archive")
	}
	t := tar.NewReader(gz)
	left := int64(maxUnpacked)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		} else if err != nil {
			return errors.New("rejected: the archive is damaged")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || !plain.MatchString(name) {
			return errors.New("rejected: the archive holds something unexpected")
		}
		w, err := os.OpenFile(filepath.Join(out, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		n, err := io.Copy(w, io.LimitReader(t, left+1))
		if err = errors.Join(err, w.Close()); err != nil {
			return err
		}
		if left -= n; left < 0 {
			return errors.New("rejected: the archive is too large")
		}
	}
}

var plain = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,100}$`)

func (m *Mirror) fetchOSV(ctx context.Context, dir string) (*content, error) {
	c := &content{etags: map[string]string{}}
	old, err := m.Store.FeedByName(ctx, OSV)
	if err != nil {
		return nil, err
	}
	files, err := m.Store.FeedFiles(ctx, gen.FeedFilesParams{Feed: OSV, Version: old.Digest})
	if err != nil {
		return nil, err
	}
	known := map[string]string{}
	for _, f := range files {
		known[f.Name] = f.Etag
	}
	for _, eco := range m.Sources.Ecosystems {
		path, name := filepath.Join(dir, eco+".zip"), eco+".zip"
		from := m.Sources.OSV + "/" + url.PathEscape(eco) + "/all.zip"
		// The validated local copy stands in for a file that did not change. The
		// whole set is several gigabytes.
		local := filepath.Join(m.dirOf(OSV, old.Digest), "osv-scalibr", eco, "all.zip")
		etag := known[name]
		if _, err := os.Stat(local); err != nil {
			etag = ""
		}
		tag, err := m.downloadIf(ctx, from, path, etag)
		if errors.Is(err, errUnchanged) {
			err = os.Link(local, path)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", eco, err)
		}
		if tag != "" {
			c.etags[name] = tag
		}
		at, n, err := checkOSV(path)
		if err != nil {
			return nil, fmt.Errorf("rejected: %s: %w", eco, err)
		}
		// The feed is as fresh as its newest record. Quiet ecosystems are normal.
		if at.After(c.updated) {
			c.updated = at
		}
		c.records += n
		c.files = append(c.files, file{eco + ".zip", path})
	}
	return c, nil
}

// checkOSV parses every record with the scanner's own parser, which drops what
// it cannot read without saying so. One unreadable record rejects the file.
func checkOSV(path string) (newest time.Time, n int64, err error) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return newest, 0, errors.New("not a zip archive")
	}
	defer z.Close()
	for _, f := range z.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return newest, 0, fmt.Errorf("%s cannot be read", safe(f.Name))
		}
		b, err := io.ReadAll(io.LimitReader(r, 64<<20))
		r.Close()
		if err != nil {
			return newest, 0, fmt.Errorf("%s cannot be read", safe(f.Name))
		}
		var v osvschema.Vulnerability
		if err := protojson.Unmarshal(b, &v); err != nil || v.GetId() == "" {
			return newest, 0, fmt.Errorf("the scanner cannot parse %s", safe(f.Name))
		}
		if at := v.GetModified().AsTime(); at.After(newest) {
			newest = at
		}
		n++
	}
	if n == 0 {
		return newest, 0, errors.New("there are no records")
	}
	return newest, n, nil
}

func safe(s string) string {
	if plain.MatchString(s) {
		return s
	}
	return "a record"
}

type nvdFile struct {
	Timestamp       string `json:"timestamp"`
	Vulnerabilities []struct {
		CVE struct {
			ID      string `json:"id"`
			Metrics map[string][]struct {
				Type     string `json:"type"`
				CVSSData struct {
					BaseScore float32 `json:"baseScore"`
				} `json:"cvssData"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

var (
	cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	cweRE = regexp.MustCompile(`^CWE-[0-9]+$`)
)

func (m *Mirror) fetchNVD(ctx context.Context, dir string) (*content, error) {
	c := &content{}
	var cves, cwes []string
	var scores []float32
	for year := m.Sources.NVDFrom; year <= m.Now().Year(); year++ {
		name := fmt.Sprintf("nvdcve-2.0-%d.json.gz", year)
		path := filepath.Join(dir, name)
		if err := m.download(ctx, m.Sources.NVD+"/"+name, path); err != nil {
			return nil, fmt.Errorf("%d: %w", year, err)
		}
		var f nvdFile
		if err := readJSON(path, true, &f); err != nil {
			return nil, fmt.Errorf("rejected: %d: %w", year, err)
		}
		at, err := time.Parse("2006-01-02T15:04:05.999", strings.TrimSuffix(f.Timestamp, "Z"))
		if err != nil {
			return nil, fmt.Errorf("rejected: %d: there is no timestamp", year)
		}
		if at.After(c.updated) {
			c.updated = at
		}
		for _, v := range f.Vulnerabilities {
			if !cveRE.MatchString(v.CVE.ID) {
				continue
			}
			score := float32(-1)
			for _, kind := range []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"} {
				for _, x := range v.CVE.Metrics[kind] {
					if x.CVSSData.BaseScore >= 0 && x.CVSSData.BaseScore <= 10 {
						score = max(score, x.CVSSData.BaseScore)
					}
				}
				if score >= 0 {
					break
				}
			}
			var weak []string
			for _, w := range v.CVE.Weaknesses {
				for _, d := range w.Description {
					if cweRE.MatchString(d.Value) && !slices.Contains(weak, d.Value) {
						weak = append(weak, d.Value)
					}
				}
			}
			cves, scores, cwes = append(cves, v.CVE.ID), append(scores, score), append(cwes, strings.Join(weak, ","))
		}
		c.files = append(c.files, file{name, path})
	}
	c.records = int64(len(cves))
	c.load = func(ctx context.Context, q *gen.Queries) error {
		if err := q.ClearNVD(ctx); err != nil {
			return err
		}
		return chunks(len(cves), func(a, b int) error {
			return q.PutNVD(ctx, gen.PutNVDParams{Cves: cves[a:b], Scores: scores[a:b], Cwes: cwes[a:b]})
		})
	}
	return c, nil
}

func chunks(n int, fn func(a, b int) error) error {
	const size = 5000
	for a := 0; a < n; a += size {
		if err := fn(a, min(a+size, n)); err != nil {
			return err
		}
	}
	return nil
}

func readJSON(path string, zipped bool, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = bufio.NewReader(f)
	if zipped {
		if r, err = gzip.NewReader(r); err != nil {
			return errors.New("not a gzip file")
		}
	}
	if err := json.NewDecoder(io.LimitReader(r, 4<<30)).Decode(v); err != nil {
		return errors.New("not readable JSON")
	}
	return nil
}

func (m *Mirror) fetchKEV(ctx context.Context, dir string) (*content, error) {
	path := filepath.Join(dir, "kev.json")
	if err := m.download(ctx, m.Sources.KEV, path); err != nil {
		return nil, err
	}
	var f struct {
		DateReleased    time.Time `json:"dateReleased"`
		Count           int       `json:"count"`
		Vulnerabilities []struct {
			ID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := readJSON(path, false, &f); err != nil {
		return nil, fmt.Errorf("rejected: %w", err)
	}
	if f.DateReleased.IsZero() || f.Count != len(f.Vulnerabilities) {
		return nil, errors.New("rejected: the catalog does not match its own count")
	}
	var cves []string
	for _, v := range f.Vulnerabilities {
		if cveRE.MatchString(v.ID) {
			cves = append(cves, v.ID)
		}
	}
	return &content{files: []file{{"kev.json", path}}, updated: f.DateReleased, records: int64(len(cves)),
		load: func(ctx context.Context, q *gen.Queries) error {
			if err := q.ClearKEV(ctx); err != nil {
				return err
			}
			return q.PutKEV(ctx, cves)
		}}, nil
}

func (m *Mirror) fetchEPSS(ctx context.Context, dir string) (*content, error) {
	path := filepath.Join(dir, "epss.csv.gz")
	if err := m.download(ctx, m.Sources.EPSS, path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, errors.New("rejected: not a gzip file")
	}
	r := bufio.NewReader(gz)
	head, err := r.ReadString('\n') // #model_version:v2026.01.01,score_date:2026-11-28T00:00:00+0000
	_, date, ok := strings.Cut(strings.TrimSpace(head), "score_date:")
	if err != nil || !ok {
		return nil, errors.New("rejected: there is no score date")
	}
	at, err := time.Parse("2006-01-02T15:04:05-0700", date)
	if err != nil {
		if at, err = time.Parse(time.RFC3339, date); err != nil {
			return nil, errors.New("rejected: the score date is not readable")
		}
	}
	rows := csv.NewReader(r)
	if h, err := rows.Read(); err != nil || len(h) < 2 || h[0] != "cve" || h[1] != "epss" {
		return nil, errors.New("rejected: unexpected columns")
	}
	var cves []string
	var scores []float32
	seen := map[string]bool{}
	for {
		row, err := rows.Read()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, errors.New("rejected: the file is damaged")
		}
		s, err := strconv.ParseFloat(row[1], 32)
		if err != nil || !(s >= 0 && s <= 1) || !cveRE.MatchString(row[0]) || seen[row[0]] {
			return nil, errors.New("rejected: a score is not valid")
		}
		seen[row[0]] = true
		cves, scores = append(cves, row[0]), append(scores, float32(s))
	}
	return &content{files: []file{{"epss.csv.gz", path}}, updated: at, records: int64(len(cves)),
		load: func(ctx context.Context, q *gen.Queries) error {
			if err := q.ClearEPSS(ctx); err != nil {
				return err
			}
			return chunks(len(cves), func(a, b int) error {
				return q.PutEPSS(ctx, gen.PutEPSSParams{Cves: cves[a:b], Scores: scores[a:b]})
			})
		}}, nil
}

// unpack lays a feed's files out the way its scanner expects.
func unpack(feed string, files []file, out string) error {
	switch feed {
	case TrivyDB, JavaDB:
		if len(files) != 1 {
			return errors.New("unexpected files")
		}
		if feed == JavaDB {
			out = filepath.Join(out, "java-db")
		}
		return untar(files[0].path, out)
	case Checks:
		if len(files) != 1 {
			return errors.New("unexpected files")
		}
		return untarChecks(files[0].path, out)
	case OSV:
		for _, f := range files {
			d := filepath.Join(out, "osv-scalibr", strings.TrimSuffix(f.name, ".zip"))
			if err := os.MkdirAll(d, 0o700); err != nil {
				return err
			}
			if err := os.Rename(f.path, filepath.Join(d, "all.zip")); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.New("not a scanner database")
}

func sumFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	d, err := digest.FromReader(f)
	return d.String(), err
}
