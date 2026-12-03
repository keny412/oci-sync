// SPDX-License-Identifier: Apache-2.0

// Package vulndb mirrors vulnerability data. The mirror job fetches each feed,
// proves it is usable, and stores it in the internal registry. Scanners read
// only from there, and only the exact version that was validated.
package vulndb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/regclient/regclient/types/ref"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/registry"
	"ocisync/internal/scan"
)

// Feed names.
const (
	TrivyDB = "trivy-db"
	JavaDB  = "trivy-java-db"
	OSV     = "osv"
	NVD     = "nvd"
	KEV     = "kev"
	EPSS    = "epss"
	Checks  = "trivy-checks" // for charts; optional
)

// Sources says where feeds come from. Trivy's are OCI references.
type Sources struct {
	TrivyDB, JavaDB string
	Checks          string
	OSV             string // base URL; <base>/<ecosystem>/all.zip
	Ecosystems      []string
	NVD             string // base URL; <base>/nvdcve-2.0-<year>.json.gz
	NVDFrom         int
	KEV, EPSS       string
}

// Defaults are the public sources.
func Defaults() Sources {
	return Sources{
		TrivyDB: "docker.io/aquasec/trivy-db:2", JavaDB: "docker.io/aquasec/trivy-java-db:1",
		Checks: "docker.io/aquasec/trivy-checks:2",
		OSV:    "https://osv-vulnerabilities.storage.googleapis.com",
		Ecosystems: []string{"npm", "PyPI", "Maven", "Go", "crates.io", "RubyGems", "NuGet", "Packagist", "Pub", "Hex", "CRAN",
			"Alpine", "Debian", "Ubuntu", "Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE", "Wolfi", "Chainguard"},
		NVD: "https://nvd.nist.gov/feeds/json/cve/2.0", NVDFrom: 2002,
		KEV:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EPSS: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
	}
}

// maxBytes bounds one feed's download.
const maxBytes = 8 << 30

// Mirror runs on the builder.
type Mirror struct {
	Store    *db.Store
	Egress   *egress.Factory
	Options  egress.Options // how to reach upstream
	Sources  Sources
	Internal *Internal
	Dir      string // local copies
	Now      func() time.Time
	Backoff  time.Duration // before the first retry of a download

	mu sync.Mutex // one materialization at a time

	seenMu sync.Mutex
	seen   map[string]map[string]bool // feed to the hosts it was fetched from
}

// file is one file of a feed, on disk.
type file struct{ name, path string }

// content is a fetched and validated feed.
type content struct {
	files   []file
	updated time.Time
	records int64
	etags   map[string]string // per file, what the source called this version
	// load puts enrichment data into the database. Nil for scanner databases.
	load func(context.Context, *gen.Queries) error
}

// Run mirrors every enabled feed. One feed's failure does not stop the others:
// it keeps its last version until that becomes too old.
func (m *Mirror) Run(ctx context.Context) error {
	feeds, err := m.Store.ListFeeds(ctx)
	if err != nil {
		return err
	}
	for _, f := range feeds {
		if !f.Enabled {
			continue
		}
		if err := m.mirror(ctx, f); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.ErrorContext(ctx, "feed not updated", "feed", f.Name, "error", registry.Reason(err))
			if err := m.Store.FeedFailed(ctx, gen.FeedFailedParams{Name: f.Name, Message: registry.Reason(err)}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Mirror) mirror(ctx context.Context, f gen.VulnFeed) error {
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.Dir, "fetch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	c, err := m.fetch(context.WithValue(ctx, feedKey{}, f.Name), f.Name, tmp)
	if err != nil {
		return err
	}
	now := m.Now()
	if f.Name == Checks {
		// It has no date of its own, so the same bundle keeps its first one.
		sum, err := sumFile(c.files[0].path)
		if err != nil {
			return err
		}
		c.etags = map[string]string{c.files[0].name: sum}
		old, err := m.Store.FeedFiles(ctx, gen.FeedFilesParams{Feed: f.Name, Version: f.Digest})
		if err != nil {
			return err
		}
		if len(old) == 1 && old[0].Etag == sum && f.UpdatedAt != nil {
			c.updated = *f.UpdatedAt
		}
	}
	switch {
	case c.updated.After(now.Add(time.Hour)):
		return errors.New("rejected: the data is dated in the future")
	case f.UpdatedAt != nil && c.updated.Before(*f.UpdatedAt):
		return errors.New("rejected: the data is older than what is already mirrored")
	case c.records == 0:
		return errors.New("rejected: there are no records")
	case c.records < f.Records/2:
		return fmt.Errorf("rejected: only %d records, down from %d", c.records, f.Records)
	}
	// Staged first, so "latest" never names something half pushed.
	digest, err := m.Internal.Push(ctx, f.Name, c)
	if err != nil {
		return fmt.Errorf("internal registry: %w", err)
	}
	return m.Store.InTx(ctx, func(q *gen.Queries) error {
		if c.load != nil {
			if err := c.load(ctx, q); err != nil {
				return err
			}
		}
		for name, tag := range c.etags {
			if err := q.SetFeedFile(ctx, gen.SetFeedFileParams{Feed: f.Name, Name: name, Etag: tag, Version: digest}); err != nil {
				return err
			}
		}
		return q.FeedFetched(ctx, gen.FeedFetchedParams{Name: f.Name, Digest: digest, UpdatedAt: &c.updated, Records: c.records})
	})
}

func (m *Mirror) fetch(ctx context.Context, feed, dir string) (*content, error) {
	switch feed {
	case TrivyDB:
		return m.fetchTrivy(ctx, m.Sources.TrivyDB, "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip", dir, checkTrivyDB)
	case JavaDB:
		return m.fetchTrivy(ctx, m.Sources.JavaDB, "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip", dir, checkJavaDB)
	case Checks:
		return m.fetchTrivy(ctx, m.Sources.Checks, "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip", dir, m.checkChecks)
	case OSV:
		return m.fetchOSV(ctx, dir)
	case NVD:
		return m.fetchNVD(ctx, dir)
	case KEV:
		return m.fetchKEV(ctx, dir)
	case EPSS:
		return m.fetchEPSS(ctx, dir)
	}
	return nil, errors.New("unknown feed")
}

type feedKey struct{}

// note remembers which hosts a feed came from.
func (m *Mirror) note(ctx context.Context, hosts []string) {
	feed, _ := ctx.Value(feedKey{}).(string)
	m.seenMu.Lock()
	defer m.seenMu.Unlock()
	if m.seen == nil {
		m.seen = map[string]map[string]bool{}
	}
	if m.seen[feed] == nil {
		m.seen[feed] = map[string]bool{}
	}
	for _, h := range hosts {
		m.seen[feed][h] = true
	}
}

// Seen lists the hosts every feed came from since the start.
func (m *Mirror) Seen() map[string][]string {
	m.seenMu.Lock()
	defer m.seenMu.Unlock()
	out := map[string][]string{}
	for f, hosts := range m.seen {
		for h := range hosts {
			out[f] = append(out[f], h)
		}
		slices.Sort(out[f])
	}
	return out
}

// Configured is the host each feed is configured to come from.
func (s Sources) Configured() map[string]string {
	out := map[string]string{}
	for name, u := range map[string]string{OSV: s.OSV, NVD: s.NVD, KEV: s.KEV, EPSS: s.EPSS} {
		if p, err := url.Parse(u); err == nil && p.Host != "" {
			out[name] = p.Host
		}
	}
	for name, r := range map[string]string{TrivyDB: s.TrivyDB, JavaDB: s.JavaDB, Checks: s.Checks} {
		if p, err := ref.New(r); err == nil && p.Registry != "" {
			out[name] = p.Registry
			if p.Registry == "docker.io" {
				out[name] = "registry-1.docker.io"
			}
		}
	}
	return out
}

const attempts = 4

// download saves one URL, or the reason it could not. Feeds are many large
// files, so a dropped connection is expected and tried again.
func (m *Mirror) download(ctx context.Context, url, path string) error {
	_, err := m.downloadIf(ctx, url, path, "")
	return err
}

// errUnchanged means the source still has the version named by the etag.
var errUnchanged = errors.New("unchanged")

// downloadIf skips the download when etag is still current, and returns the new
// etag.
func (m *Mirror) downloadIf(ctx context.Context, url, path, etag string) (string, error) {
	o := m.Options
	o.MaxBytes = maxBytes
	var err error
	var tag string
	for i := range attempts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(m.Backoff << (i - 1)):
			}
		}
		var again bool
		if tag, again, err = m.try(ctx, o, url, path, etag); err == nil || !again {
			return tag, err
		}
	}
	return "", err
}

func (m *Mirror) try(ctx context.Context, o egress.Options, url, path, etag string) (tag string, again bool, err error) {
	c, err := m.Egress.Client(o)
	if err != nil {
		return "", false, err
	}
	defer func() { m.note(ctx, c.Hosts()); c.CloseIdleConnections() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("User-Agent", "oci-sync")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.Do(req)
	if err != nil {
		for _, final := range []error{egress.ErrBlocked, egress.ErrNotHTTPS, egress.ErrNoProxy} {
			if errors.Is(err, final) {
				return "", false, err
			}
		}
		return "", true, err
	}
	defer resp.Body.Close()
	if etag != "" && resp.StatusCode == http.StatusNotModified {
		return etag, false, errUnchanged
	}
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("the source answered %d", resp.StatusCode)
	}
	f, err := os.Create(path)
	if err != nil {
		return "", false, err
	}
	n, err := io.Copy(f, resp.Body)
	if closeErr := f.Close(); closeErr != nil {
		return "", false, closeErr
	}
	if err != nil || resp.ContentLength >= 0 && n != resp.ContentLength {
		return "", !errors.Is(err, egress.ErrTooLarge), errors.New("the download was cut short")
	}
	return resp.Header.Get("ETag"), false, nil
}

// Snapshot is the databases one scan uses.
type Snapshot struct {
	TrivyDir, JavaDir, OSVDir string
	// ChecksDir is empty when charts are checked with the scanner's own checks.
	ChecksDir, ChecksVersion string
	Digests                  map[string]string // feed to version
	Reasons                  []string          // why a scan with it is incomplete
	Rating                   scan.Rating
}

// Rating is the platform's choice of what decides a severity.
func (m *Mirror) Rating(ctx context.Context) (scan.Rating, error) {
	p, err := m.Store.PlatformSettings(ctx)
	return scan.Rating{IgnoreCopied: p.IgnoreCopiedScores, UnratedMedium: p.UnratedMedium}, err
}

// Snapshot makes the current versions available locally. A source that is
// enabled but missing or stale makes every scan incomplete.
func (m *Mirror) Snapshot(ctx context.Context) (*Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	feeds, err := m.Store.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	// A new scanner version makes stored scans as outdated as a new database does.
	rating, err := m.Rating(ctx)
	if err != nil {
		return nil, err
	}
	s := &Snapshot{Digests: map[string]string{"engine": scan.Engine(), "rating": rating.String()}, Rating: rating}
	keep := []string{}
	enabled := map[string]bool{}
	for _, f := range feeds {
		enabled[f.Name] = f.Enabled
	}
	if !enabled[TrivyDB] && !enabled[OSV] {
		s.Reasons = append(s.Reasons, "no vulnerability source is enabled")
	}
	for _, f := range feeds {
		if !f.Enabled {
			continue
		}
		if f.Name == Checks {
			// They judge charts only, and never decide whether one is pushed. A
			// version in the digests would make every image scan outdated.
			if f.Digest != "" {
				if s.ChecksDir, err = m.materialize(ctx, f.Name, f.Digest); err != nil {
					return nil, fmt.Errorf("the %s bundle: %w", f.Name, err)
				}
				s.ChecksVersion = f.Digest
				keep = append(keep, filepath.Base(s.ChecksDir))
			}
			continue
		}
		if f.Digest != "" {
			s.Digests[f.Name] = f.Digest
		}
		if f.Name != TrivyDB && f.Name != JavaDB && f.Name != OSV {
			continue // enrichment never decides completeness
		}
		// The Java database is only Trivy's.
		if f.Name == JavaDB && !enabled[TrivyDB] {
			continue
		}
		switch {
		case f.Digest == "" || f.UpdatedAt == nil:
			s.Reasons = append(s.Reasons, "the "+f.Name+" database was never fetched")
			continue
		case m.Now().Sub(*f.UpdatedAt) > time.Duration(f.MaxAgeHours)*time.Hour:
			s.Reasons = append(s.Reasons, fmt.Sprintf("the %s database is older than %d hours", f.Name, f.MaxAgeHours))
		}
		dir, err := m.materialize(ctx, f.Name, f.Digest)
		if err != nil {
			return nil, fmt.Errorf("the %s database: %w", f.Name, err)
		}
		keep = append(keep, filepath.Base(dir))
		switch f.Name {
		case TrivyDB:
			s.TrivyDir = dir
		case JavaDB:
			s.JavaDir = dir
		case OSV:
			s.OSVDir = dir
		}
	}
	slices.Sort(s.Reasons)
	return s, m.prune(keep)
}

func (m *Mirror) dirOf(feed, digest string) string {
	return filepath.Join(m.Dir, "db-"+feed+"-"+strings.TrimPrefix(digest, "sha256:"))
}

// materialize unpacks one version once. The digest pins the content: whatever
// the registry's tags say now, only the validated version is used.
func (m *Mirror) materialize(ctx context.Context, feed, digest string) (string, error) {
	dir := m.dirOf(feed, digest)
	if _, err := os.Stat(dir); err == nil {
		return dir, nil
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(m.Dir, "pull-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	files, err := m.Internal.Pull(ctx, feed, digest, tmp)
	if err != nil {
		return "", err
	}
	out := filepath.Join(tmp, "out")
	if err := unpack(feed, files, out); err != nil {
		return "", err
	}
	return dir, os.Rename(out, dir)
}

// prune removes versions unused for a day. A running scan may still read them.
func (m *Mirror) prune(keep []string) error {
	list, err := os.ReadDir(m.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range list {
		path := filepath.Join(m.Dir, e.Name())
		if slices.Contains(keep, e.Name()) {
			now := time.Now()
			_ = os.Chtimes(path, now, now)
			continue
		}
		if i, err := e.Info(); err == nil && time.Since(i.ModTime()) > 24*time.Hour {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		}
	}
	return nil
}
