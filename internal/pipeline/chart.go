// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient/types/mediatype"

	"ocisync/internal/db/gen"
	"ocisync/internal/registry"
	"ocisync/internal/scan"
	"ocisync/internal/target"
)

const (
	chartConfig  = "application/vnd.cncf.helm.config.v1+json"
	chartContent = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	chartProv    = "application/vnd.cncf.helm.chart.provenance.v1.prov"

	maxSubcharts   = 100
	maxUnpackChart = 256 << 20
)

// isChart reports whether a manifest is a Helm chart.
func isChart(raw []byte) bool {
	var m manifest
	return json.Unmarshal(raw, &m) == nil && m.Config.MediaType == chartConfig
}

// chartTag is how Helm writes a version as a tag.
func chartTag(version string) string { return strings.ReplaceAll(version, "+", "_") }

var archiveName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,200}$`)

// artifact is a chart as it was, or will be, in an OCI registry.
type artifact struct {
	raw   []byte
	kind  string
	blobs map[string][]byte
	tgz   []byte
}

// chart brings a Helm chart over as it is. It is checked, but misconfigurations
// never block, and nothing in it is used to find images.
func (p *Pipeline) chart(ctx context.Context, s source, r gen.Rule, item gen.SyncItem) (Outcome, error) {
	plan, err := p.plan(ctx, r, s.reg, item, nil)
	if err != nil {
		return Outcome{}, err
	}
	trusted, err := p.Store.EnabledTrustPolicies(ctx)
	if err != nil {
		return Outcome{}, err
	}
	policies, hash, err := inScope(trusted, s.reg, item.Repository)
	if err != nil {
		return Outcome{}, err
	}
	plan.trust = hash
	tag := item.Tag
	if s.res.Helm() {
		tag = chartTag(tag)
	}
	if ok, err := p.chartCurrent(ctx, plan, tag); err != nil {
		return Outcome{}, err
	} else if ok {
		return plan.done(false, ""), nil
	}

	a, subject, err := s.fetchChart(ctx, item)
	if err != nil {
		return Outcome{}, err
	}
	if plan.upstream, err = s.verify(ctx, policies, subject); err != nil {
		return Outcome{}, err
	}
	snap, err := p.Feeds.Snapshot(ctx)
	if err != nil {
		return Outcome{}, err
	}
	info, err := p.inspect(ctx, a.tgz, snap.ChecksDir)
	if err != nil {
		return Outcome{}, err
	}
	if name := filepath.Base(item.Repository); info.Name != name || chartTag(info.Version) != tag {
		return Outcome{}, refused{"failed", "the archive holds another chart or version than its name says"}
	}
	if len(info.Missing) > 0 {
		if a.tgz, err = s.vendor(ctx, r, trusted, a.tgz, info); err != nil {
			return Outcome{}, err
		}
		plan.repackaged, a.raw = true, nil
		if info, err = p.inspect(ctx, a.tgz, snap.ChecksDir); err != nil {
			return Outcome{}, err
		}
		if len(info.Missing) > 0 {
			return Outcome{}, refused{"failed", "a dependency of the chart has dependencies that it does not contain"}
		}
	}
	if a.raw == nil {
		if err := a.build(info); err != nil {
			return Outcome{}, err
		}
	}
	if err := plan.add(a.kind, a.raw, tag); err != nil {
		return Outcome{}, err
	}
	row, err := p.recordChart(ctx, s, item, plan, a, info, snap.ChecksVersion)
	if err != nil {
		return Outcome{}, err
	}
	plan.images = append(plan.images, row.ID)
	return p.publish(ctx, plan, func(ctx context.Context, repo *target.Repo) error {
		for dig, b := range a.blobs {
			if err := repo.Blob(ctx, ocispec.Descriptor{MediaType: "application/octet-stream", Digest: digest.Digest(dig), Size: int64(len(b))}, open(b)); err != nil {
				return err
			}
		}
		if err := s.finish(ctx, repo, plan); err != nil {
			return err
		}
		return p.attach(ctx, repo, plan, row, plan.entries[0].desc)
	})
}

// chartCurrent is current for a chart whose pushed digest is only on record.
func (p *Pipeline) chartCurrent(ctx context.Context, plan *plan, tag string) (bool, error) {
	rows, err := p.Store.PushedTags(ctx, gen.PushedTagsParams{Destination: plan.dest, RegistryID: plan.reg.ID, Repository: plan.item.Repository, SourceTag: plan.item.Tag})
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(rows, func(r gen.PushedTag) bool { return r.Tag == tag })
	if i < 0 {
		return false, nil
	}
	plan.entries = []entry{{ocispec.Descriptor{MediaType: rows[i].MediaType, Digest: digest.Digest(rows[i].Digest), Size: rows[i].Size}, nil, tag}}
	ok, err := p.current(ctx, plan)
	plan.repackaged = rows[i].Repackaged
	if !ok {
		plan.entries, plan.repackaged = nil, false
	}
	return ok, err
}

// fetchChart downloads a chart and proves it is the selected one.
func (s source) fetchChart(ctx context.Context, item gen.SyncItem) (artifact, ocispec.Descriptor, error) {
	subject := ocispec.Descriptor{Digest: digest.Digest(item.Digest)}
	if s.res.Helm() {
		if err := s.takePull(ctx); err != nil {
			return artifact{}, subject, err
		}
		b, err := s.res.Chart(ctx, s.repository, item.Tag)
		if err != nil {
			return artifact{}, subject, err
		}
		if digest.FromBytes(b).String() != item.Digest {
			return artifact{}, subject, refused{"failed", "the chart archive does not match the digest in the index"}
		}
		return artifact{tgz: b}, subject, nil
	}
	a, err := s.ociChart(ctx, item.Digest)
	subject.MediaType, subject.Size = a.kind, int64(len(a.raw))
	return a, subject, err
}

func (s source) ociChart(ctx context.Context, dig string) (artifact, error) {
	raw, kind, err := s.manifest(ctx, dig)
	if err != nil {
		return artifact{}, err
	}
	var m manifest
	if kind != mediatype.OCI1Manifest || json.Unmarshal(raw, &m) != nil || m.Config.MediaType != chartConfig {
		return artifact{}, refused{"failed", "this artifact is not a chart"}
	}
	a := artifact{raw: raw, kind: kind, blobs: map[string][]byte{}}
	for _, d := range append([]descriptor{m.Config}, m.Layers...) {
		b, err := s.blob(ctx, d.Digest, d.Size, registry.MaxChart)
		if err != nil {
			return artifact{}, err
		}
		a.blobs[d.Digest] = b
	}
	for _, l := range m.Layers {
		switch {
		case l.MediaType == chartContent && a.tgz == nil:
			a.tgz = a.blobs[l.Digest]
		case l.MediaType == chartProv:
		default:
			return artifact{}, refused{"failed", "the chart holds something unexpected"}
		}
	}
	if a.tgz == nil {
		return artifact{}, refused{"failed", "the chart has no content"}
	}
	return a, nil
}

// inspect reads and checks a chart in the scan child.
func (p *Pipeline) inspect(ctx context.Context, tgz []byte, checks string) (*scan.ChartInfo, error) {
	if err := os.MkdirAll(p.Runner.Work, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(p.Runner.Work, "chart-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "chart.tgz"), tgz, 0o600); err != nil {
		return nil, err
	}
	return p.Runner.Chart(ctx, scan.Chart{Dir: dir, Checks: checks})
}

// build makes the OCI form Helm itself would push. Nothing in it depends on
// when it was made.
func (a *artifact) build(info *scan.ChartInfo) error {
	config := ocispec.Descriptor{MediaType: chartConfig, Digest: digest.FromBytes(info.Metadata), Size: int64(len(info.Metadata))}
	layer := ocispec.Descriptor{MediaType: chartContent, Digest: digest.FromBytes(a.tgz), Size: int64(len(a.tgz))}
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: config, Layers: []ocispec.Descriptor{layer},
		Annotations: map[string]string{ocispec.AnnotationTitle: info.Name, ocispec.AnnotationVersion: info.Version}}
	m.SchemaVersion = 2
	if info.Description != "" {
		m.Annotations[ocispec.AnnotationDescription] = info.Description
	}
	raw, err := json.Marshal(m)
	a.raw, a.kind = raw, m.MediaType
	a.blobs = map[string][]byte{config.Digest.String(): info.Metadata, layer.Digest.String(): a.tgz}
	return err
}

// recordChart stores the chart and its findings, so they can be shown and the
// gate can look at them.
func (p *Pipeline) recordChart(ctx context.Context, s source, item gen.SyncItem, plan *plan, a artifact, info *scan.ChartInfo, checks string) (gen.Image, error) {
	row, err := p.Store.UpsertImage(ctx, gen.UpsertImageParams{RegistryID: s.reg.ID, Repository: s.repository, Digest: plan.entries[0].desc.Digest.String(), Platform: "chart", Size: int64(len(a.tgz))})
	if err != nil {
		return row, err
	}
	if info.Misconfigs == nil {
		info.Misconfigs = []scan.Misconfig{}
	}
	mis, err1 := json.Marshal(info.Misconfigs)
	feeds, err2 := json.Marshal(map[string]string{"trivy-checks": checks, "engine": scan.Engine(), "unchecked": info.Unchecked})
	n := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "kev": 0}
	for _, m := range info.Misconfigs {
		n[m.Severity.String()]++
	}
	counts, err3 := json.Marshal(n)
	if err := errors.Join(err1, err2, err3); err != nil {
		return row, err
	}
	err = p.Store.InTx(ctx, func(q *gen.Queries) error {
		if err := q.LinkItemImage(ctx, gen.LinkItemImageParams{RunID: item.RunID, Repository: item.Repository, Tag: item.Tag, ImageID: row.ID}); err != nil {
			return err
		}
		sc, err := q.CreateScan(ctx, gen.CreateScanParams{ImageID: row.ID, Feeds: feeds, Reasons: []string{}, Findings: []byte("[]"), Counts: counts})
		if err != nil {
			return err
		}
		if err := q.SaveMisconfigs(ctx, gen.SaveMisconfigsParams{ID: sc.ID, Misconfigs: mis}); err != nil {
			return err
		}
		row.ScanID = &sc.ID
		return q.SetLatestScan(ctx, gen.SetLatestScanParams{ID: row.ID, ScanID: &sc.ID})
	})
	return row, err
}

// vendor adds the missing subcharts to the archive. They come only from
// registries this project may use, and their signatures are checked as well.
func (s source) vendor(ctx context.Context, r gen.Rule, trusted []gen.TrustPolicy, tgz []byte, info *scan.ChartInfo) ([]byte, error) {
	if len(info.Missing) > maxSubcharts {
		return nil, refused{"failed", "the chart has too many dependencies"}
	}
	regs, err := s.p.Store.AllowedRegistries(ctx, r.ProjectID)
	if err != nil {
		return nil, err
	}
	extra := map[string][]byte{}
	for _, d := range info.Missing {
		if d.Nested {
			return nil, refused{"failed", "a dependency of the chart has dependencies that it does not contain"}
		}
		if !archiveName.MatchString(d.Name) {
			return nil, refused{"failed", "a dependency of the chart has an unusable name"}
		}
		b, version, err := s.subchart(ctx, regs, trusted, d)
		if err != nil {
			return nil, err
		}
		name := "charts/" + d.Name + "-" + version + ".tgz"
		if !archiveName.MatchString(filepath.Base(name)) {
			return nil, refused{"failed", "a dependency of the chart has an unusable version"}
		}
		extra[name] = b
	}
	return repackage(tgz, info.Name, extra)
}

// subchart fetches one dependency.
func (s source) subchart(ctx context.Context, regs []gen.Registry, trusted []gen.TrustPolicy, d scan.Dependency) ([]byte, string, error) {
	from := strings.TrimSuffix(d.Repository, "/")
	for _, reg := range regs {
		conn, err := registry.Decode(reg.Connection)
		if err != nil {
			return nil, "", err
		}
		repository := d.Name
		switch {
		case reg.Type == registry.Helm && strings.TrimSuffix(conn.URL, "/") == from:
		case reg.Type == registry.OCI && strings.HasPrefix(from, "oci://"+conn.URL+"/"):
			repository = strings.TrimPrefix(from, "oci://"+conn.URL+"/") + "/" + d.Name
		default:
			continue
		}
		res, err := s.p.Conn.ResolveWith(ctx, reg, 0)
		if err != nil {
			return nil, "", err
		}
		sub := source{s.p, reg, res, repository}
		version := d.Locked
		if version == "" {
			tags, err := res.Tags(ctx, repository)
			if err != nil {
				return nil, "", err
			}
			if version = newest(d.Version, tags, reg.Type == registry.OCI); version == "" {
				return nil, "", refused{"failed", fmt.Sprintf("no version of the dependency %s satisfies %s", d.Name, d.Version)}
			}
		}
		tag := version
		if reg.Type == registry.OCI {
			tag = chartTag(version)
		}
		dig, err := res.Digest(ctx, repository, tag)
		if err != nil {
			return nil, "", err
		}
		a, subject, err := sub.fetchChart(ctx, gen.SyncItem{Repository: repository, Tag: tag, Digest: dig})
		if err != nil {
			return nil, "", err
		}
		policies, _, err := inScope(trusted, reg, repository)
		if err != nil {
			return nil, "", err
		}
		if _, err := sub.verify(ctx, policies, subject); err != nil {
			return nil, "", err
		}
		return a.tgz, version, nil
	}
	return nil, "", refused{"failed", fmt.Sprintf("the dependency %s comes from %.200q, which is not a registry this project may use", d.Name, d.Repository)}
}

// newest picks the highest version that satisfies a constraint.
func newest(constraint string, tags []string, oci bool) string {
	k, err := semver.NewConstraint(constraint)
	if err != nil {
		return ""
	}
	var best *semver.Version
	for _, t := range tags {
		if oci {
			t = strings.ReplaceAll(t, "_", "+")
		}
		v, err := semver.StrictNewVersion(strings.TrimPrefix(t, "v"))
		if err == nil && k.Check(v) && (best == nil || v.GreaterThan(best)) {
			best = v
		}
	}
	if best == nil {
		return ""
	}
	for _, t := range tags {
		if n := strings.TrimPrefix(t, "v"); n == best.String() || oci && strings.ReplaceAll(n, "_", "+") == best.String() {
			if oci {
				return strings.ReplaceAll(t, "_", "+")
			}
			return t
		}
	}
	return ""
}

// repackage copies every file of a chart unchanged and adds subcharts. The same
// input always gives the same archive.
func repackage(tgz []byte, name string, extra map[string][]byte) ([]byte, error) {
	bad := refused{"failed", "the chart archive is not readable"}
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, bad
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	put := func(name string, mode int64, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(b)), ModTime: time.Unix(0, 0), Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	tr := tar.NewReader(gz)
	left := int64(maxUnpackChart)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, bad
		}
		if h.Typeflag == tar.TypeDir || h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if h.Typeflag != tar.TypeReg || !filepath.IsLocal(h.Name) {
			return nil, bad
		}
		b, err := io.ReadAll(io.LimitReader(tr, left+1))
		if err != nil {
			return nil, bad
		}
		if left -= int64(len(b)); left < 0 {
			return nil, refused{"failed", "the chart unpacks to more than allowed"}
		}
		if _, dup := extra[strings.TrimPrefix(h.Name, name+"/")]; dup {
			continue // a stale copy under the same name
		}
		if err := put(h.Name, h.Mode&0o777, b); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(extra))
	for n := range extra {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if err := put(name+"/"+n, 0o644, extra[n]); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		return nil, err
	}
	if out.Len() > registry.MaxChart {
		return nil, refused{"failed", "the chart is larger than allowed once its dependencies are added"}
	}
	return out.Bytes(), nil
}
