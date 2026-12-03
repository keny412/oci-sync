// SPDX-License-Identifier: Apache-2.0

// Package pipeline takes one selected tag through pull, scan, gate, signing and
// push. What does not pass the gate is deleted from the cache.
package pipeline

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"path"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient/types/mediatype"

	"ocisync/internal/cache"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/gate"
	"ocisync/internal/maven"
	"ocisync/internal/policy"
	"ocisync/internal/registry"
	"ocisync/internal/risk"
	"ocisync/internal/rules"
	"ocisync/internal/scan"
	"ocisync/internal/signing"
	"ocisync/internal/target"
	"ocisync/internal/vulndb"
)

type Pipeline struct {
	Store  *db.Store
	Conn   *registry.Connector
	Cache  *cache.Cache
	Feeds  *vulndb.Mirror
	Runner *scan.Runner
	Maven  *maven.Proxy
	// MaxImage bounds a download, MaxUnpacked what it unpacks to.
	MaxImage, MaxUnpacked int64
	// Target is where images go, Signers what vouches for them.
	Target  *target.Registry
	Signers *signing.Signers
}

// Wait asks to try again later: a limit is reached.
type Wait struct {
	For    time.Duration
	Reason string
}

func (w Wait) Error() string { return w.Reason }

// refused is an outcome that retrying will not change.
type refused struct{ status, message string }

func (r refused) Error() string { return r.message }

// Outcome is how an item ended.
type Outcome struct {
	Status   string
	Message  string
	Blocking int32
	Push     *Push // set when the status is pushed
}

// child is one platform of an image.
type child struct{ digest, platform, mediaType string }

// held is a platform image in the cache, with its manifest.
type held struct {
	img            *cache.Image
	mediaType, dig string
	size           int64
}

// Process runs one item. Errors are temporary, and may be retried.
func (p *Pipeline) Process(ctx context.Context, run uuid.UUID, repository, tag string) (Outcome, error) {
	out, err := p.process(ctx, run, repository, tag)
	var r refused
	var b blocked
	var f *registry.Failure
	switch {
	case errors.As(err, &r):
		return Outcome{Status: r.status, Message: r.message}, nil
	case errors.As(err, &b):
		return Outcome{Status: "blocked", Message: b.Error(), Blocking: int32(b)}, nil
	case errors.As(err, &f) && f.Status != "error":
		return Outcome{Status: "failed", Message: f.Message}, nil
	case errors.Is(err, scan.ErrScan):
		return Outcome{Status: "incomplete", Message: err.Error()}, nil
	case errors.Is(err, cache.ErrDigest):
		return Outcome{Status: "failed", Message: "the registry sent content that does not match its digest"}, nil
	}
	return out, err
}

func (p *Pipeline) process(ctx context.Context, run uuid.UUID, repository, tag string) (Outcome, error) {
	item, err := p.Store.RunItem(ctx, gen.RunItemParams{RunID: run, Repository: repository, Tag: tag})
	if err != nil {
		return Outcome{}, err
	}
	r, err := p.Store.RunRule(ctx, run)
	if err != nil {
		return Outcome{}, err
	}
	reg, err := p.Store.UsableRegistry(ctx, gen.UsableRegistryParams{ProjectID: r.ProjectID, ID: r.RegistryID})
	if db.IsNotFound(err) {
		return Outcome{}, refused{"failed", "the registry is disabled, or this project no longer allows it"}
	} else if err != nil {
		return Outcome{}, err
	}
	filter, err := rules.Decode(r.Filter)
	if err != nil {
		return Outcome{}, err
	}
	res, err := p.Conn.ResolveWith(ctx, reg, 0)
	if err != nil {
		return Outcome{}, err
	}
	defer func() {
		if hosts := res.Hosts(); len(hosts) > 0 {
			_ = p.Store.AddRegistryHosts(context.WithoutCancel(ctx), gen.AddRegistryHostsParams{RegistryID: reg.ID, Hosts: hosts})
		}
	}()
	src := source{p, reg, res, repository}
	if res.Helm() {
		return p.chart(ctx, src, r, item)
	}
	root, rootKind, err := src.manifest(ctx, item.Digest)
	if err != nil {
		return Outcome{}, err
	}
	if isChart(root) {
		return p.chart(ctx, src, r, item)
	}
	children, err := src.platforms(ctx, item.Digest, filter.Architectures)
	if err != nil {
		return Outcome{}, err
	}
	snap, err := p.Feeds.Snapshot(ctx)
	if err != nil {
		return Outcome{}, err
	}

	var in gate.Input
	var kept []*held
	ids := []uuid.UUID{}
	passed := false
	defer func() {
		for _, h := range kept {
			end := h.img.Discard
			if passed {
				end = h.img.Release
			}
			if err := end(ctx); err != nil {
				slog.ErrorContext(ctx, "cache", "error", err)
			}
		}
		if !passed {
			// Including what an earlier, accepted run left there.
			for _, c := range children {
				if err := p.Cache.Forget(context.WithoutCancel(ctx), reg.ID, repository, c.digest); err != nil {
					slog.ErrorContext(ctx, "cache", "error", err)
				}
			}
		}
	}()
	raws, rows := map[string][]byte{}, map[string]gen.Image{}
	for _, c := range children {
		pl, h, err := src.image(ctx, c, item, snap)
		if h != nil {
			kept = append(kept, h)
		}
		if err != nil {
			return Outcome{}, err
		}
		in.Platforms = append(in.Platforms, pl)
		if raws[c.digest], _, err = src.manifest(ctx, c.digest); err != nil {
			return Outcome{}, err
		}
		row, err := p.Store.UpsertImage(ctx, gen.UpsertImageParams{RegistryID: reg.ID, Repository: repository, Digest: c.digest, Platform: c.platform})
		if err != nil {
			return Outcome{}, err
		}
		rows[c.digest] = row
		ids = append(ids, row.ID)
	}
	if err := p.accept(ctx, p.Store.Queries, r, repository, &in); err != nil {
		return Outcome{}, err
	}
	d := gate.Decide(in)
	if err := verdict(d); err != nil {
		var r refused
		if errors.As(err, &r) {
			return Outcome{Status: r.status, Message: r.message, Blocking: int32(len(d.Blocking))}, nil
		}
		return Outcome{}, err
	}

	plan, err := p.plan(ctx, r, reg, item, snap.Reasons)
	if err != nil {
		return Outcome{}, err
	}
	plan.images = ids
	if err := src.entries(plan, children, raws, root, rootKind, len(filter.Architectures) > 0); err != nil {
		return Outcome{}, err
	}
	trusted, err := p.Store.EnabledTrustPolicies(ctx)
	if err != nil {
		return Outcome{}, err
	}
	policies, hash, err := inScope(trusted, reg, repository)
	if err != nil {
		return Outcome{}, err
	}
	plan.trust = hash
	if ok, err := p.current(ctx, plan); err != nil {
		return Outcome{}, err
	} else if ok {
		passed = true
		return plan.done(false, ""), nil
	}
	if plan.upstream, err = src.verify(ctx, policies, ocispec.Descriptor{MediaType: rootKind, Digest: digest.Digest(item.Digest), Size: int64(len(root))}); err != nil {
		return Outcome{}, err
	}
	push := slices.Clone(children)
	if (rootKind == mediatype.OCI1ManifestList || rootKind == mediatype.Docker2ManifestList) && len(filter.Architectures) == 0 {
		extra, err := src.attestations(ctx, root)
		if err != nil {
			return Outcome{}, err
		}
		push = append(push, extra...)
	}
	// A rescan passed without a pull: fetch what will be pushed.
	for _, c := range push {
		if slices.ContainsFunc(kept, func(h *held) bool { return h.dig == c.digest }) {
			continue
		}
		h, err := src.pull(ctx, c)
		if h != nil {
			kept = append(kept, h)
		}
		if err != nil {
			return Outcome{}, err
		}
	}
	out, err := p.publish(ctx, plan, func(ctx context.Context, repo *target.Repo) error { return src.upload(ctx, repo, plan, kept, rows) })
	// What may be tried again stays in the cache. What was refused does not.
	var no refused
	var b blocked
	passed = !errors.As(err, &no) && !errors.As(err, &b)
	return out, err
}

// accept gives the gate this project's policy and accepted risks, as they are now.
func (p *Pipeline) accept(ctx context.Context, q *gen.Queries, r gen.Rule, repository string, in *gate.Input) error {
	pol, err := Policy(ctx, q, r.ProjectID)
	if err != nil {
		return err
	}
	rows, err := q.RepositoryRisks(ctx, gen.RepositoryRisksParams{ProjectID: r.ProjectID, RegistryID: r.RegistryID, Repository: repository})
	if err != nil {
		return err
	}
	entries := map[gate.Key]risk.Entry{}
	for _, e := range rows {
		entries[gate.Key{Vuln: e.Vuln, Family: e.Family, Package: e.Package, Version: e.Version}] = risk.Entry{ID: e.ID, State: e.State,
			Requester: e.RequestedBy, Expires: e.ExpiresOn, Severity: scan.Severity(e.Severity), Validators: e.ValidatorIds}
	}
	now := time.Now()
	in.BlockUnscannable = pol.BlockUnscannable
	in.Accepted = func(f scan.Finding) bool {
		e, ok := entries[gate.KeyOf(f)]
		return ok && e.Covers(f, pol, now)
	}
	return nil
}

// Policy is what applies to a project: the stricter of its own and the platform's.
func Policy(ctx context.Context, q *gen.Queries, project uuid.UUID) (policy.Policy, error) {
	set, err := q.PlatformSettings(ctx)
	if err != nil {
		return policy.Policy{}, err
	}
	pr, err := q.ProjectByID(ctx, project)
	if err != nil {
		return policy.Policy{}, err
	}
	platform, err := PlatformPolicy(set)
	if err != nil {
		return policy.Policy{}, err
	}
	own, err := policy.Decode(pr.Policy)
	return policy.Effective(platform, own), err
}

// PlatformPolicy is the stored platform policy, or the default.
func PlatformPolicy(set gen.PlatformSetting) (policy.Policy, error) {
	p, err := policy.Decode(set.Policy)
	if p == nil || err != nil {
		return policy.Default(), err
	}
	return *p, nil
}

// source is one repository of one upstream, within one run.
type source struct {
	p          *Pipeline
	reg        gen.Registry
	res        *registry.Resolver
	repository string
}

type index struct {
	Manifests []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Platform  *struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Variant      string `json:"variant"`
		} `json:"platform"`
	} `json:"manifests"`
}

type manifest struct {
	Config descriptor   `json:"config"`
	Layers []descriptor `json:"layers"`
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// manifest reads a manifest from the store, or pulls it once.
func (s source) manifest(ctx context.Context, digest string) ([]byte, string, error) {
	key := gen.ManifestParams{RegistryID: s.reg.ID, Repository: s.repository, Digest: digest}
	row, err := s.p.Store.Manifest(ctx, key)
	if err == nil {
		return row.Raw, row.MediaType, nil
	} else if !db.IsNotFound(err) {
		return nil, "", err
	}
	if err := s.takePull(ctx); err != nil {
		return nil, "", err
	}
	raw, kind, err := s.res.Manifest(ctx, s.repository, digest)
	if err != nil {
		return nil, "", err
	}
	return raw, kind, s.p.Store.SaveManifest(ctx, gen.SaveManifestParams{RegistryID: key.RegistryID, Repository: key.Repository, Digest: digest, MediaType: kind, Raw: raw})
}

const maxPlatforms = 50

// platforms lists the images behind a digest that the rule wants.
func (s source) platforms(ctx context.Context, digest string, want []string) ([]child, error) {
	raw, kind, err := s.manifest(ctx, digest)
	if err != nil {
		return nil, err
	}
	switch kind {
	case mediatype.OCI1Manifest, mediatype.Docker2Manifest:
		c := child{digest, "", kind}
		c.platform, err = s.p.Store.KnownPlatform(ctx, gen.KnownPlatformParams{RegistryID: s.reg.ID, Repository: s.repository, Digest: digest})
		if db.IsNotFound(err) {
			c.platform, err = s.platformOf(ctx, raw)
		}
		if err != nil {
			return nil, err
		}
		if len(want) > 0 && !wanted(want, c.platform) {
			return nil, refused{"failed", "the image is for " + c.platform + ", which the rule does not select"}
		}
		return []child{c}, nil
	case mediatype.OCI1ManifestList, mediatype.Docker2ManifestList:
	default:
		return nil, refused{"failed", "this kind of artifact is not supported"}
	}
	var idx index
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, refused{"failed", "the image index is not readable"}
	}
	var out []child
	for _, m := range idx.Manifests {
		if m.Platform != nil && m.Platform.OS == "unknown" {
			continue // attestations: data about the image, not an image
		}
		if m.MediaType != mediatype.OCI1Manifest && m.MediaType != mediatype.Docker2Manifest || m.Platform == nil {
			return nil, refused{"failed", "the image index holds something that cannot be scanned"}
		}
		name := m.Platform.OS + "/" + m.Platform.Architecture
		if m.Platform.Variant != "" {
			name += "/" + m.Platform.Variant
		}
		if len(want) > 0 && !wanted(want, name) {
			continue
		}
		c := child{m.Digest, name, m.MediaType}
		if !slices.ContainsFunc(out, func(o child) bool { return o.digest == c.digest }) {
			out = append(out, c)
		}
	}
	switch {
	case len(out) == 0:
		return nil, refused{"failed", "the image has none of the architectures the rule selects"}
	case len(out) > maxPlatforms:
		return nil, refused{"failed", "the image has too many platforms"}
	}
	return out, nil
}

// wanted matches linux/arm64 with any variant, and linux/arm64/v8 exactly.
func wanted(want []string, have string) bool {
	return slices.ContainsFunc(want, func(w string) bool { return w == have || w == path.Dir(have) && path.Dir(w) != "." && w != "." })
}

func (s source) platformOf(ctx context.Context, raw []byte) (string, error) {
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", refused{"failed", "the manifest is not readable"}
	}
	if m.Config.Size > 8<<20 || m.Config.Size < 0 {
		return "", refused{"failed", "the image configuration is too large"}
	}
	r, err := s.res.Blob(ctx, s.repository, m.Config.Digest, m.Config.Size)
	if err != nil {
		return "", err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, m.Config.Size+1))
	if err != nil {
		return "", err
	}
	var c struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	}
	if json.Unmarshal(b, &c) != nil || c.OS == "" || c.Architecture == "" {
		return "", refused{"failed", "this artifact is not a container image"}
	}
	if c.Variant != "" {
		return c.OS + "/" + c.Architecture + "/" + c.Variant, nil
	}
	return c.OS + "/" + c.Architecture, nil
}

// blobs lists what makes up a platform image.
func (s source) blobs(ctx context.Context, c child) (raw []byte, kind string, list []cache.Blob, total int64, err error) {
	if raw, kind, err = s.manifest(ctx, c.digest); err != nil {
		return
	}
	var m manifest
	if kind != mediatype.OCI1Manifest && kind != mediatype.Docker2Manifest || json.Unmarshal(raw, &m) != nil || len(m.Layers) > 500 {
		err = refused{"failed", "a platform of the image is not readable"}
		return
	}
	list = []cache.Blob{{Digest: c.digest, Size: int64(len(raw))}}
	for _, d := range append([]descriptor{m.Config}, m.Layers...) {
		if d.Size < 0 || d.Size > s.p.MaxImage {
			err = refused{"failed", "the image is larger than allowed"}
			return
		}
		list = append(list, cache.Blob{Digest: d.Digest, Size: d.Size})
		total += d.Size
	}
	if total > s.p.MaxImage {
		err = refused{"failed", "the image is larger than allowed"}
	}
	return
}

// pull brings a platform image into the cache, within the registry's limits.
func (s source) pull(ctx context.Context, c child) (*held, error) {
	raw, kind, blobs, _, err := s.blobs(ctx, c)
	if err != nil {
		return nil, err
	}
	slot, ok, err := registry.TakeSlot(ctx, s.p.Store, s.reg.ID, s.reg.MaxParallelPulls)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, Wait{15 * time.Second, "waiting for another pull from this registry"}
	}
	defer func() { _ = s.p.Store.ReleaseSlot(context.WithoutCancel(ctx), slot) }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		t := time.NewTicker(registry.SlotLease / 4)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if ok, err := registry.RenewSlot(ctx, s.p.Store, slot); err != nil || !ok {
					cancel()
					return
				}
			}
		}
	}()

	img, err := s.p.Cache.Hold(ctx, s.reg.ID, s.repository, c.digest, blobs)
	if errors.Is(err, cache.ErrQuota) {
		return nil, refused{"failed", "the image does not fit in the cache"}
	} else if err != nil {
		return nil, err
	}
	h := &held{img, kind, c.digest, int64(len(raw))}
	return h, img.Fill(ctx, func(ctx context.Context, b cache.Blob) (io.ReadCloser, error) {
		if b.Digest == c.digest {
			return io.NopCloser(bytes.NewReader(raw)), nil
		}
		return s.res.Blob(ctx, s.repository, b.Digest, b.Size)
	})
}

// inventory is the part of an analysis that rescans need.
type inventory struct {
	Packages []scan.Package  `json:"packages"`
	Target   json.RawMessage `json:"target"`
	// Java is set when Trivy could identify archives. Without it, its inventory
	// has none, and cannot be used once Trivy is on.
	Java bool `json:"java"`
}

func (i inventory) usable(snap *vulndb.Snapshot) bool { return i.Java || snap.TrivyDir == "" }

func readInventory(row gen.Image) (inventory, error) {
	var inv inventory
	raw, err := Unpack(row.Inventory)
	if err != nil {
		return inv, err
	}
	return inv, json.Unmarshal(raw, &inv)
}

// image scans one platform. It pulls only when there is no complete inventory.
func (s source) image(ctx context.Context, c child, item gen.SyncItem, snap *vulndb.Snapshot) (gate.Platform, *held, error) {
	_, _, _, total, err := s.blobs(ctx, c)
	if err != nil {
		return gate.Platform{}, nil, err
	}
	row, err := s.p.Store.UpsertImage(ctx, gen.UpsertImageParams{RegistryID: s.reg.ID, Repository: s.repository, Digest: c.digest, Platform: c.platform, Size: total})
	if err != nil {
		return gate.Platform{}, nil, err
	}
	if err := s.p.Store.LinkItemImage(ctx, gen.LinkItemImageParams{RunID: item.RunID, Repository: item.Repository, Tag: item.Tag, ImageID: row.ID}); err != nil {
		return gate.Platform{}, nil, err
	}
	if row.Inventory != nil {
		inv, err := readInventory(row)
		if err != nil {
			return gate.Platform{}, nil, err
		}
		if inv.usable(snap) {
			pl, err := s.p.rescan(ctx, row, snap)
			return pl, nil, err
		}
	}
	// Without every database the result could only be incomplete. Do not spend a
	// pull on it.
	if len(snap.Reasons) > 0 && snap.TrivyDir == "" && snap.OSVDir == "" {
		return gate.Platform{Reasons: snap.Reasons}, nil, nil
	}
	h, err := s.pull(ctx, c)
	if err != nil {
		return gate.Platform{}, h, err
	}
	a, err := s.p.analyze(ctx, h, snap)
	if err != nil {
		return gate.Platform{}, h, err
	}
	inv := inventory{a.Packages, a.Target, snap.JavaDir != ""}
	if !inv.usable(snap) {
		a.Reasons = append(a.Reasons, "Java archives could not be identified")
	}
	if err := s.p.save(ctx, row.ID, a, inv); err != nil {
		return gate.Platform{}, h, err
	}
	pl, err := s.p.match(ctx, row.ID, inv, a.Unscannable, a.Reasons, snap)
	return pl, h, err
}

func (p *Pipeline) analyze(ctx context.Context, h *held, snap *vulndb.Snapshot) (*scan.Analysis, error) {
	dir, done, err := h.img.Layout(h.mediaType, h.dig, h.size)
	if err != nil {
		return nil, err
	}
	defer done()
	req := scan.Analyze{Layout: dir, JavaDB: snap.JavaDir, MaxUncompressed: p.MaxUnpacked}
	if p.Maven == nil {
		return p.Runner.Analyze(ctx, req)
	}
	m, err := p.Maven.Open()
	if err != nil {
		return nil, err
	}
	req.MavenURL = m.URL
	a, err := p.Runner.Analyze(ctx, req)
	failures := m.Close()
	if err != nil {
		return nil, err
	}
	a.Reasons = append(a.Reasons, failures...)
	return a, nil
}

// save stores the SBOMs, and the inventory if it is complete. An incomplete one
// is made again by the next run.
func (p *Pipeline) save(ctx context.Context, id uuid.UUID, a *scan.Analysis, inv inventory) error {
	raw, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	un, err := json.Marshal(a.Unscannable)
	if err != nil {
		return err
	}
	return p.Store.InTx(ctx, func(q *gen.Queries) error {
		for format, data := range map[string][]byte{"spdx": a.SPDX, "cyclonedx": a.CycloneDX} {
			if err := q.SaveSBOM(ctx, gen.SaveSBOMParams{ImageID: id, Format: format, Data: pack(data)}); err != nil {
				return err
			}
		}
		if len(a.Reasons) > 0 {
			return q.SaveUnscannable(ctx, gen.SaveUnscannableParams{ID: id, Unscannable: un})
		}
		return q.SaveInventory(ctx, gen.SaveInventoryParams{ID: id, Inventory: pack(raw), Unscannable: un})
	})
}

func pack(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

// Unpack reverses the compression of stored documents.
func Unpack(b []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// rescan matches a stored inventory against the current databases. The image is
// not needed, and nothing happens when no database changed.
func (p *Pipeline) rescan(ctx context.Context, row gen.Image, snap *vulndb.Snapshot) (gate.Platform, error) {
	if row.ScanID != nil {
		last, err := p.Store.ScanByID(ctx, *row.ScanID)
		if err != nil {
			return gate.Platform{}, err
		}
		var digests map[string]string
		if err := json.Unmarshal(last.Feeds, &digests); err != nil {
			return gate.Platform{}, err
		}
		// Staleness grows with time alone, so it is judged now, not then.
		if len(last.Reasons) == 0 && maps.Equal(digests, snap.Digests) {
			pl := gate.Platform{Scanned: true, Reasons: snap.Reasons, Unscannable: countJSON(row.Unscannable)}
			return pl, json.Unmarshal(last.Findings, &pl.Findings)
		}
	}
	inv, err := readInventory(row)
	if err != nil {
		return gate.Platform{}, err
	}
	var reasons []string
	if !inv.usable(snap) {
		reasons = append(reasons, "the image must be pulled again to identify its Java archives")
	}
	var un []scan.Unscannable
	if err := json.Unmarshal(row.Unscannable, &un); err != nil {
		return gate.Platform{}, err
	}
	return p.match(ctx, row.ID, inv, un, reasons, snap)
}

// match looks the inventory up and records the scan.
func (p *Pipeline) match(ctx context.Context, id uuid.UUID, inv inventory, un []scan.Unscannable, reasons []string, snap *vulndb.Snapshot) (gate.Platform, error) {
	m := &scan.Matches{}
	if snap.TrivyDir != "" || snap.OSVDir != "" {
		var err error
		if m, err = p.Runner.Match(ctx, scan.Match{Packages: inv.Packages, Target: inv.Target, TrivyDB: snap.TrivyDir, OSVDB: snap.OSVDir}); err != nil {
			return gate.Platform{}, err
		}
	}
	findings, err := p.merge(ctx, m.Raw, snap.Rating)
	if err != nil {
		return gate.Platform{}, err
	}
	// Staleness is not stored as a property of the scan: see rescan.
	own := append(slices.Clone(reasons), m.Reasons...)
	pl := gate.Platform{Scanned: true, Findings: findings, Reasons: append(slices.Clone(own), snap.Reasons...)}

	all := slices.Clone(un)
	for _, u := range m.Unscannable {
		if !slices.Contains(all, u) {
			all = append(all, u)
		}
	}
	pl.Unscannable = len(all)
	unscannable, err1 := json.Marshal(all)
	raw, err2 := json.Marshal(findings)
	feeds, err3 := json.Marshal(snap.Digests)
	counts, err4 := json.Marshal(count(findings))
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return pl, err
	}
	if own == nil {
		own = []string{}
	}
	return pl, p.Store.InTx(ctx, func(q *gen.Queries) error {
		s, err := q.CreateScan(ctx, gen.CreateScanParams{ImageID: id, Feeds: feeds, Reasons: own, Findings: raw, Counts: counts})
		if err != nil {
			return err
		}
		if err := q.SaveUnscannable(ctx, gen.SaveUnscannableParams{ID: id, Unscannable: unscannable}); err != nil {
			return err
		}
		return q.SetLatestScan(ctx, gen.SetLatestScanParams{ID: id, ScanID: &s.ID})
	})
}

func countJSON(raw []byte) int {
	var list []json.RawMessage
	_ = json.Unmarshal(raw, &list)
	return len(list)
}

func count(fs []scan.Finding) map[string]int {
	c := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "kev": 0}
	for _, f := range fs {
		c[f.Severity.String()]++
		if f.KEV {
			c["kev"]++
		}
	}
	return c
}

func (p *Pipeline) merge(ctx context.Context, raw []scan.Raw, rating scan.Rating) ([]scan.Finding, error) {
	// The ids are known only after merging, so merge twice: once to learn them.
	var cves []string
	for _, f := range scan.Merge(raw, nil, rating) {
		cves = append(cves, f.Vuln)
	}
	rows, err := p.Store.Enrichment(ctx, cves)
	if err != nil {
		return nil, err
	}
	feeds, err := p.Store.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	on := map[string]bool{}
	for _, f := range feeds {
		on[f.Name] = f.Enabled
	}
	byCVE := map[string]scan.Enrichment{}
	for _, r := range rows {
		var e scan.Enrichment
		if on[vulndb.NVD] {
			e.CWE = r.Cwe
			if r.Cvss != nil {
				e.CVSS, e.Rated = float64(*r.Cvss), true
			}
		}
		e.KEV = on[vulndb.KEV] && r.Kev
		if on[vulndb.EPSS] && r.Epss != nil {
			e.EPSS = float64(*r.Epss)
		}
		byCVE[r.Cve] = e
	}
	return scan.Merge(raw, func(cve string) scan.Enrichment { return byCVE[cve] }, rating), nil
}

// RescanAll brings every stored inventory up to date with the databases.
func (p *Pipeline) RescanAll(ctx context.Context) error {
	snap, err := p.Feeds.Snapshot(ctx)
	if err != nil {
		return err
	}
	if snap.TrivyDir == "" && snap.OSVDir == "" {
		return nil
	}
	feeds, err := json.Marshal(snap.Digests)
	if err != nil {
		return err
	}
	ids, err := p.Store.ImagesToRescan(ctx, feeds)
	if err != nil {
		return err
	}
	var failed error
	for _, id := range ids {
		row, err := p.Store.ImageByID(ctx, id)
		if err != nil {
			return err
		}
		if _, err := p.rescan(ctx, row, snap); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.ErrorContext(ctx, "rescan failed", "image", id, "error", registry.Reason(err))
			failed = cmp.Or(failed, errors.New("some images could not be rescanned"))
		}
	}
	return failed
}
