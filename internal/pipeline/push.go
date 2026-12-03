// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient/types/mediatype"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/gate"
	"ocisync/internal/registry"
	"ocisync/internal/scan"
	"ocisync/internal/signing"
	"ocisync/internal/target"
	"ocisync/internal/trust"
)

// ReportType is the artifact type of the scan report attached to every image.
const ReportType = "application/vnd.ocisync.scan-report.v1+json"

// Push is what reached the internal registry.
type Push struct {
	Destination, Digest, Key, Signature, Upstream string
	Repackaged                                    bool
	// Changed is false when everything was already there.
	Changed bool
}

// entry is one manifest that gets a tag.
type entry struct {
	desc ocispec.Descriptor
	raw  []byte
	tag  string
}

// plan is everything needed to decide and perform one push.
type plan struct {
	rule       gen.Rule
	reg        gen.Registry
	item       gen.SyncItem
	dest       string
	entries    []entry
	images     []uuid.UUID
	reasons    []string // why the databases make scans incomplete
	trust      string
	upstream   string
	repackaged bool
	sign       bool           // what the platform setting was
	key        gen.SigningKey // set only if sign
}

// maxTag is what the distribution spec allows.
const maxTag = 128

func (p *Pipeline) plan(ctx context.Context, r gen.Rule, reg gen.Registry, item gen.SyncItem, snapReasons []string) (*plan, error) {
	proj, err := p.Store.ProjectByID(ctx, r.ProjectID)
	if err != nil {
		return nil, err
	}
	set, err := p.Store.PlatformSettings(ctx)
	if err != nil {
		return nil, err
	}
	var key gen.SigningKey
	if set.SignImages {
		key, err = p.Store.ActiveSigningKey(ctx)
		if db.IsNotFound(err) {
			return nil, refused{"failed", "no signing key is active, so nothing can be pushed"}
		} else if err != nil {
			return nil, err
		}
	}
	// Also stops what was selected before a name became invalid.
	if err := registry.ValidRepository(reg.Type, reg.Url, item.Repository); err != nil {
		return nil, refused{"failed", err.Error()}
	}
	pl := &plan{rule: r, reg: reg, item: item, reasons: snapReasons, sign: set.SignImages, key: key, dest: registry.Destination(proj.Slug, reg.Alias, reg.Url, item.Repository)}
	if _, err := p.Target.Repo(pl.dest); err != nil {
		return nil, refused{"failed", "the name cannot be used as a path in the internal registry"}
	}
	return pl, nil
}

// add plans a tag. Two manifests never share one.
func (pl *plan) add(kind string, raw []byte, tag string) error {
	if len(tag) > maxTag {
		return refused{"failed", "the tag is too long once the architecture is added"}
	}
	pl.entries = append(pl.entries, entry{ocispec.Descriptor{MediaType: kind, Digest: digest.FromBytes(raw), Size: int64(len(raw))}, raw, tag})
	return nil
}

// suffixes names each platform as briefly as it can be without a collision:
// arm64, then arm64-v8, then linux-arm64-v8.
func suffixes(platforms []string) []string {
	forms := []func([]string) string{
		func(s []string) string { return s[1] },
		func(s []string) string { return strings.Join(s[1:], "-") },
		func(s []string) string { return strings.Join(s, "-") },
	}
	var out []string
	for _, f := range forms {
		out = out[:0]
		for _, p := range platforms {
			s := strings.Split(p, "/")
			if len(s) < 2 {
				s = []string{"", p}
			}
			out = append(out, f(s))
		}
		if len(slices.Compact(slices.Sorted(slices.Values(out)))) == len(out) {
			break
		}
	}
	return out
}

// current reports whether the internal registry already holds exactly this,
// signed with the active key and checked against the same trust policies. While
// signing is off, whether it is signed does not matter. Once it is on again, what
// was pushed without a signature is not current, and goes through the gate again.
func (p *Pipeline) current(ctx context.Context, pl *plan) (bool, error) {
	rows, err := p.Store.PushedTags(ctx, gen.PushedTagsParams{Destination: pl.dest, RegistryID: pl.reg.ID, Repository: pl.item.Repository, SourceTag: pl.item.Tag})
	if err != nil {
		return false, err
	}
	repo, err := p.Target.Repo(pl.dest)
	if err != nil {
		return false, err
	}
	for _, e := range pl.entries {
		if !slices.ContainsFunc(rows, func(r gen.PushedTag) bool {
			return r.Tag == e.tag && r.Digest == e.desc.Digest.String() && r.Source == pl.item.Digest && r.Trust == pl.trust && r.MissingAt == nil
		}) {
			return false, nil
		}
		if pl.sign {
			if ok, err := p.signed(ctx, repo, pl, e.desc); err != nil || !ok {
				return false, err
			}
		}
		have, err := repo.Digest(ctx, e.tag)
		if err != nil || have != e.desc.Digest.String() {
			return false, err
		}
	}
	return len(pl.entries) > 0, nil
}

// signed reports whether the active key's signature is in the registry.
func (p *Pipeline) signed(ctx context.Context, repo *target.Repo, pl *plan, d ocispec.Descriptor) (bool, error) {
	s, err := p.Store.SignatureOf(ctx, gen.SignatureOfParams{Destination: pl.dest, Digest: d.Digest.String(), KeyID: pl.key.ID})
	if db.IsNotFound(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	have, err := repo.Digest(ctx, s.Signature)
	return have == s.Signature, err
}

func (pl *plan) done(changed bool, signature string) Outcome {
	out := Outcome{Status: "pushed", Push: &Push{Key: pl.key.Name, Signature: signature, Upstream: pl.upstream, Repackaged: pl.repackaged, Changed: changed}}
	var names, digests []string
	for _, e := range pl.entries {
		names, digests = append(names, pl.dest+":"+e.tag), append(digests, e.desc.Digest.String())
	}
	out.Push.Destination, out.Push.Digest = strings.Join(names, " "), strings.Join(digests, " ")
	if !changed {
		out.Message = "already up to date"
	}
	return out
}

// publish uploads, signs, and tags. The order means that a tag never points at
// anything unsigned, and that nothing is signed before the gate said yes again,
// in a transaction that keeps the decision from changing until the tag moved.
// With signing off, only the signature is left out.
func (p *Pipeline) publish(ctx context.Context, pl *plan, upload func(context.Context, *target.Repo) error) (Outcome, error) {
	repo, err := p.Target.Repo(pl.dest)
	if err != nil {
		return Outcome{}, err
	}
	sign := func(context.Context, *gen.Queries, ocispec.Descriptor) (string, error) { return "", nil }
	if pl.sign {
		if sign, err = p.signer(repo, pl); err != nil {
			return Outcome{}, err
		}
	}
	if err := upload(ctx, repo); errors.Is(err, target.ErrDocker) {
		return Outcome{}, refused{"failed", err.Error()}
	} else if err != nil {
		return Outcome{}, err
	}
	var sigs []string
	err = p.Store.InTxRaw(ctx, func(_ pgx.Tx, q *gen.Queries) error {
		// Also keeps a rotation from retiring the key halfway through, and the
		// setting from changing.
		if err := q.LockSigningShared(ctx); err != nil {
			return err
		}
		set, err := q.PlatformSettings(ctx)
		if err != nil {
			return err
		}
		if set.SignImages != pl.sign {
			return Wait{time.Second, "signing was turned on or off"}
		}
		if pl.sign {
			if k, err := q.ActiveSigningKey(ctx); err != nil || k.ID != pl.key.ID {
				return Wait{time.Second, "the signing key was rotated"}
			}
		}
		if err := p.again(ctx, q, pl); err != nil {
			return err
		}
		for _, e := range pl.entries {
			id, err := sign(ctx, q, e.desc)
			if err != nil {
				return err
			}
			if id != "" {
				sigs = append(sigs, id)
			}
		}
		for _, e := range pl.entries {
			if err := q.SavePushedTag(ctx, gen.SavePushedTagParams{ProjectID: pl.rule.ProjectID, Destination: pl.dest, Tag: e.tag, Digest: e.desc.Digest.String(),
				MediaType: e.desc.MediaType, Size: e.desc.Size, RegistryID: pl.reg.ID, Repository: pl.item.Repository, SourceTag: pl.item.Tag, Source: pl.item.Digest, Trust: pl.trust, Repackaged: pl.repackaged}); err != nil {
				return err
			}
		}
		for _, e := range pl.entries {
			if err := repo.Tag(ctx, e.desc, e.raw, e.tag); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Outcome{}, err
	}
	return pl.done(true, strings.Join(sigs, " ")), nil
}

// signer signs with the active key, unless the registry already has a signature
// of it, and records it.
func (p *Pipeline) signer(repo *target.Repo, pl *plan) (func(context.Context, *gen.Queries, ocispec.Descriptor) (string, error), error) {
	chain, err := signing.ParseChain(pl.key.Chain, time.Now())
	if err != nil {
		return nil, refused{"failed", "the active signing key cannot sign: " + err.Error()}
	}
	signer, err := p.Signers.Signer(signing.Key{Source: pl.key.Source, Ref: pl.key.Ref, Chain: chain})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, q *gen.Queries, d ocispec.Descriptor) (string, error) {
		sig, err := q.SignatureOf(ctx, gen.SignatureOfParams{Destination: pl.dest, Digest: d.Digest.String(), KeyID: pl.key.ID})
		id := sig.Signature
		if err == nil {
			// On record is not proof. The registry may have lost it.
			if repo.Verify(ctx, d.Digest.String(), id, chain) != nil {
				id = ""
			}
		} else if !db.IsNotFound(err) {
			return "", err
		}
		if id == "" {
			if id, err = repo.Sign(ctx, d, signer, chain); err != nil {
				return "", fmt.Errorf("signing: %w", err)
			}
		}
		return id, q.SaveSignature(ctx, gen.SaveSignatureParams{Destination: pl.dest, Digest: d.Digest.String(), KeyID: pl.key.ID,
			MediaType: d.MediaType, Size: d.Size, Signature: id})
	}, nil
}

// again decides once more, on what is true now: the newest scans, the current
// policy, risks and trust policies, and whether the project may still use the registry.
func (p *Pipeline) again(ctx context.Context, q *gen.Queries, pl *plan) error {
	if _, err := q.ShareRegistry(ctx, gen.ShareRegistryParams{ProjectID: pl.rule.ProjectID, ID: pl.reg.ID}); db.IsNotFound(err) {
		return refused{"failed", "the registry is disabled, or this project no longer allows it"}
	} else if err != nil {
		return err
	}
	rows, err := q.ShareTrustPolicies(ctx)
	if err != nil {
		return err
	}
	if _, hash, err := inScope(rows, pl.reg, pl.item.Repository); err != nil {
		return err
	} else if hash != pl.trust {
		return Wait{time.Second, "the trust policies changed"}
	}
	if err := q.ShareRisks(ctx, gen.ShareRisksParams{ProjectID: pl.rule.ProjectID, RegistryID: pl.reg.ID, Repository: pl.item.Repository}); err != nil {
		return err
	}
	scans, err := q.ScansOfImages(ctx, pl.images)
	if err != nil {
		return err
	}
	if len(scans) != len(pl.images) {
		return refused{"incomplete", "a platform was not scanned"}
	}
	var in gate.Input
	for _, s := range scans {
		g := gate.Platform{Scanned: true, Reasons: append(slices.Clone(s.Reasons), pl.reasons...), Unscannable: countJSON(s.Unscannable)}
		if err := json.Unmarshal(s.Findings, &g.Findings); err != nil {
			return err
		}
		in.Platforms = append(in.Platforms, g)
	}
	if err := p.accept(ctx, q, pl.rule, pl.item.Repository, &in); err != nil {
		return err
	}
	return verdict(gate.Decide(in))
}

// verdict turns a decision that is not a pass into an outcome.
func verdict(d gate.Decision) error {
	switch {
	case len(d.Incomplete) > 0:
		slices.Sort(d.Incomplete)
		msg := d.Incomplete[0]
		if n := len(d.Incomplete) - 1; n > 0 {
			msg += fmt.Sprintf(" (and %d more)", n)
		}
		return refused{"incomplete", msg}
	case !d.Passed:
		return blocked(len(d.Blocking))
	}
	return nil
}

// blocked is a refusal that counts findings.
type blocked int

func (b blocked) Error() string {
	return fmt.Sprintf("%d Critical or High finding(s) need an accepted risk", int(b))
}

// --- upstream signatures

// attachment is a signature artifact found upstream.
type attachment struct {
	raw   []byte
	kind  string
	tag   string // cosign's older layout finds signatures by tag
	blobs map[string][]byte
	sigs  []trust.Signature
}

const maxAttached = 4 << 20

// attached fetches the signatures of a digest, in every layout in use.
func (s source) attached(ctx context.Context, dig string) ([]attachment, error) {
	if s.res.Helm() {
		return nil, nil // classic charts cannot carry any
	}
	list, err := s.res.Referrers(ctx, s.repository, dig)
	if err != nil {
		return nil, err
	}
	// Asking costs nothing. An answer may have come from a tag, and that is a pull.
	if len(list) > 0 {
		if err := s.takePull(ctx); err != nil {
			return nil, err
		}
	}
	type found struct{ dig, tag string }
	var want []found
	for _, d := range list {
		if t := d.ArtifactType; t == "" || t == trust.TypeNotation || strings.HasPrefix(t, trust.TypeBundlePrefix) || t == "application/vnd.dev.cosign.artifact.sig.v1+json" {
			want = append(want, found{dig: d.Digest.String()})
		}
	}
	tag := strings.Replace(dig, ":", "-", 1) + ".sig"
	old, err := s.res.Digest(ctx, s.repository, tag)
	var f *registry.Failure
	switch {
	case err == nil:
		want = append(want, found{old, tag})
	case errors.As(err, &f) && (f.Status == "not_found" || f.Status == "denied"):
	default:
		return nil, err
	}
	var out []attachment
	for _, w := range want {
		raw, kind, err := s.manifest(ctx, w.dig)
		if err != nil {
			return nil, err
		}
		if kind != mediatype.OCI1Manifest && kind != mediatype.Docker2Manifest {
			continue
		}
		a := attachment{raw: raw, kind: kind, tag: w.tag, blobs: map[string][]byte{}}
		a.sigs, err = trust.FromManifest(raw, ocispec.Descriptor{MediaType: kind, Digest: digest.Digest(w.dig), Size: int64(len(raw))}, func(d ocispec.Descriptor) ([]byte, error) {
			b, err := s.blob(ctx, d.Digest.String(), d.Size, maxAttached)
			a.blobs[d.Digest.String()] = b
			return b, err
		})
		if err != nil {
			return nil, refused{"failed", "an upstream signature cannot be read: " + registry.Reason(err)}
		}
		if len(a.sigs) > 0 {
			out = append(out, a)
		}
	}
	return out, nil
}

// blob reads a small blob, and proves it is the one named.
func (s source) blob(ctx context.Context, dig string, size, limit int64) ([]byte, error) {
	if size < 0 || size > limit {
		return nil, refused{"failed", "a part of the artifact is too large"}
	}
	r, err := s.res.Blob(ctx, s.repository, dig, size)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != size || digest.FromBytes(b).String() != dig {
		return nil, refused{"failed", "the registry sent content that does not match its digest"}
	}
	return b, nil
}

// copyTo pushes the signature unchanged, if that is all it consists of.
// Anything else upstream attached is content nobody scanned, and stays there.
func (a attachment) copyTo(ctx context.Context, s source, repo *target.Repo, subject ocispec.Descriptor) error {
	var m ocispec.Manifest
	if err := json.Unmarshal(a.raw, &m); err != nil {
		return nil
	}
	if a.tag == "" && (m.Subject == nil || m.Subject.Digest != subject.Digest) {
		return nil
	}
	for _, l := range m.Layers {
		if _, ok := a.blobs[l.Digest.String()]; !ok {
			return nil
		}
	}
	for _, d := range append([]ocispec.Descriptor{m.Config}, m.Layers...) {
		b, ok := a.blobs[d.Digest.String()]
		if !ok {
			var err error
			if b, err = s.blob(ctx, d.Digest.String(), d.Size, maxAttached); err != nil {
				return err
			}
		}
		if err := repo.Blob(ctx, ocispec.Descriptor{MediaType: d.MediaType, Digest: d.Digest, Size: int64(len(b))}, open(b)); err != nil {
			return err
		}
	}
	d, err := repo.Manifest(ctx, a.kind, a.raw)
	if err == nil && a.tag != "" {
		err = repo.Tag(ctx, d, a.raw, a.tag)
	}
	return err
}

func open(b []byte) target.Open {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

// inScope compiles the policies that apply to a repository. The hash changes
// whenever they do.
func inScope(rows []gen.TrustPolicy, reg gen.Registry, repository string) (map[string]*trust.Verifier, string, error) {
	conn, err := registry.Decode(reg.Connection)
	if err != nil {
		return nil, "", err
	}
	out, h := map[string]*trust.Verifier{}, sha256.New()
	for _, r := range rows {
		var spec trust.Policy
		if err := json.Unmarshal(r.Spec, &spec); err != nil {
			return nil, "", err
		}
		v, err := trust.Compile(spec)
		if err != nil {
			return nil, "", fmt.Errorf("trust policy %s: %w", r.Name, err)
		}
		if v.InScope(registry.Image(conn, repository)) {
			out[r.Name] = v
			fmt.Fprintf(h, "%s\n%s\n", r.ID, r.Spec)
		}
	}
	return out, hex.EncodeToString(h.Sum(nil)), nil
}

// Verify checks a digest against policies. The text says what was found; a
// missing or wrong signature that is required is an error.
func (s source) verify(ctx context.Context, policies map[string]*trust.Verifier, subject ocispec.Descriptor) (string, error) {
	if len(policies) == 0 {
		return "", nil
	}
	list, err := s.attached(ctx, subject.Digest.String())
	if err != nil {
		return "", err
	}
	var sigs []trust.Signature
	for _, a := range list {
		sigs = append(sigs, a.sigs...)
	}
	names := slices.Sorted(func(yield func(string) bool) {
		for n := range policies {
			if !yield(n) {
				return
			}
		}
	})
	var said, missing []string
	for _, n := range names {
		v := policies[n]
		err := v.Verify(ctx, subject, sigs)
		switch {
		case err == nil:
			said = append(said, n+": verified")
		case v.Enforcement == trust.Required:
			missing = append(missing, n+": "+err.Error())
		default:
			said = append(said, n+": "+err.Error()+" (audit)")
		}
	}
	if len(missing) > 0 {
		return "", refused{"untrusted", "the upstream signature is required: " + strings.Join(missing, "; ")}
	}
	return strings.Join(said, "; "), nil
}

// Sample is one image a trust policy was tried on.
type Sample struct {
	Image  string `json:"image"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// maxSamples bounds what testing a trust policy may pull.
const maxSamples = 5

// VerifySample tries a policy on the newest synced images in its scope.
func (p *Pipeline) VerifySample(ctx context.Context, spec trust.Policy) (samples []Sample, ok bool, message string, err error) {
	v, err := trust.Compile(spec)
	if err != nil {
		return nil, false, err.Error(), nil
	}
	rows, err := p.Store.RecentImages(ctx)
	if err != nil {
		return nil, false, "", err
	}
	seen := map[string]bool{}
	good := 0
	for _, r := range rows {
		if len(samples) == maxSamples {
			break
		}
		reg, err := p.Store.RegistryByID(ctx, r.RegistryID)
		if err != nil {
			return nil, false, "", err
		}
		conn, err := registry.Decode(reg.Connection)
		if err != nil {
			return nil, false, "", err
		}
		name := registry.Image(conn, r.Repository)
		// Different images say more than five versions of one.
		if !v.InScope(name) || seen[name] {
			continue
		}
		seen[name] = true
		smp := Sample{Image: name + ":" + r.Tag}
		if err := p.sample(ctx, v, reg, r.Repository, r.Digest); err != nil {
			smp.Detail = registry.Reason(err)
		} else {
			smp.OK, smp.Detail = true, "verified"
			good++
		}
		samples = append(samples, smp)
	}
	switch {
	case len(samples) == 0:
		return samples, false, "no synced image is in scope, so the policy cannot be tried", nil
	case spec.Enforcement == trust.Required && good < len(samples):
		return samples, false, "some images in scope do not satisfy the policy, and would be blocked", nil
	case good == 0:
		return samples, false, "no image in scope satisfies the policy", nil
	}
	return samples, true, "", nil
}

func (p *Pipeline) sample(ctx context.Context, v *trust.Verifier, reg gen.Registry, repository, dig string) error {
	res, err := p.Conn.ResolveWith(ctx, reg, 128<<20)
	if err != nil {
		return err
	}
	s := source{p, reg, res, repository}
	if res.Helm() {
		return trust.ErrUnsigned
	}
	raw, kind, err := s.manifest(ctx, dig)
	if err != nil {
		return err
	}
	v.Enforcement = trust.Required
	_, err = s.verify(ctx, map[string]*trust.Verifier{"policy": v}, ocispec.Descriptor{MediaType: kind, Digest: digest.Digest(dig), Size: int64(len(raw))})
	return err
}

// --- referrers of our own

// report is what the scan said when the image was pushed, and why it passed.
type report struct {
	Image    string            `json:"image"`
	Digest   string            `json:"digest"`
	Platform string            `json:"platform"`
	Scanned  time.Time         `json:"scannedAt"`
	Feeds    json.RawMessage   `json:"databases"`
	Findings []reportFinding   `json:"findings"`
	Checks   []scan.Misconfig  `json:"misconfigurations,omitempty"`
	Extra    map[string]string `json:"notes,omitempty"`
}

type reportFinding struct {
	scan.Finding
	Severity string `json:"severity"`
	Accepted bool   `json:"accepted,omitempty"`
}

// attach stores the SBOMs and the scan report next to a platform image.
func (p *Pipeline) attach(ctx context.Context, repo *target.Repo, pl *plan, img gen.Image, subject ocispec.Descriptor) error {
	for format, kind := range map[string]string{"spdx": "application/spdx+json", "cyclonedx": "application/vnd.cyclonedx+json"} {
		raw, err := p.Store.SBOM(ctx, gen.SBOMParams{ImageID: img.ID, Format: format})
		if db.IsNotFound(err) {
			continue // charts have none
		} else if err != nil {
			return err
		}
		b, err := Unpack(raw)
		if err != nil {
			return err
		}
		if _, err := repo.Attach(ctx, subject, kind, b, nil); err != nil {
			return err
		}
	}
	if img.ScanID == nil {
		return errors.New("the image was not scanned")
	}
	sc, err := p.Store.ScanByID(ctx, *img.ScanID)
	if err != nil {
		return err
	}
	var in gate.Input
	if err := p.accept(ctx, p.Store.Queries, pl.rule, pl.item.Repository, &in); err != nil {
		return err
	}
	rep := report{Image: pl.reg.Alias + "/" + img.Repository, Digest: img.Digest, Platform: img.Platform, Scanned: sc.CreatedAt.UTC(), Feeds: sc.Feeds, Findings: []reportFinding{}}
	var fs []scan.Finding
	if err := errors.Join(json.Unmarshal(sc.Findings, &fs), json.Unmarshal(sc.Misconfigs, &rep.Checks)); err != nil {
		return err
	}
	for _, f := range fs {
		rep.Findings = append(rep.Findings, reportFinding{f, f.Severity.String(), f.Severity >= scan.High && in.Accepted(f)})
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	_, err = repo.Attach(ctx, subject, ReportType, raw, map[string]string{ocispec.AnnotationCreated: rep.Scanned.Format(time.RFC3339)})
	return err
}

// --- images

// images plans what an image's push consists of, following the rule's
// architecture filter: without one the whole index, with one the platforms.
func (s source) entries(pl *plan, children []child, raws map[string][]byte, root []byte, rootKind string, filtered bool) error {
	if rootKind == mediatype.OCI1Manifest || rootKind == mediatype.Docker2Manifest || !filtered {
		return pl.add(rootKind, root, pl.item.Tag)
	}
	if len(children) == 1 {
		return pl.add(children[0].mediaType, raws[children[0].digest], pl.item.Tag)
	}
	var platforms []string
	for _, c := range children {
		platforms = append(platforms, c.platform)
	}
	for i, x := range suffixes(platforms) {
		if err := pl.add(children[i].mediaType, raws[children[i].digest], pl.item.Tag+"-"+x); err != nil {
			return err
		}
	}
	return nil
}

// attestations lists an index's entries that are data about images. They are
// pushed with the index, so each must be nothing more than that.
func (s source) attestations(ctx context.Context, root []byte) ([]child, error) {
	var idx index
	if err := json.Unmarshal(root, &idx); err != nil {
		return nil, refused{"failed", "the image index is not readable"}
	}
	var out []child
	for _, m := range idx.Manifests {
		if m.Platform == nil || m.Platform.OS != "unknown" {
			continue
		}
		raw, kind, err := s.manifest(ctx, m.Digest)
		if err != nil {
			return nil, err
		}
		var man manifest
		if kind != mediatype.OCI1Manifest || json.Unmarshal(raw, &man) != nil {
			return nil, refused{"failed", "the image index holds something that cannot be scanned"}
		}
		for _, l := range man.Layers {
			if l.MediaType != "application/vnd.in-toto+json" {
				return nil, refused{"failed", "an attestation in the image index holds something else"}
			}
		}
		out = append(out, child{m.Digest, "unknown/unknown", kind})
		if len(out) > maxPlatforms {
			return nil, refused{"failed", "the image has too many attestations"}
		}
	}
	return out, nil
}

// upload pushes everything but the tags.
func (s source) upload(ctx context.Context, repo *target.Repo, pl *plan, held []*held, rows map[string]gen.Image) error {
	for _, h := range held {
		raw, _, blobs, _, err := s.blobs(ctx, child{digest: h.dig})
		if err != nil {
			return err
		}
		for _, b := range blobs {
			if b.Digest == h.dig {
				continue
			}
			d := ocispec.Descriptor{MediaType: "application/octet-stream", Digest: digest.Digest(b.Digest), Size: b.Size}
			if err := repo.Blob(ctx, d, func() (io.ReadCloser, error) { return h.img.Open(b.Digest) }); err != nil {
				return err
			}
		}
		desc, err := repo.Manifest(ctx, h.mediaType, raw)
		if err != nil {
			return err
		}
		if img, ok := rows[h.dig]; ok {
			if err := s.p.attach(ctx, repo, pl, img, desc); err != nil {
				return err
			}
		}
	}
	return s.finish(ctx, repo, pl)
}

// finish pushes the manifests that get tags, and upstream's signatures on them.
func (s source) finish(ctx context.Context, repo *target.Repo, pl *plan) error {
	for _, e := range pl.entries {
		if _, err := repo.Manifest(ctx, e.desc.MediaType, e.raw); err != nil {
			return err
		}
		if pl.repackaged {
			continue // what upstream signed is not what is pushed
		}
		list, err := s.attached(ctx, e.desc.Digest.String())
		if err != nil {
			return err
		}
		for _, a := range list {
			if err := a.copyTo(ctx, s, repo, e.desc); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s source) takePull(ctx context.Context) error {
	wait, err := registry.TakePull(ctx, s.p.Store, s.reg.ID, s.reg.RateLimitPerHour)
	if err == nil && wait > 0 {
		err = Wait{wait, "waiting for the registry's pull limit"}
	}
	return err
}
