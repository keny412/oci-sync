package registry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/regclient/regclient"
	"github.com/regclient/regclient/scheme"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"

	"ocisync/internal/db/gen"
)

// Resolver answers questions about one registry within one run. It reuses
// connections and, for Helm, downloads the index once.
type Resolver struct {
	s    *session
	rc   *regclient.RegClient
	helm *helmIndex
}

type helmIndex struct{ charts map[string][]chartVersion }

type chartVersion struct {
	version, digest string
	created         time.Time
	urls            []string
}

// Resolve opens a registry for a run.
func (c *Connector) Resolve(ctx context.Context, r gen.Registry) (*Resolver, error) {
	return c.ResolveWith(ctx, r, maxRunBytes)
}

// ResolveWith sets the byte budget. Pulls have none: their size is checked
// against the manifest before anything is downloaded, and while it is.
func (c *Connector) ResolveWith(ctx context.Context, r gen.Registry, budget int64) (*Resolver, error) {
	conn, err := Decode(r.Connection)
	if err != nil {
		return nil, err
	}
	s, err := c.open(ctx, conn, r.SecretID, budget)
	if err != nil {
		return nil, err
	}
	out := &Resolver{s: s, rc: s.regclient()}
	if conn.Type == Helm {
		idx, err := s.index(ctx)
		if err != nil {
			return nil, err
		}
		out.helm = &helmIndex{map[string][]chartVersion{}}
		for name, vs := range idx.Entries {
			for _, v := range vs {
				out.helm.charts[name] = append(out.helm.charts[name], chartVersion{v.Version, v.Digest, v.Created, v.URLs})
			}
		}
	}
	return out, nil
}

// maxRunBytes bounds the metadata one run may download.
const maxRunBytes = 128 << 20

// Hosts lists the hosts contacted.
func (r *Resolver) Hosts() []string { return r.s.http.Hosts() }

// Tags lists one repository.
func (r *Resolver) Tags(ctx context.Context, repository string) ([]string, error) {
	if err := ValidRepository(r.s.conn.Type, repository); err != nil {
		return nil, &Failure{"not_found", err.Error()}
	}
	if r.helm == nil {
		tags, err := r.s.repoTags(ctx, repository)
		if err == nil && len(tags) > maxTags {
			err = &Failure{"error", fmt.Sprintf("more than %d tags", maxTags)}
		}
		return tags, err
	}
	vs, ok := r.helm.charts[repository]
	if !ok {
		return nil, &Failure{"not_found", "this chart is not in the repository"}
	}
	out := []string{}
	for _, v := range vs {
		out = append(out, v.version)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Repositories lists what the registry holds, for repository patterns. Many
// public registries, Docker Hub among them, do not allow it.
func (r *Resolver) Repositories(ctx context.Context) ([]string, error) {
	out := []string{}
	if r.helm != nil {
		for name := range r.helm.charts {
			out = append(out, name)
		}
	} else {
		last := ""
		for {
			list, err := r.rc.RepoList(ctx, r.s.conn.URL, regPage(last)...)
			if err != nil {
				return nil, &Failure{"denied", "this registry does not list its repositories, so a repository pattern cannot be used"}
			}
			page, err := list.GetRepos()
			if err != nil {
				return nil, err
			}
			// Stop on an empty page or one that does not advance.
			if len(page) == 0 || page[len(page)-1] == last {
				break
			}
			out = append(out, page...)
			last = page[len(page)-1]
			if len(out) > maxTags {
				return nil, &Failure{"error", fmt.Sprintf("more than %d repositories", maxTags)}
			}
			if len(page) < repoPage {
				break
			}
		}
	}
	out = slices.DeleteFunc(out, func(n string) bool { return ValidRepository(r.s.conn.Type, n) != nil })
	slices.Sort(out)
	return slices.Compact(out), nil
}

const repoPage = 1000

func regPage(last string) []scheme.RepoOpts {
	opts := []scheme.RepoOpts{scheme.WithRepoLimit(repoPage)}
	if last != "" {
		opts = append(opts, scheme.WithRepoLast(last))
	}
	return opts
}

// Digest resolves a tag with a HEAD request, which registries such as Docker
// Hub do not count as a pull. For a chart it is the archive's digest.
func (r *Resolver) Digest(ctx context.Context, repository, tag string) (string, error) {
	if r.helm != nil {
		for _, v := range r.helm.charts[repository] {
			if v.version == tag {
				if v.digest == "" {
					return "", &Failure{"error", "the chart index gives no digest for " + tag}
				}
				return "sha256:" + trimDigest(v.digest), nil
			}
		}
		return "", &Failure{"not_found", tag + " no longer exists"}
	}
	base, err := ref.New(r.s.conn.URL + "/" + repository)
	if err != nil {
		return "", err
	}
	m, err := r.rc.ManifestHead(ctx, base.SetTag(tag), regclient.WithManifestRequireDigest())
	if err != nil {
		return "", explain(err)
	}
	d := m.GetDescriptor().Digest
	if d.Validate() != nil || d.Algorithm().String() != "sha256" {
		return "", errors.New("the registry returned no sha256 digest")
	}
	return d.String(), nil
}

func trimDigest(d string) string {
	if len(d) > 7 && d[:7] == "sha256:" {
		return d[7:]
	}
	return d
}

// Created is when an image was built, or a chart published. For images it
// downloads a manifest, which counts as a pull.
func (r *Resolver) Created(ctx context.Context, repository, tag, digest string) (time.Time, error) {
	if r.helm != nil {
		for _, v := range r.helm.charts[repository] {
			if v.version == tag {
				return v.created, nil
			}
		}
		return time.Time{}, &Failure{"not_found", tag + " no longer exists"}
	}
	base, err := ref.New(r.s.conn.URL + "/" + repository)
	if err != nil {
		return time.Time{}, err
	}
	m, err := r.rc.ManifestGet(ctx, base.SetDigest(digest))
	if err != nil {
		return time.Time{}, explain(err)
	}
	if m.IsList() {
		idx, ok := m.(manifest.Indexer)
		if !ok {
			return time.Time{}, errors.New("unsupported manifest")
		}
		list, err := idx.GetManifestList()
		if err != nil {
			return time.Time{}, err
		}
		// Skip attestations, which have no real platform.
		list = slices.DeleteFunc(slices.Clone(list), func(d descriptor.Descriptor) bool { return d.Platform != nil && d.Platform.OS == "unknown" })
		if len(list) == 0 {
			return time.Time{}, errors.New("the image index is empty")
		}
		if m, err = r.rc.ManifestGet(ctx, base.SetDigest(list[0].Digest.String())); err != nil {
			return time.Time{}, explain(err)
		}
	}
	img, ok := m.(manifest.Imager)
	if !ok {
		return time.Time{}, errors.New("not an image")
	}
	cfg, err := img.GetConfig()
	if err != nil {
		return time.Time{}, err
	}
	blob, err := r.rc.BlobGetOCIConfig(ctx, base, cfg)
	if err != nil {
		return time.Time{}, explain(err)
	}
	if t := blob.GetConfig().Created; t != nil {
		return *t, nil
	}
	// Reproducible builds may leave it out. The zero time is "very old", so a
	// maximum age never lets an undated image through.
	return time.Unix(0, 0).UTC(), nil
}
