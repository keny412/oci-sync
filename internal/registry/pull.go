package registry

import (
	"context"
	"errors"
	"io"

	godigest "github.com/opencontainers/go-digest"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/ref"
)

// maxManifest is what registries themselves accept.
const maxManifest = 4 << 20

// Manifest fetches a manifest by digest, and proves it is that one.
func (r *Resolver) Manifest(ctx context.Context, repository, dig string) (raw []byte, mediaType string, err error) {
	base, err := ref.New(r.s.conn.URL + "/" + repository)
	if err != nil {
		return nil, "", err
	}
	m, err := r.rc.ManifestGet(ctx, base.SetDigest(dig))
	if err != nil {
		return nil, "", explain(err)
	}
	if raw, err = m.RawBody(); err != nil {
		return nil, "", err
	}
	if len(raw) > maxManifest || godigest.FromBytes(raw).String() != dig {
		return nil, "", errors.New("the manifest does not match its digest")
	}
	return raw, m.GetDescriptor().MediaType, nil
}

// Blob opens a blob for download. The caller verifies the content.
func (r *Resolver) Blob(ctx context.Context, repository, dig string, size int64) (io.ReadCloser, error) {
	base, err := ref.New(r.s.conn.URL + "/" + repository)
	if err != nil {
		return nil, err
	}
	// No URLs: foreign layers are never followed.
	b, err := r.rc.BlobGet(ctx, base, descriptor.Descriptor{Digest: godigest.Digest(dig), Size: size})
	if err != nil {
		return nil, explain(err)
	}
	return b, nil
}
