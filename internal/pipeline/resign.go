// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/registry"
	"ocisync/internal/signing"
)

// Resign gives everything in the internal registry the active key's signature,
// by digest and without a pull. Content it vouches for was signed by us before.
// While signing is off nothing is signed, this included.
func (p *Pipeline) Resign(ctx context.Context) error {
	set, err := p.Store.PlatformSettings(ctx)
	if err != nil || !set.SignImages {
		return err
	}
	key, err := p.Store.ActiveSigningKey(ctx)
	if db.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	chain, err := signing.ParseChain(key.Chain, time.Now())
	if err != nil {
		return err
	}
	signer, err := p.Signers.Signer(signing.Key{Source: key.Source, Ref: key.Ref, Chain: chain})
	if err != nil {
		return err
	}
	after := gen.SignedDigestsParams{}
	failed := 0
	for {
		rows, err := p.Store.SignedDigests(ctx, after)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			after.AfterDestination, after.AfterDigest = r.Destination, r.Digest
			err := p.resign(ctx, r, key, func(ctx context.Context, d ocispec.Descriptor) (string, error) {
				repo, err := p.Target.Repo(r.Destination)
				if err != nil {
					return "", err
				}
				have, err := repo.Digest(ctx, r.Digest)
				if err != nil || have == "" {
					return "", err
				}
				// A row is only a claim. Sign again only what a key of ours is
				// seen to have signed.
				old, err := p.Store.SigningKeyByID(ctx, r.KeyID)
				if err != nil {
					return "", err
				}
				oldChain, err := signing.ParseStored(old.Chain)
				if err != nil {
					return "", err
				}
				if err := repo.VerifyOld(ctx, r.Digest, r.Signature, oldChain); err != nil {
					return "", fmt.Errorf("its signature cannot be verified: %w", err)
				}
				return repo.Sign(ctx, d, signer, chain)
			})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, errRotated) {
				return nil // the next rotation's own job continues, or that of turning signing on
			}
			if err != nil {
				failed++
				slog.ErrorContext(ctx, "not signed again", "image", r.Destination+"@"+r.Digest, "reason", registry.Reason(err))
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d image(s) could not be signed again", failed)
	}
	return nil
}

var errRotated = errors.New("the signing key was rotated")

func (p *Pipeline) resign(ctx context.Context, r gen.Signature, key gen.SigningKey, sign func(context.Context, ocispec.Descriptor) (string, error)) error {
	return p.Store.InTxRaw(ctx, func(_ pgx.Tx, q *gen.Queries) error {
		if err := q.LockSigningShared(ctx); err != nil {
			return err
		}
		if set, err := q.PlatformSettings(ctx); err != nil || !set.SignImages {
			return errRotated
		}
		if k, err := q.ActiveSigningKey(ctx); err != nil || k.ID != key.ID {
			return errRotated
		}
		id, err := sign(ctx, ocispec.Descriptor{MediaType: r.MediaType, Digest: digest.Digest(r.Digest), Size: r.Size})
		if err != nil {
			return err
		}
		if id == "" {
			return q.MissDigest(ctx, gen.MissDigestParams{Destination: r.Destination, Digest: r.Digest})
		}
		return q.SaveSignature(ctx, gen.SaveSignatureParams{Destination: r.Destination, Digest: r.Digest, KeyID: key.ID, MediaType: r.MediaType, Size: r.Size, Signature: id})
	})
}

// Reconcile compares the record with the internal registry. An error is not
// absence: only a clear "not found" marks something as gone.
func (p *Pipeline) Reconcile(ctx context.Context) error {
	d := gen.LiveDigestsParams{}
	for {
		rows, err := p.Store.LiveDigests(ctx, d)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			d.AfterDestination, d.AfterDigest = r.Destination, r.Digest
			have, err := p.lookup(ctx, r.Destination, r.Digest)
			if err != nil {
				return err
			}
			if have == "" {
				if err := p.Store.MissDigest(ctx, gen.MissDigestParams{Destination: r.Destination, Digest: r.Digest}); err != nil {
					return err
				}
			}
		}
	}
	t := gen.LiveTagsParams{}
	for {
		rows, err := p.Store.LiveTags(ctx, t)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		for _, r := range rows {
			t.AfterDestination, t.AfterTag = r.Destination, r.Tag
			have, err := p.lookup(ctx, r.Destination, r.Tag)
			if err != nil {
				return err
			}
			if have != r.Digest {
				if have != "" {
					slog.WarnContext(ctx, "a tag in the internal registry was moved by someone else", "image", r.Destination+":"+r.Tag, "digest", have)
				}
				if err := p.Store.MissTag(ctx, gen.MissTagParams{Destination: r.Destination, Tag: r.Tag, Digest: r.Digest}); err != nil {
					return err
				}
			}
		}
	}
}

func (p *Pipeline) lookup(ctx context.Context, destination, reference string) (string, error) {
	repo, err := p.Target.Repo(destination)
	if err != nil {
		return "", err
	}
	return repo.Digest(ctx, reference)
}
