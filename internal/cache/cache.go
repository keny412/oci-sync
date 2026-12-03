// SPDX-License-Identifier: Apache-2.0

// Package cache keeps pulled layers for a while, so they are not pulled again.
// It is bounded by a quota and a retention, and is never served as a registry.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/google/uuid"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
)

// Blob is a content-addressed file.
type Blob struct {
	Digest string
	Size   int64
}

var (
	ErrQuota  = errors.New("the image does not fit in the cache quota")
	ErrDigest = errors.New("the content does not match its digest")

	digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// Cache is used by one builder at a time.
type Cache struct {
	dir   string
	store *db.Store
	locks keyed
}

// Open prepares the directory and drops whatever a crash left behind: images
// half pulled, and files or rows without their counterpart.
func Open(ctx context.Context, dir string, store *db.Store) (*Cache, error) {
	c := &Cache{dir: dir, store: store}
	for _, d := range []string{c.blobs(), c.tmp()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := clear(c.tmp()); err != nil {
		return nil, err
	}
	if err := store.ReleaseAllCacheImages(ctx); err != nil {
		return nil, err
	}
	ids, err := store.IncompleteCacheImages(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.remove(ctx, ids); err != nil {
		return nil, err
	}
	return c, c.reconcile(ctx)
}

func (c *Cache) blobs() string { return filepath.Join(c.dir, "blobs", "sha256") }
func (c *Cache) tmp() string   { return filepath.Join(c.dir, "tmp") }
func (c *Cache) path(digest string) string {
	return filepath.Join(c.blobs(), digest[len("sha256:"):])
}

func clear(dir string) error {
	list, err := os.ReadDir(dir)
	for _, e := range list {
		err = errors.Join(err, os.RemoveAll(filepath.Join(dir, e.Name())))
	}
	return err
}

// reconcile makes the directory and the database agree.
func (c *Cache) reconcile(ctx context.Context) error {
	rows, err := c.store.ListCacheBlobs(ctx)
	if err != nil {
		return err
	}
	known := map[string]int64{}
	for _, r := range rows {
		known[r.Digest[len("sha256:"):]] = r.Size
	}
	files, err := os.ReadDir(c.blobs())
	if err != nil {
		return err
	}
	for _, f := range files {
		size, ok := known[f.Name()]
		info, err := f.Info()
		if err == nil && ok && info.Size() == size {
			delete(known, f.Name())
			continue
		}
		if err := os.Remove(filepath.Join(c.blobs(), f.Name())); err != nil {
			return err
		}
	}
	if len(known) == 0 {
		return nil
	}
	// Some blob is gone, so no cached image can be trusted to be whole.
	return c.Purge(ctx)
}

// Image is one platform image in the cache, held until Release or Discard.
type Image struct {
	ID    uuid.UUID
	c     *Cache
	blobs []Blob
}

// Hold reserves room for an image and protects it from eviction. Blobs must
// list its manifest, config and layers.
func (c *Cache) Hold(ctx context.Context, registry uuid.UUID, repository, digest string, blobs []Blob) (*Image, error) {
	unique := map[string]int64{}
	var need int64
	for _, b := range blobs {
		if !digestRE.MatchString(b.Digest) || b.Size < 0 {
			return nil, ErrDigest
		}
		if _, dup := unique[b.Digest]; !dup {
			unique[b.Digest] = b.Size
			need += b.Size
		}
	}
	img := &Image{c: c, blobs: blobs}
	err := c.locked(ctx, func(q *gen.Queries) error {
		set, err := q.CacheSettings(ctx)
		if err != nil {
			return err
		}
		quota := int64(set.CacheQuotaGb) << 30
		if need > quota {
			return ErrQuota
		}
		row, err := q.AddCacheImage(ctx, gen.AddCacheImageParams{RegistryID: registry, Repository: repository, Digest: digest})
		if err != nil {
			return err
		}
		img.ID = row.ID
		for d, size := range unique {
			if err := q.AddCacheBlob(ctx, gen.AddCacheBlobParams{Digest: d, Size: size}); err != nil {
				return err
			}
			if err := q.LinkCacheBlob(ctx, gen.LinkCacheBlobParams{ImageID: row.ID, Digest: d}); err != nil {
				return err
			}
		}
		// Files cannot be rolled back, so make sure it will fit before dropping any.
		if floor, err := q.CacheFloor(ctx); err != nil {
			return err
		} else if floor > quota {
			return ErrQuota // too much is in use right now
		}
		// Oldest first. Layers a newer image still uses survive, because a blob
		// is dropped only with its last image.
		for {
			used, err := q.CacheUsed(ctx)
			if err != nil || used <= quota {
				return err
			}
			old, err := q.OldestCacheImage(ctx, row.ID)
			if err != nil {
				return err
			}
			if err := c.drop(ctx, q, old.ID); err != nil {
				return err
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return img, nil
}

func (c *Cache) locked(ctx context.Context, fn func(*gen.Queries) error) error {
	return c.store.InTx(ctx, func(q *gen.Queries) error {
		if err := q.CacheLock(ctx); err != nil {
			return err
		}
		return fn(q)
	})
}

// drop removes an image and the blobs only it used. Files go before the commit:
// if that fails the rows return, and reconcile notices at the next start.
func (c *Cache) drop(ctx context.Context, q *gen.Queries, id uuid.UUID) error {
	n, err := q.DeleteCacheImage(ctx, id)
	if err != nil || n == 0 {
		return err
	}
	gone, err := q.DropUnusedBlobs(ctx)
	if err != nil {
		return err
	}
	for _, d := range gone {
		if err := os.Remove(c.path(d)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (c *Cache) remove(ctx context.Context, ids []uuid.UUID) error {
	for _, id := range ids {
		if err := c.locked(ctx, func(q *gen.Queries) error { return c.drop(ctx, q, id) }); err != nil {
			return err
		}
	}
	return nil
}

// Fetch opens a blob for download.
type Fetch func(ctx context.Context, b Blob) (io.ReadCloser, error)

// Fill downloads what is missing. Content is stored only once it matched its
// digest and size.
func (i *Image) Fill(ctx context.Context, fetch Fetch) error {
	var hits, misses, saved int64
	for _, b := range i.blobs {
		hit, err := i.c.ensure(ctx, b, fetch)
		if err != nil {
			return err
		}
		if hit {
			hits, saved = hits+1, saved+b.Size
		} else {
			misses++
		}
	}
	if err := i.c.store.CountCacheUse(ctx, gen.CountCacheUseParams{Hits: hits, Misses: misses, BytesSaved: saved}); err != nil {
		return err
	}
	return i.c.store.CompleteCacheImage(ctx, i.ID)
}

func (c *Cache) ensure(ctx context.Context, b Blob, fetch Fetch) (hit bool, err error) {
	defer c.locks.lock(b.Digest)()
	path := c.path(b.Digest)
	if st, err := os.Stat(path); err == nil && st.Size() == b.Size {
		return true, nil
	}
	r, err := fetch(ctx, b)
	if err != nil {
		return false, err
	}
	defer r.Close()
	f, err := os.CreateTemp(c.tmp(), "blob-")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, b.Size+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return false, err
	}
	if n != b.Size || "sha256:"+hex.EncodeToString(h.Sum(nil)) != b.Digest {
		return false, ErrDigest
	}
	return false, os.Rename(f.Name(), path)
}

// Open reads a blob of the image.
func (i *Image) Open(digest string) (io.ReadCloser, error) { return os.Open(i.c.path(digest)) }

// Layout makes an OCI layout directory that holds only this image. Its blobs
// are a link to the shared directory. Call the returned function to remove it.
func (i *Image) Layout(mediaType, digest string, size int64) (string, func(), error) {
	dir, err := os.MkdirTemp(i.c.tmp(), "layout-")
	if err != nil {
		return "", nil, err
	}
	done := func() { _ = os.RemoveAll(dir) }
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{{"mediaType": mediaType, "digest": digest, "size": size}}})
	if err == nil {
		err = errors.Join(os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600),
			os.WriteFile(filepath.Join(dir, "index.json"), index, 0o600),
			os.Symlink(filepath.Dir(i.c.blobs()), filepath.Join(dir, "blobs")))
	}
	if err != nil {
		done()
		return "", nil, err
	}
	return dir, done, nil
}

// Release keeps the image in the cache, and lets it be evicted.
func (i *Image) Release(ctx context.Context) error {
	return i.c.store.ReleaseCacheImage(context.WithoutCancel(ctx), i.ID)
}

// Discard removes the image now, unless someone else is using it.
func (i *Image) Discard(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	if err := i.Release(ctx); err != nil {
		return err
	}
	return i.c.remove(ctx, []uuid.UUID{i.ID})
}

// Forget removes an image by name. It does nothing when it is not cached.
func (c *Cache) Forget(ctx context.Context, registry uuid.UUID, repository, digest string) error {
	row, err := c.store.CacheImage(ctx, gen.CacheImageParams{RegistryID: registry, Repository: repository, Digest: digest})
	if db.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	return c.remove(ctx, []uuid.UUID{row.ID})
}

// Cleanup deletes images older than the retention, and shrinks to the quota,
// which may have been lowered.
func (c *Cache) Cleanup(ctx context.Context) error {
	set, err := c.store.CacheSettings(ctx)
	if err != nil {
		return err
	}
	ids, err := c.store.ExpiredCacheImages(ctx, set.CacheRetentionDays)
	if err != nil {
		return err
	}
	if err := c.remove(ctx, ids); err != nil {
		return err
	}
	for {
		used, err := c.store.CacheUsed(ctx)
		if err != nil || used <= int64(set.CacheQuotaGb)<<30 {
			return err
		}
		old, err := c.store.OldestCacheImage(ctx, uuid.Nil)
		if db.IsNotFound(err) {
			return nil
		} else if err != nil {
			return err
		}
		if err := c.remove(ctx, []uuid.UUID{old.ID}); err != nil {
			return err
		}
	}
}

// Purge deletes every image that is not in use.
func (c *Cache) Purge(ctx context.Context) error {
	ids, err := c.store.IdleCacheImages(ctx)
	if err != nil {
		return err
	}
	return c.remove(ctx, ids)
}

// keyed locks one name at a time.
type keyed struct {
	mu sync.Mutex
	m  map[string]*entry
}

type entry struct {
	mu sync.Mutex
	n  int
}

func (k *keyed) lock(name string) (unlock func()) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*entry{}
	}
	e := k.m[name]
	if e == nil {
		e = &entry{}
		k.m[name] = e
	}
	e.n++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		if e.n--; e.n == 0 {
			delete(k.m, name)
		}
		k.mu.Unlock()
	}
}
