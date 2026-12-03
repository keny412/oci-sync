// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ocisync/internal/dbtest"
)

type rig struct {
	*Cache
	t     *testing.T
	owner string
	reg   uuid.UUID
	data  map[string][]byte
	pulls atomic.Int32
}

func newRig(t *testing.T) *rig {
	store, owner := dbtest.New(t)
	c, err := Open(context.Background(), t.TempDir(), store)
	if err != nil {
		t.Fatal(err)
	}
	return &rig{Cache: c, t: t, owner: owner, reg: uuid.New(), data: map[string][]byte{}}
}

// blob declares content. The declared size may be huge: only the quota
// arithmetic sees it.
func (r *rig) blob(content string) Blob {
	d := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(content)))
	r.data[d] = []byte(content)
	return Blob{d, int64(len(content))}
}

func (r *rig) fetch(_ context.Context, b Blob) (io.ReadCloser, error) {
	r.pulls.Add(1)
	return io.NopCloser(bytes.NewReader(r.data[b.Digest])), nil
}

func (r *rig) sql(q string, args ...any) {
	r.t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, r.owner)
	if err != nil {
		r.t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, q, args...); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) add(name string, blobs ...Blob) *Image {
	r.t.Helper()
	img, err := r.Hold(context.Background(), r.reg, name, blobs[0].Digest, blobs)
	if err == nil {
		err = img.Fill(context.Background(), r.fetch)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return img
}

func (r *rig) has(b Blob) bool {
	_, err := os.Stat(r.path(b.Digest))
	return err == nil
}

func (r *rig) images() []string {
	rows, err := r.store.Pool.Query(context.Background(), "SELECT repository FROM cache_images ORDER BY repository")
	if err != nil {
		r.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		r.t.Fatal(err)
	}
	return out
}

var bg = context.Background()

func TestLayersAreShared(t *testing.T) {
	r := newRig(t)
	base, a, b := r.blob("base layer"), r.blob("a"), r.blob("b")
	ia := r.add("a", a, base)
	ib := r.add("b", b, base)
	if n := r.pulls.Load(); n != 3 {
		t.Errorf("%d downloads for 3 distinct blobs", n)
	}
	st, err := r.store.CacheStats(bg)
	if err != nil || st.Hits != 1 || st.Misses != 3 || st.BytesSaved != base.Size || st.Used != base.Size+a.Size+b.Size || st.Images != 2 {
		t.Errorf("%+v %v", st, err)
	}
	// A blocked image goes at once. A layer another image uses stays.
	if err := ia.Discard(bg); err != nil || r.has(a) || !r.has(base) || !r.has(b) {
		t.Errorf("%v %v %v %v", err, r.has(a), r.has(base), r.has(b))
	}
	if err := ib.Discard(bg); err != nil || r.has(base) {
		t.Error("the last image left its layers behind")
	}
}

func TestContentIsVerified(t *testing.T) {
	r := newRig(t)
	good := r.blob("good content")
	for name, body := range map[string]string{"other": "evil content", "longer": "good content!", "shorter": "good", "empty": ""} {
		img, err := r.Hold(bg, r.reg, name, good.Digest, []Blob{good})
		if err != nil {
			t.Fatal(err)
		}
		err = img.Fill(bg, func(context.Context, Blob) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil })
		if !errors.Is(err, ErrDigest) || r.has(good) {
			t.Errorf("%s: %v, stored %v", name, err, r.has(good))
		}
		_ = img.Discard(bg)
	}
	for _, d := range []string{"", "sha256:x", "sha256:../../etc/passwd", "sha512:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("A", 64)} {
		if _, err := r.Hold(bg, r.reg, "x", d, []Blob{{d, 1}}); !errors.Is(err, ErrDigest) {
			t.Errorf("%q: %v", d, err)
		}
	}
	if _, err := r.Hold(bg, r.reg, "x", good.Digest, []Blob{{good.Digest, -1}}); !errors.Is(err, ErrDigest) {
		t.Errorf("negative size: %v", err)
	}
	left, _ := os.ReadDir(r.tmp())
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

const gb = 1 << 30

// big declares a size without the bytes, by putting rows in directly.
func (r *rig) big(name string, gbs int64, age time.Duration, shared ...Blob) Blob {
	b := Blob{fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("big "+name))), gbs * gb}
	_ = os.WriteFile(r.path(b.Digest), []byte("x"), 0o600)
	r.sql("INSERT INTO cache_blobs VALUES ($1, $2) ON CONFLICT DO NOTHING", b.Digest, b.Size)
	r.sql("INSERT INTO cache_images (registry_id, repository, digest, pulled_at, complete, in_use) VALUES ($1, $2, $3, now() - $4::interval, true, 0)", r.reg, name, b.Digest, age.String())
	for _, l := range append(shared, b) {
		r.sql("INSERT INTO cache_image_blobs SELECT id, $2 FROM cache_images WHERE repository = $1", name, l.Digest)
	}
	return b
}

func TestQuotaEvictsOldestFirst(t *testing.T) {
	r := newRig(t)
	r.sql("UPDATE platform_settings SET cache_quota_gb = 10")
	old := r.big("1-oldest", 4, 3*time.Hour)
	mid := r.big("2-middle", 3, 2*time.Hour)
	recent := r.big("3-recent", 2, time.Hour)
	img, err := r.Hold(bg, r.reg, "new", mid.Digest, []Blob{{fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("n"))), 4 * gb}})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.images(); !slices.Equal(got, []string{"2-middle", "3-recent", "new"}) || r.has(old) || !r.has(mid) || !r.has(recent) {
		t.Errorf("%v", got)
	}
	// What is in use is never evicted, not even for something new.
	if _, err := r.Hold(bg, r.reg, "more", old.Digest, []Blob{{old.Digest, 9 * gb}}); !errors.Is(err, ErrQuota) {
		t.Errorf("%v", err)
	}
	if got := r.images(); !slices.Equal(got, []string{"2-middle", "3-recent", "new"}) {
		t.Errorf("a refused image changed the cache: %v", got)
	}
	if !r.has(mid) || !r.has(recent) {
		t.Error("a refused image deleted files of images that are still listed")
	}
	if _, err := r.Hold(bg, r.reg, "huge", old.Digest, []Blob{{old.Digest, 11 * gb}}); !errors.Is(err, ErrQuota) {
		t.Errorf("%v", err)
	}
	_ = img.Release(bg)
	// Lowering the quota shrinks the cache at the next cleanup.
	r.sql("UPDATE platform_settings SET cache_quota_gb = 5")
	if err := r.Cleanup(bg); err != nil {
		t.Fatal(err)
	}
	if got := r.images(); !slices.Equal(got, []string{"new"}) {
		t.Errorf("%v", got)
	}
}

func TestEvictionKeepsSharedLayers(t *testing.T) {
	r := newRig(t)
	r.sql("UPDATE platform_settings SET cache_quota_gb = 10")
	base := Blob{fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("base"))), 3 * gb}
	_ = os.WriteFile(r.path(base.Digest), []byte("x"), 0o600)
	r.sql("INSERT INTO cache_blobs VALUES ($1, $2)", base.Digest, base.Size)
	a, b := r.big("a", 3, 2*time.Hour, base), r.big("b", 2, time.Hour, base)
	if _, err := r.Hold(bg, r.reg, "new", a.Digest, []Blob{{fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("n"))), 4 * gb}}); err != nil {
		t.Fatal(err)
	}
	if r.has(a) || !r.has(b) || !r.has(base) {
		t.Errorf("a=%v b=%v base=%v", r.has(a), r.has(b), r.has(base))
	}
}

func TestRetentionAndPurge(t *testing.T) {
	r := newRig(t)
	r.big("expired", 1, 8*24*time.Hour)
	kept := r.big("kept", 1, 6*24*time.Hour)
	held := r.add("held", r.blob("h"))
	r.sql("UPDATE cache_images SET pulled_at = now() - interval '30 days' WHERE repository = 'held'")
	if err := r.Cleanup(bg); err != nil {
		t.Fatal(err)
	}
	if got := r.images(); !slices.Equal(got, []string{"held", "kept"}) || !r.has(kept) {
		t.Errorf("%v", got)
	}
	if err := r.Purge(bg); err != nil {
		t.Fatal(err)
	}
	if got := r.images(); !slices.Equal(got, []string{"held"}) {
		t.Errorf("%v", got)
	}
	_ = held.Release(bg)
	if err := r.Purge(bg); err != nil || len(r.images()) != 0 {
		t.Error("purge left images")
	}
	if err := r.Forget(bg, r.reg, "nope", kept.Digest); err != nil {
		t.Error(err)
	}
}

func TestDiscardSparesOtherUsers(t *testing.T) {
	r := newRig(t)
	b := r.blob("shared by two projects")
	first, second := r.add("a", b), r.add("a", b)
	if err := first.Discard(bg); err != nil || !r.has(b) {
		t.Errorf("an image in use was deleted: %v", err)
	}
	if err := second.Discard(bg); err != nil || r.has(b) {
		t.Errorf("%v", err)
	}
}

func TestCrashRecovery(t *testing.T) {
	r := newRig(t)
	whole, half := r.blob("whole"), r.blob("half")
	r.add("whole", whole) // held: the crash comes before Release
	if _, err := r.Hold(bg, r.reg, "half", half.Digest, []Blob{half}); err != nil {
		t.Fatal(err)
	}
	stray := filepath.Join(r.blobs(), strings.Repeat("e", 64))
	_ = os.WriteFile(stray, []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(r.tmp(), "blob-1"), []byte("x"), 0o600)
	reopen := func() {
		t.Helper()
		c, err := Open(bg, r.dir, r.store)
		if err != nil {
			t.Fatal(err)
		}
		r.Cache = c
	}
	reopen()
	if got := r.images(); !slices.Equal(got, []string{"whole"}) || !r.has(whole) {
		t.Errorf("%v", got)
	}
	if _, err := os.Stat(stray); err == nil {
		t.Error("a stray file survived")
	}
	if left, _ := os.ReadDir(r.tmp()); len(left) != 0 {
		t.Error("temporary files survived")
	}
	// Damage on disk: the cache must not serve it.
	_ = os.WriteFile(r.path(whole.Digest), []byte("wh"), 0o600)
	reopen()
	if len(r.images()) != 0 || r.has(whole) {
		t.Error("a truncated blob survived")
	}
}

func TestConcurrentPulls(t *testing.T) {
	r := newRig(t)
	base := r.blob("base")
	var own []Blob
	for i := range 12 {
		own = append(own, r.blob(fmt.Sprint("own", i)))
	}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			img, err := r.Hold(bg, r.reg, fmt.Sprint("i", i), own[i].Digest, []Blob{own[i], base})
			if err == nil {
				err = img.Fill(bg, r.fetch)
			}
			if err != nil {
				t.Error(err)
				return
			}
			if i%2 == 0 {
				err = img.Discard(bg)
			} else {
				err = img.Release(bg)
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := len(r.images()); got != 6 || !r.has(base) {
		t.Errorf("%d images, base %v", got, r.has(base))
	}
	for i, b := range own {
		if r.has(b) != (i%2 == 1) {
			t.Errorf("image %d: %v", i, r.has(b))
		}
	}
}

func TestLayout(t *testing.T) {
	r := newRig(t)
	b := r.blob("manifest")
	img := r.add("a", b)
	dir, done, err := img.Layout("application/vnd.oci.image.manifest.v1+json", b.Digest, b.Size)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "blobs", "sha256", b.Digest[7:])); err != nil || string(got) != "manifest" {
		t.Errorf("%q %v", got, err)
	}
	done()
	if _, err := os.Stat(dir); err == nil || !r.has(b) {
		t.Error("removing a layout must remove only the layout")
	}
}
