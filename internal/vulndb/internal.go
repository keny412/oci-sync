// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	"github.com/regclient/regclient"
	"github.com/regclient/regclient/config"
	"github.com/regclient/regclient/scheme/reg"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/mediatype"
	"github.com/regclient/regclient/types/ref"
)

const (
	artifactType = "application/vnd.ocisync.feed.v1"
	titleKey     = "org.opencontainers.image.title"
	emptyConfig  = "{}"
)

// Internal is the internal registry, as far as feeds are concerned.
type Internal struct {
	Host, Project, User, Password string
	Client                        *http.Client
}

func newClient(host, user, pass string, c *http.Client) *regclient.RegClient {
	h := config.HostNewName(host)
	h.User, h.Pass = user, pass
	return regclient.New(regclient.WithConfigHost(*h), regclient.WithUserAgent("oci-sync"), regclient.WithRetryLimit(3),
		regclient.WithSlog(slog.New(slog.DiscardHandler)), regclient.WithRegOpts(reg.WithHTTPClient(c)))
}

func (i *Internal) open(feed string) (*regclient.RegClient, ref.Ref, error) {
	r, err := ref.New(i.Host + "/" + i.Project + "/" + feed)
	return newClient(i.Host, i.User, i.Password, i.Client), r, err
}

// Push stores a feed and moves "latest" to it. The previous version stays
// reachable as "previous".
func (i *Internal) Push(ctx context.Context, feed string, c *content) (string, error) {
	rc, r, err := i.open(feed)
	if err != nil {
		return "", err
	}
	type desc struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Size        int64             `json:"size"`
		Annotations map[string]string `json:"annotations,omitempty"`
	}
	var layers []desc
	for _, f := range c.files {
		d, err := put(ctx, rc, r, f.path)
		if err != nil {
			return "", err
		}
		layers = append(layers, desc{"application/octet-stream", d.Digest.String(), d.Size, map[string]string{titleKey: f.name}})
	}
	cfg, err := rc.BlobPut(ctx, r, descriptor.Descriptor{Digest: digest.FromString(emptyConfig), Size: int64(len(emptyConfig))}, strings.NewReader(emptyConfig))
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediatype.OCI1Manifest, "artifactType": artifactType,
		"config": desc{"application/vnd.oci.empty.v1+json", cfg.Digest.String(), int64(len(emptyConfig)), nil}, "layers": layers,
		"annotations": map[string]string{"dev.ocisync.updated": c.updated.UTC().Format(time.RFC3339), "dev.ocisync.records": fmt.Sprint(c.records)}})
	if err != nil {
		return "", err
	}
	d := descriptor.Descriptor{MediaType: mediatype.OCI1Manifest, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
	m, err := manifest.New(manifest.WithRaw(raw), manifest.WithDesc(d))
	if err != nil {
		return "", err
	}
	if old, err := rc.ManifestGet(ctx, r.SetTag("latest")); err == nil && old.GetDescriptor().Digest != d.Digest {
		if err := rc.ManifestPut(ctx, r.SetTag("previous"), old); err != nil {
			return "", err
		}
	}
	// The version's own tag keeps it from garbage collection while it is in use.
	if err := rc.ManifestPut(ctx, r.SetTag("v-"+d.Digest.Encoded()[:32]), m); err != nil {
		return "", err
	}
	return d.Digest.String(), rc.ManifestPut(ctx, r.SetTag("latest"), m)
}

func put(ctx context.Context, rc *regclient.RegClient, r ref.Ref, path string) (descriptor.Descriptor, error) {
	f, err := os.Open(path)
	if err != nil {
		return descriptor.Descriptor{}, err
	}
	defer f.Close()
	d, err := digest.FromReader(f)
	if err != nil {
		return descriptor.Descriptor{}, err
	}
	st, err := f.Stat()
	if err != nil {
		return descriptor.Descriptor{}, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return descriptor.Descriptor{}, err
	}
	want := descriptor.Descriptor{Digest: d, Size: st.Size()}
	_, err = rc.BlobPut(ctx, r, want, f)
	return want, err
}

// Pull downloads exactly the given version.
func (i *Internal) Pull(ctx context.Context, feed, version, dir string) ([]file, error) {
	rc, r, err := i.open(feed)
	if err != nil {
		return nil, err
	}
	m, err := rc.ManifestGet(ctx, r.SetDigest(version))
	if err != nil {
		return nil, err
	}
	raw, err := m.RawBody()
	if err != nil {
		return nil, err
	}
	if digest.FromBytes(raw).String() != version {
		return nil, errors.New("the internal registry returned another version")
	}
	img, ok := m.(manifest.Imager)
	if !ok {
		return nil, errors.New("not a feed")
	}
	layers, err := img.GetLayers()
	if err != nil {
		return nil, err
	}
	var out []file
	for _, l := range layers {
		name := l.Annotations[titleKey]
		if !plain.MatchString(name) {
			return nil, errors.New("a file has an unexpected name")
		}
		path := filepath.Join(dir, name)
		if err := saveBlob(ctx, rc, r, l, path); err != nil {
			return nil, err
		}
		out = append(out, file{name, path})
	}
	return out, nil
}

// saveBlob downloads a blob and proves it is the one described.
func saveBlob(ctx context.Context, rc *regclient.RegClient, r ref.Ref, d descriptor.Descriptor, path string) error {
	d.URLs = nil // never follow foreign URLs
	b, err := rc.BlobGet(ctx, r, d)
	if err != nil {
		return err
	}
	defer b.Close()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	v := d.Digest.Verifier()
	n, err := io.Copy(io.MultiWriter(f, v), io.LimitReader(b, d.Size+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if n != d.Size || !v.Verified() {
		return errors.New("a file does not match its digest")
	}
	return nil
}
