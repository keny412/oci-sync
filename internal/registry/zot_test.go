// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/mediatype"
	"github.com/regclient/regclient/types/ref"

	"ocisync/internal/zottest"
)

func TestZot(t *testing.T) {
	host, ca := zottest.Start(t)
	conn := Connection{Type: OCI, URL: host, Auth: AuthBasic, Username: "u", Direct: true, CA: ca}
	c, m := connector()
	good := m.add("p")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := c.open(ctx, conn, good, 0)
	if err != nil {
		t.Fatal(err)
	}
	rc := s.regclient()
	r, err := ref.New(conn.URL + "/team/app")
	if err != nil {
		t.Fatal(err)
	}
	cfgDesc, err := rc.BlobPut(ctx, r, descriptor.Descriptor{Digest: godigest.FromString(config), Size: int64(len(config))}, strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[]}`,
		mediatype.OCI1Manifest, mediatype.OCI1ImageConfig, cfgDesc.Digest, len(config))
	man, err := manifest.New(manifest.WithRaw(raw), manifest.WithDesc(descriptor.Descriptor{MediaType: mediatype.OCI1Manifest, Digest: godigest.FromBytes(raw), Size: int64(len(raw))}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{}
	for i := range 25 {
		tag := fmt.Sprintf("1.%02d", i)
		want = append(want, tag)
		if err := rc.ManifestPut(ctx, r.SetTag(tag), man); err != nil {
			t.Fatal(err)
		}
	}

	tags, hosts, err := c.Tags(ctx, row(conn, good), "team/app")
	if err != nil || !slices.Equal(tags, want) || !slices.Equal(hosts, []string{conn.URL}) {
		t.Errorf("%v %v %v", tags, hosts, err)
	}
	var f *Failure
	if _, _, err := c.Tags(ctx, row(conn, good), "team/missing"); err == nil {
		t.Error("a missing repository listed tags")
	} else if f, _ = err.(*Failure); f == nil || f.Status != "not_found" {
		t.Errorf("missing: %v", err)
	}
	if _, _, err := c.Tags(ctx, row(conn, m.add("wrong")), "team/app"); err == nil {
		t.Error("a wrong password listed tags")
	} else if f, _ = err.(*Failure); f == nil || f.Status != "denied" {
		t.Errorf("wrong password: %v", err)
	}
	if steps, _, ok := c.Test(ctx, conn, good, "team/app"); !ok || len(steps) != 5 || steps[4].Status != "passed" {
		t.Errorf("%+v", steps)
	}
	if steps, _, ok := c.Test(ctx, conn, m.add("wrong"), ""); ok || steps[len(steps)-1].Name != "auth" {
		t.Errorf("%+v", steps)
	}

	res, err := c.Resolve(ctx, row(conn, good))
	if err != nil {
		t.Fatal(err)
	}
	if repos, err := res.Repositories(ctx); err != nil || !slices.Equal(repos, []string{"team/app"}) {
		t.Errorf("catalog: %v %v", repos, err)
	}
	d, err := res.Digest(ctx, "team/app", "1.07")
	if err != nil || d != man.GetDescriptor().Digest.String() {
		t.Errorf("digest: %s %v", d, err)
	}
	// This image's configuration has no build date, so it must count as old.
	if at, err := res.Created(ctx, "team/app", "1.07", d); err != nil || at.Year() != 1970 {
		t.Errorf("created: %v %v", at, err)
	}
	if _, err := res.Digest(ctx, "team/app", "gone"); err == nil {
		t.Error("a missing tag resolved")
	}

	// Phase 6 stores SBOMs and signatures as referrers, so the internal registry
	// must serve the Referrers API itself, not only the tag fallback.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+conn.URL+"/v2/team/app/referrers/"+man.GetDescriptor().Digest.String(), nil)
	req.SetBasicAuth("u", "p")
	resp, err := s.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != mediatype.OCI1ManifestList {
		t.Errorf("referrers: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}
