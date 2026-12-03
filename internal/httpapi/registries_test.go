// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/registry"
	"ocisync/internal/secrets"
)

// upstream is a registry that requires u:s3cret-pw and counts tag listings.
type upstream struct {
	*httptest.Server
	lists  atomic.Int32
	status atomic.Int32
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{}
	u.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pw, _ := r.BasicAuth(); user != "u" || pw != "s3cret-pw" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(401)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/tags/list") {
			u.lists.Add(1)
			if st := u.status.Load(); st != 0 {
				w.WriteHeader(int(st))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "x", "tags": []string{"1.0", "2.0"}})
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *upstream) host() string { return strings.TrimPrefix(u.URL, "https://") }

func (u *upstream) conn() oas.RegistryConnection {
	user := "u"
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: u.Certificate().Raw}))
	return oas.RegistryConnection{Type: "oci", Url: u.host(), Auth: "basic", Username: &user, Direct: true, Ca: &ca}
}

// builder starts a real builder, connected as the service role.
func (e *env) builder() {
	e.t.Helper()
	dec, err := secrets.NewHPKEDecrypter(e.priv)
	if err != nil {
		e.t.Fatal(err)
	}
	c, err := jobs.NewBuilder(e.store, &registry.Connector{Egress: (&egress.Factory{}).AllowLoopbackForTests(), Secrets: dec, Store: e.store}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = c.StopAndCancel(ctx)
	})
}

func eventually[T any](t *testing.T, what string, fn func() (T, bool)) T {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if v, ok := fn(); ok {
			return v
		}
	}
	t.Fatalf("timed out waiting for %s", what)
	panic("unreachable")
}

func (e *env) test(cred string, req oas.RegistryTestRequest) oas.RegistryTest {
	e.t.Helper()
	id := decode[oas.RegistryTest](e.t, e.must(202, cred, "POST", "/platform/registry-tests", req)).Id
	return eventually(e.t, "the connection test", func() (oas.RegistryTest, bool) {
		v := decode[oas.RegistryTest](e.t, e.must(200, cred, "GET", "/platform/registry-tests/"+id.String(), nil))
		return v, v.Status != "pending"
	})
}

// refused checks the status and the error code: several rules answer 409.
func (e *env) refused(status int, code, cred, method, path string, body any) {
	e.t.Helper()
	if got := decode[oas.Error](e.t, e.must(status, cred, method, path, body)).Code; got != code {
		e.t.Errorf("%s %s: code %q, want %q", method, path, got, code)
	}
}

func ptr[T any](v T) *T { return &v }

func create(test uuid.UUID, alias string) oas.CreateRegistryRequest {
	return oas.CreateRegistryRequest{TestId: test, Alias: alias, Name: "Registry " + alias, RateLimitPerHour: 100, MaxParallelPulls: 3}
}

func update(r oas.Registry, test *uuid.UUID) oas.UpdateRegistryRequest {
	return oas.UpdateRegistryRequest{Name: r.Name, RateLimitPerHour: r.RateLimitPerHour, MaxParallelPulls: r.MaxParallelPulls, Enabled: r.Enabled, TestId: test}
}

func TestRegistryLifecycle(t *testing.T) {
	e := newEnv(t)
	e.builder()
	up := newUpstream(t)
	bg := e.login("breakglass")
	e.must(204, bg, "PUT", "/platform/roles/platform_admin/adam", nil)
	adam := e.login("adam")

	conn := up.conn()

	failed := e.test(bg, oas.RegistryTestRequest{Connection: conn, Secret: ptr("wrong")})
	if failed.Status != "failed" || failed.Steps[len(failed.Steps)-1].Name != "auth" {
		t.Fatalf("%+v", failed)
	}
	e.refused(409, "test_required", bg, "POST", "/platform/registries", create(failed.Id, "up"))
	e.refused(409, "test_required", bg, "POST", "/platform/registries", create(uuid.New(), "up"))

	passed := e.test(bg, oas.RegistryTestRequest{Connection: conn, Secret: ptr("s3cret-pw")})
	if passed.Status != "passed" || !slices.Contains(passed.Hosts, up.host()) {
		t.Fatalf("%+v", passed)
	}
	e.must(404, adam, "GET", "/platform/registry-tests/"+passed.Id.String(), nil)
	e.refused(409, "test_required", adam, "POST", "/platform/registries", create(passed.Id, "up")) // someone else's test
	w := e.must(201, bg, "POST", "/platform/registries", create(passed.Id, "up"))
	reg := decode[oas.Registry](t, w)
	if !reg.HasSecret || !reg.Enabled || !slices.Contains(reg.Hosts, up.host()) {
		t.Errorf("%+v", reg)
	}
	path := "/platform/registries/" + reg.Id.String()
	e.refused(409, "test_required", bg, "POST", "/platform/registries", create(passed.Id, "again")) // a test works once

	t.Run("the credential is write-only", func(t *testing.T) {
		all := w.Body.String()
		for _, p := range []string{"/platform/registries", "/platform/audit", "/platform/registry-tests/" + passed.Id.String()} {
			all += e.must(200, bg, "GET", p, nil).Body.String()
		}
		rows, err := e.store.Pool.Query(context.Background(), `SELECT to_jsonb(t)::text FROM registry_tests t
			UNION ALL SELECT to_jsonb(r)::text FROM registries r UNION ALL SELECT to_jsonb(j)::text FROM river_job j
			UNION ALL SELECT encode(ciphertext, 'escape') FROM secrets`)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			all += s
			n++
		}
		if n < 4 || strings.Contains(all, "s3cret-pw") {
			t.Errorf("%d rows; the credential leaked: %v", n, strings.Contains(all, "s3cret-pw"))
		}
	})

	t.Run("duplicates", func(t *testing.T) {
		again := e.test(bg, oas.RegistryTestRequest{Connection: conn, Secret: ptr("s3cret-pw")})
		e.refused(409, "exists", bg, "POST", "/platform/registries", create(again.Id, "other"))
		// The failed save rolled back, so the test is still usable elsewhere.
		if row, err := e.store.RegistryTestByID(context.Background(), again.Id); err != nil || row.UsedAt != nil {
			t.Errorf("%v %v", row.UsedAt, err)
		}
	})

	t.Run("a stored credential never goes to another host or user", func(t *testing.T) {
		evil := newUpstream(t)
		moved := conn
		moved.Url, moved.Ca = evil.host(), evil.conn().Ca
		other := conn
		other.Username = ptr("someone-else")
		for _, c := range []oas.RegistryConnection{moved, other} {
			if w := e.do(bg, "POST", "/platform/registry-tests", oas.RegistryTestRequest{Connection: c, RegistryId: &reg.Id}); w.Code != 422 {
				t.Errorf("got %d %s", w.Code, w.Body)
			}
		}
		// Unchanged target: the stored credential is reused.
		same := e.test(bg, oas.RegistryTestRequest{Connection: conn, RegistryId: &reg.Id})
		if same.Status != "passed" {
			t.Errorf("%+v", same)
		}
		// A test for one registry cannot be used for another, or for a new one.
		e.refused(409, "test_required", bg, "POST", "/platform/registries", create(same.Id, "other"))
		e.must(200, bg, "PUT", path, update(reg, &same.Id))
		e.refused(409, "test_required", bg, "PUT", path, update(reg, &same.Id)) // used
		// A test of a new registry cannot replace an existing one's connection.
		fresh := e.test(bg, oas.RegistryTestRequest{Connection: evil.conn(), Secret: ptr("s3cret-pw")})
		e.refused(409, "test_required", bg, "PUT", path, update(reg, &fresh.Id))
	})

	t.Run("a test expires", func(t *testing.T) {
		old := e.test(bg, oas.RegistryTestRequest{Connection: conn, RegistryId: &reg.Id})
		e.mustOwnerExec("UPDATE registry_tests SET finished_at = now() - interval '61 minutes'")
		e.refused(409, "test_required", bg, "PUT", path, update(reg, &old.Id))
	})

	t.Run("editing without a test keeps the connection", func(t *testing.T) {
		u := update(reg, nil)
		u.Name, u.RateLimitPerHour = "Renamed", 5
		got := decode[oas.Registry](t, e.must(200, bg, "PUT", path, u))
		if got.Name != "Renamed" || got.RateLimitPerHour != 5 || got.Connection.Url != conn.Url || !got.HasSecret {
			t.Errorf("%+v", got)
		}
		body := e.must(200, bg, "GET", "/platform/audit?action=registry.updated", nil).Body.String()
		if !strings.Contains(body, "Renamed") || !strings.Contains(body, "credentialRef") {
			t.Errorf("audit: %s", body)
		}
		before := len(decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit", nil)).Entries)
		e.must(200, bg, "PUT", path, u)
		if after := len(decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit", nil)).Entries); after != before {
			t.Errorf("a save without changes was audited (%d, %d)", before, after)
		}
	})

	t.Run("invalid requests", func(t *testing.T) {
		mod := func(f func(*oas.RegistryConnection)) oas.RegistryConnection { c := conn; f(&c); return c }
		for name, req := range map[string]oas.RegistryTestRequest{
			"no credential":       {Connection: conn},
			"control characters":  {Connection: conn, Secret: ptr("a\r\nX-Evil: 1")},
			"unused credential":   {Connection: mod(func(c *oas.RegistryConnection) { c.Auth = "anonymous" }), Secret: ptr("x")},
			"http":                {Connection: mod(func(c *oas.RegistryConnection) { c.Url = "http://x.example" }), Secret: ptr("x")},
			"internal registry":   {Connection: mod(func(c *oas.RegistryConnection) { c.Url = "registry.internal" }), Secret: ptr("x")},
			"ECR on another host": {Connection: mod(func(c *oas.RegistryConnection) { c.Auth = "ecr" })},
			"changed type":        {Connection: oas.RegistryConnection{Type: "helm", Url: "https://x.example", Auth: "anonymous", Direct: true}, RegistryId: &reg.Id},
			"bad sample":          {Connection: conn, Secret: ptr("x"), SampleRepository: ptr("../x")},
		} {
			if w := e.do(bg, "POST", "/platform/registry-tests", req); w.Code != 422 {
				t.Errorf("%s: %d %s", name, w.Code, w.Body)
			}
		}
	})

	t.Run("cleanup removes only what nothing uses", func(t *testing.T) {
		ctx := context.Background()
		e.mustOwnerExec("UPDATE registry_tests SET created_at = now() - interval '3 hours'; UPDATE secrets SET created_at = now() - interval '3 hours'")
		if _, err := e.store.DeleteOldRegistryTests(ctx); err != nil {
			t.Fatal(err)
		}
		if n, err := e.store.DeleteUnusedSecrets(ctx); err != nil || n == 0 {
			t.Errorf("%d %v", n, err)
		}
		if same := e.test(bg, oas.RegistryTestRequest{Connection: conn, RegistryId: &reg.Id}); same.Status != "passed" {
			t.Errorf("the registry lost its credential: %+v", same)
		}
	})

	e.must(204, bg, "DELETE", path, nil)
	e.must(404, bg, "DELETE", path, nil)
}

func TestUnansweredTest(t *testing.T) {
	e := newEnv(t) // no builder
	bg := e.login("breakglass")
	id := decode[oas.RegistryTest](t, e.must(202, bg, "POST", "/platform/registry-tests",
		oas.RegistryTestRequest{Connection: newUpstream(t).conn(), Secret: ptr("x")})).Id
	get := func() oas.RegistryTest {
		return decode[oas.RegistryTest](t, e.must(200, bg, "GET", "/platform/registry-tests/"+id.String(), nil))
	}
	if v := get(); v.Status != "pending" {
		t.Errorf("%+v", v)
	}
	e.mustOwnerExec("UPDATE registry_tests SET created_at = now() - interval '4 minutes'")
	if v := get(); v.Status != "failed" || len(v.Steps) != 1 {
		t.Errorf("%+v", v)
	}
	e.must(409, bg, "POST", "/platform/registries", create(id, "up"))
}

func TestProjectRegistriesAndTags(t *testing.T) {
	e := newEnv(t)
	e.builder()
	up := newUpstream(t)
	bg := e.login("breakglass")
	mine, other := e.project(bg, "mine", "olivia"), e.project(bg, "other", "oscar")
	o := e.login("olivia")
	e.must(204, o, "PUT", "/projects/"+mine+"/members/dave", oas.MemberRoleRequest{Role: "developer"})
	e.must(204, o, "PUT", "/projects/"+mine+"/members/rob", oas.MemberRoleRequest{Role: "read_only"})
	dave := e.login("dave")
	test := e.test(bg, oas.RegistryTestRequest{Connection: up.conn(), Secret: ptr("s3cret-pw")})
	reg := decode[oas.Registry](t, e.must(201, bg, "POST", "/platform/registries", create(test.Id, "up")))
	allow := "/projects/" + mine + "/settings/registries/" + reg.Id.String()
	tags := "/projects/" + mine + "/registries/" + reg.Id.String() + "/tags?repository="

	choices := func() []oas.RegistryChoice {
		return decode[[]oas.RegistryChoice](t, e.must(200, o, "GET", "/projects/"+mine+"/settings/registries", nil))
	}
	usable := func(cred, project string) int {
		return len(decode[[]oas.RegistryChoice](t, e.must(200, cred, "GET", "/projects/"+project+"/registries", nil)))
	}
	if c := choices(); len(c) != 1 || c[0].Allowed {
		t.Fatalf("a new registry must start disabled: %+v", c)
	}
	e.must(404, dave, "GET", tags+"library/nginx", nil)
	e.must(403, dave, "PUT", allow, nil)
	e.must(204, o, "PUT", allow, nil)
	if usable(dave, mine) != 1 || usable(e.login("oscar"), other) != 0 {
		t.Error("allowing a registry leaked to another project, or did nothing")
	}

	// Allowed here does not mean allowed there, even for that project's owner.
	e.refused(404, "registry_not_allowed", e.login("oscar"), "GET", "/projects/"+other+"/registries/"+reg.Id.String()+"/tags?repository=x", nil)
	if n := up.lists.Load(); n != 0 {
		t.Errorf("a refused request still reached upstream %d times", n)
	}

	wait := func(q string) oas.TagList {
		return eventually(t, "tags", func() (oas.TagList, bool) {
			v := decode[oas.TagList](t, e.must(200, dave, "GET", tags+q, nil))
			return v, !v.Refreshing
		})
	}
	if v := decode[oas.TagList](t, e.must(200, dave, "GET", tags+"library/nginx", nil)); v.Status != "pending" || !v.Refreshing {
		t.Errorf("%+v", v)
	}
	if v := wait("library/nginx"); v.Status != "ok" || !slices.Equal(v.Tags, []string{"1.0", "2.0"}) || v.FetchedAt == nil {
		t.Errorf("%+v", v)
	}
	n := up.lists.Load()
	for range 5 {
		wait("library/nginx")
		wait("library/nginx&refresh=true") // too soon to force
	}
	if up.lists.Load() != n {
		t.Errorf("the cache was bypassed: %d then %d", n, up.lists.Load())
	}
	e.must(422, dave, "GET", tags+"library/nginx:latest", nil)
	e.must(403, e.login("rob"), "GET", tags+"library/nginx", nil)

	age := func(d string) {
		t.Helper()
		// River marks jobs complete in batches. Until then a finished job still
		// deduplicates new ones, which only matters because tests skip time.
		e.settled("fetch_tags")
		e.mustOwnerExec("UPDATE tag_cache SET checked_at = now() - interval '" + d + "'")
	}
	t.Run("forced refresh after a minute, automatic after the TTL", func(t *testing.T) {
		age("2 minutes")
		if v := wait("library/nginx"); v.Refreshing || up.lists.Load() != n {
			t.Error("refreshed before the TTL")
		}
		e.must(200, dave, "GET", tags+"library/nginx&refresh=true", nil)
		eventually(t, "the forced refresh", func() (int, bool) { return 0, up.lists.Load() > n })
		wait("library/nginx")
		n = up.lists.Load()
		age("61 minutes")
		wait("library/nginx")
		if up.lists.Load() == n {
			t.Error("not refreshed after the TTL")
		}
	})
	t.Run("a temporary error keeps the last list", func(t *testing.T) {
		up.status.Store(500)
		age("61 minutes")
		if v := wait("library/nginx"); v.Status != "error" || len(v.Tags) != 2 || v.FetchedAt == nil || v.Message == "" {
			t.Errorf("%+v", v)
		}
	})
	t.Run("a missing repository drops it, with a clear message", func(t *testing.T) {
		up.status.Store(404)
		age("2 minutes")
		if v := wait("library/nginx"); v.Status != "not_found" || len(v.Tags) != 0 || v.FetchedAt != nil || v.Message != "this repository does not exist" {
			t.Errorf("%+v", v)
		}
	})
	t.Run("concurrent requests share one fetch", func(t *testing.T) {
		up.status.Store(0)
		ctx := context.Background()
		ins, err := jobs.NewInserter(e.store.Pool)
		if err != nil {
			t.Fatal(err)
		}
		// A repository whose job cannot have finished yet: insert in one transaction.
		tx, err := e.store.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		args := jobs.FetchTags{RegistryID: reg.Id, Repository: "library/unique"}
		first, err1 := ins.InsertTx(ctx, tx, args, nil)
		second, err2 := ins.InsertTx(ctx, tx, args, nil)
		if err1 != nil || err2 != nil || first.UniqueSkippedAsDuplicate || !second.UniqueSkippedAsDuplicate {
			t.Errorf("%+v %+v %v %v", first, second, err1, err2)
		}
	})
	t.Run("a disabled registry is unusable everywhere", func(t *testing.T) {
		u := update(reg, nil)
		u.Enabled = false
		e.must(200, bg, "PUT", "/platform/registries/"+reg.Id.String(), u)
		e.must(404, dave, "GET", tags+"library/nginx", nil)
		if usable(dave, mine) != 0 {
			t.Error("still listed")
		}
		u.Enabled = true
		e.must(200, bg, "PUT", "/platform/registries/"+reg.Id.String(), u)
	})
	t.Run("changing the connection drops cached tags", func(t *testing.T) {
		if err := e.store.SaveTags(context.Background(), gen.SaveTagsParams{RegistryID: reg.Id, Repository: "library/nginx", Tags: []string{"old"}}); err != nil {
			t.Fatal(err)
		}
		again := e.test(bg, oas.RegistryTestRequest{Connection: up.conn(), RegistryId: &reg.Id})
		e.must(200, bg, "PUT", "/platform/registries/"+reg.Id.String(), update(reg, &again.Id))
		if _, err := e.store.CachedTags(context.Background(), gen.CachedTagsParams{RegistryID: reg.Id, Repository: "library/nginx"}); err == nil {
			t.Error("stale tags survived")
		}
	})
	t.Run("audit and archive", func(t *testing.T) {
		e.must(204, o, "DELETE", allow, nil)
		e.must(404, dave, "GET", tags+"library/nginx", nil)
		body := e.must(200, bg, "GET", "/platform/audit?projectId="+mine, nil).Body.String()
		if !strings.Contains(body, "project.registry_allowed") || !strings.Contains(body, "project.registry_disallowed") {
			t.Errorf("audit: %s", body)
		}
		e.must(200, bg, "PUT", "/platform/projects/"+mine+"/archived", oas.ArchivedRequest{Archived: true})
		e.must(409, o, "PUT", allow, nil)
	})
}
