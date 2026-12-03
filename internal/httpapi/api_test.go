// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"ocisync/api"
	"ocisync/internal/auth"
	"ocisync/internal/authz"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/dbtest"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/scan"
	"ocisync/internal/secrets"
)

// Request logs would drown test failures.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == scan.ChildArg {
		if err := scan.ChildMain(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	slog.SetDefault(slog.New(slog.DiscardHandler))
	m.Run()
}

const bgPassword = "break-glass-password-1"

// fakeDir is a directory where every user's password is "pw-<username>".
// Every group exists unless its name starts with "ghost".
type fakeDir struct {
	mu      sync.Mutex
	missing map[string]bool
	groups  map[string][]string // username: the DNs of their groups
	down    bool
}

func groupDN(name string) string { return "cn=" + strings.ToLower(name) + ",ou=groups,dc=test" }

func (d *fakeDir) Group(_ context.Context, name string) (auth.Group, error) {
	if strings.HasPrefix(strings.ToLower(name), "ghost") {
		return auth.Group{}, auth.ErrUnknownGroup
	}
	return auth.Group{DN: groupDN(name), Name: name}, nil
}

// join puts a user in groups, or in none.
func (d *fakeDir) join(user string, groups ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.groups[user] = nil
	for _, g := range groups {
		d.groups[user] = append(d.groups[user], groupDN(g))
	}
}

func (d *fakeDir) Lookup(_ context.Context, u string) (auth.Identity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return auth.Identity{}, errors.New("directory unreachable")
	}
	if d.missing[u] || strings.HasPrefix(u, "ghost") {
		return auth.Identity{}, auth.ErrUnknownUser
	}
	return auth.Identity{Username: u, DisplayName: strings.ToUpper(u), Groups: d.groups[u]}, nil
}

func (d *fakeDir) Authenticate(ctx context.Context, u, pw string) (auth.Identity, error) {
	id, err := d.Lookup(ctx, u)
	if errors.Is(err, auth.ErrUnknownUser) || (err == nil && pw != "pw-"+u) {
		return auth.Identity{}, auth.ErrBadCredentials
	}
	return id, err
}

type env struct {
	t     *testing.T
	store *db.Store
	owner string // owner database URL
	dir   *fakeDir
	h     http.Handler
	ip    string
	priv  string // HPKE private key, which only the builder gets
}

func newEnv(t *testing.T) *env {
	store, owner := dbtest.New(t)
	d := &fakeDir{missing: map[string]bool{}, groups: map[string][]string{}}
	pub, priv, err := secrets.GenerateHPKE()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := secrets.NewHPKEEncrypter(pub)
	if err != nil {
		t.Fatal(err)
	}
	ins, err := jobs.NewInserter(store.Pool)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Store: store, Auth: auth.New(store, d), Secrets: enc, Jobs: ins, TagTTL: time.Hour,
		RegistryHost: "registry.internal", Metrics: prometheus.NewRegistry()})
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.SetBreakGlass(context.Background(), store, "breakglass", bgPassword); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, store: store, owner: owner, dir: d, h: h, ip: "192.0.2.1", priv: priv}
}

// do sends a request. cred is "", "cookie <v>" or "Bearer <v>".
func (e *env) do(cred, method, path string, body any, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, "https://sync.example"+basePath+path, rd)
	r.RemoteAddr = e.ip + ":1234"
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if v, ok := strings.CutPrefix(cred, "cookie "); ok {
		r.AddCookie(&http.Cookie{Name: "__Host-ocisync", Value: v})
	} else if cred != "" {
		r.Header.Set("Authorization", cred)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *env) must(want int, cred, method, path string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	w := e.do(cred, method, path, body)
	if w.Code != want {
		e.t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body)
	}
	return w
}

func (e *env) login(user string) string {
	e.t.Helper()
	pw := "pw-" + user
	if user == "breakglass" {
		pw = bgPassword
	}
	w := e.must(200, "", "POST", "/auth/login", oas.LoginRequest{Username: user, Password: pw})
	return "cookie " + w.Result().Cookies()[0].Value
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return v
}

func (e *env) project(admin, slug, owner string) string {
	e.t.Helper()
	w := e.must(201, admin, "POST", "/platform/projects", oas.CreateProjectRequest{Slug: slug, DisplayName: slug, Owner: owner})
	return decode[oas.Project](e.t, w).Id.String()
}

func (e *env) ownerExec(sql string) error {
	ctx := context.Background()
	c, err := pgx.Connect(ctx, e.owner)
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, sql)
	return err
}

func (e *env) mustOwnerExec(sql string) {
	e.t.Helper()
	if err := e.ownerExec(sql); err != nil {
		e.t.Fatal(err)
	}
}

// Every operation in the spec, as every persona, over real HTTP. Requests carry
// no body, so callers with access may get 400, but never 401 or 403.
func TestEveryRouteEnforcesTheMatrix(t *testing.T) {
	e := newEnv(t)
	bg := e.login("breakglass")
	mine, other := e.project(bg, "mine", "olivia"), e.project(bg, "other", "oscar")
	e.must(204, bg, "PUT", "/platform/roles/platform_admin/adam", nil)
	e.must(204, bg, "PUT", "/platform/roles/auditor/audrey", nil)
	e.must(204, bg, "PUT", "/platform/risk-managers/"+mine+"/rita", nil)
	o := e.login("olivia")
	e.must(204, o, "PUT", "/projects/"+mine+"/members/dave", oas.MemberRoleRequest{Role: "developer"})
	e.must(204, o, "PUT", "/projects/"+mine+"/members/rob", oas.MemberRoleRequest{Role: "read_only"})

	roles := map[string]*authz.Principal{
		"adam": {Admin: true}, "audrey": {Auditor: true}, "nina": {}, "oscar": {},
		"rita":   {RiskManager: map[uuid.UUID]bool{uuid.MustParse(mine): true}},
		"olivia": {Roles: map[uuid.UUID]authz.Role{uuid.MustParse(mine): authz.Owner}},
		"dave":   {Roles: map[uuid.UUID]authz.Role{uuid.MustParse(mine): authz.Developer}},
		"rob":    {Roles: map[uuid.UUID]authz.Role{uuid.MustParse(mine): authz.ReadOnly}},
		"":       nil,
	}
	spec, err := api.Spec()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for name, p := range roles {
		for path, item := range spec.Paths.Map() {
			for method, op := range item.Operations() {
				if op.OperationID == "login" {
					continue
				}
				cred := ""
				if p != nil {
					p.Method = "session"
					cred = e.login(name) // fresh each time: logout is in the list
				}
				url := strings.NewReplacer("{projectId}", mine, "{username}", "ghost", "{group}", "ghosts", "{role}", "auditor",
					"{tokenId}", uuid.NewString(), "{registryId}", uuid.NewString(), "{testId}", uuid.NewString(), "{keyId}", uuid.NewString(), "{policyId}", uuid.NewString(), "trust-export/{format}", "trust-export/kyverno",
					"{ruleId}", uuid.NewString(), "{runId}", uuid.NewString(), "{version}", "1",
					"{imageId}", uuid.NewString(), "{format}", "spdx", "{feed}", "osv", "{riskId}", uuid.NewString()).Replace(path)
				w := e.do(cred, method, url, nil)
				refused := w.Code == 401 || w.Code == 403
				if want := authz.Allowed(p, op.OperationID, uuid.MustParse(mine)); refused == want {
					t.Errorf("%s as %q: status %d, allowed should be %v", op.OperationID, name, w.Code, want)
				}
				if p == nil && w.Code != 401 {
					t.Errorf("%s anonymously: status %d, want 401", op.OperationID, w.Code)
				}
				if w.Code >= 500 {
					t.Errorf("%s as %q: %d %s", op.OperationID, name, w.Code, w.Body)
				}
				checked++
			}
		}
	}
	if checked < 200 {
		t.Errorf("only %d combinations checked", checked)
	}
	// Access to one project gives none to another, and unknown looks the same.
	for _, id := range []string{other, uuid.NewString()} {
		e.must(403, e.login("olivia"), "GET", "/projects/"+id, nil)
	}
	got := decode[[]oas.Project](t, e.must(200, e.login("dave"), "GET", "/projects", nil))
	if len(got) != 1 || got[0].Destination != "registry.internal/mine" {
		t.Errorf("dave sees %+v", got)
	}
	if n := len(decode[[]oas.Project](t, e.must(200, e.login("audrey"), "GET", "/projects", nil))); n != 2 {
		t.Errorf("the auditor sees %d projects", n)
	}
	if n := len(decode[[]oas.Project](t, e.must(200, e.login("adam"), "GET", "/projects", nil))); n != 2 {
		t.Errorf("the platform admin can open %d projects", n)
	}
}

func TestSessions(t *testing.T) {
	e := newEnv(t)
	w := e.must(200, "", "POST", "/auth/login", oas.LoginRequest{Username: " Nina ", Password: "pw-nina"})
	c := w.Result().Cookies()[0]
	if c.Name != "__Host-ocisync" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("weak cookie: %+v", c)
	}
	cred := "cookie " + c.Value
	if me := decode[oas.Me](t, e.must(200, cred, "GET", "/me", nil)); me.Username != "nina" {
		t.Errorf("got %+v", me)
	}

	t.Run("cross-site requests are rejected", func(t *testing.T) {
		if w := e.do(cred, "POST", "/auth/logout", nil, "Sec-Fetch-Site", "cross-site"); w.Code != 403 {
			t.Errorf("got %d", w.Code)
		}
		e.must(200, cred, "GET", "/me", nil)
	})
	t.Run("logout ends the session", func(t *testing.T) {
		e.must(204, cred, "POST", "/auth/logout", nil)
		e.must(401, cred, "GET", "/me", nil)
	})
	t.Run("idle and absolute expiry", func(t *testing.T) {
		cred := e.login("nina")
		e.mustOwnerExec("UPDATE sessions SET last_seen_at = now() - interval '61 minutes'")
		e.must(401, cred, "GET", "/me", nil)
		cred = e.login("nina")
		e.mustOwnerExec("UPDATE sessions SET expires_at = now() - interval '1 second'")
		e.must(401, cred, "GET", "/me", nil)
	})
	t.Run("the cookie value is not stored", func(t *testing.T) {
		v := strings.TrimPrefix(e.login("nina"), "cookie ")
		var n int
		if err := e.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE token_hash = $1", []byte(v)).Scan(&n); err != nil || n != 0 {
			t.Errorf("n=%d err=%v", n, err)
		}
	})
}

func TestLoginThrottling(t *testing.T) {
	e := newEnv(t)
	bad := oas.LoginRequest{Username: "nina", Password: "wrong"}
	for range 5 {
		e.must(401, "", "POST", "/auth/login", bad)
	}
	e.must(429, "", "POST", "/auth/login", bad)
	e.must(429, "", "POST", "/auth/login", oas.LoginRequest{Username: "nina", Password: "pw-nina"})
	e.ip = "192.0.2.2"
	e.login("nina") // another address is unaffected

	// Nobody can lock out emergency access by failing from many addresses.
	for i := range 60 {
		for _, u := range []string{"breakglass", "nina"} {
			if err := e.store.RecordLoginFailure(context.Background(), gen.RecordLoginFailureParams{Username: u, RemoteIp: fmt.Sprintf("198.51.100.%d", i)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	e.login("breakglass")
	e.must(429, "", "POST", "/auth/login", oas.LoginRequest{Username: "nina", Password: "pw-nina"})
}

func TestBreakGlassIsIsolated(t *testing.T) {
	e := newEnv(t)
	bg := e.login("breakglass")
	// A directory user with the same name does not get in.
	e.must(401, "", "POST", "/auth/login", oas.LoginRequest{Username: "breakglass", Password: "pw-breakglass"})
	e.must(422, bg, "PUT", "/platform/roles/auditor/breakglass", nil)
	e.must(422, bg, "DELETE", "/platform/roles/platform_admin/breakglass", nil)
	e.must(422, bg, "POST", "/platform/projects", oas.CreateProjectRequest{Slug: "aa", DisplayName: "x", Owner: "breakglass"})
	if err := auth.SetBreakGlass(context.Background(), e.store, "second", bgPassword); err == nil {
		t.Error("a second local account was created")
	}
	if w := e.must(200, bg, "GET", "/platform/audit?action=breakglass.login", nil); !strings.Contains(w.Body.String(), `"authMethod":"break-glass"`) {
		t.Errorf("sign-in was not audited: %s", w.Body)
	}
	if err := auth.SetBreakGlass(context.Background(), e.store, "breakglass", "another-long-password"); err != nil {
		t.Fatal(err)
	}
	e.must(401, bg, "GET", "/me", nil) // a password change ends its sessions
}

func TestTokens(t *testing.T) {
	e := newEnv(t)
	nina := e.login("nina")
	made := decode[oas.CreatedToken](t, e.must(201, nina, "POST", "/me/tokens", oas.CreateTokenRequest{Name: "ci", ExpiresInDays: 30}))
	tok := "Bearer " + made.Secret
	e.must(200, tok, "GET", "/me", nil)
	e.must(403, tok, "POST", "/me/tokens", oas.CreateTokenRequest{Name: "child", ExpiresInDays: 30})
	e.must(400, nina, "POST", "/me/tokens", oas.CreateTokenRequest{Name: "forever", ExpiresInDays: 366})
	e.must(404, e.login("mallory"), "DELETE", "/me/tokens/"+made.Token.Id.String(), nil)

	if w := e.must(200, e.login("breakglass"), "GET", "/platform/audit?action=token.created", nil); strings.Contains(w.Body.String(), made.Secret) || !strings.Contains(w.Body.String(), `"name":"ci"`) {
		t.Errorf("audit: %s", w.Body)
	}
	e.mustOwnerExec("UPDATE api_tokens SET expires_at = now() - interval '1 second'")
	e.must(401, tok, "GET", "/me", nil)
	e.mustOwnerExec("UPDATE api_tokens SET expires_at = now() + interval '1 day'")
	e.must(204, nina, "DELETE", "/me/tokens/"+made.Token.Id.String(), nil)
	e.must(401, tok, "GET", "/me", nil)
	e.must(401, "Basic bmluYTpwdw==", "GET", "/me", nil)
}

func TestDirectoryRemovalEndsAccess(t *testing.T) {
	e := newEnv(t)
	nina := e.login("nina")
	tok := "Bearer " + decode[oas.CreatedToken](t, e.must(201, nina, "POST", "/me/tokens", oas.CreateTokenRequest{Name: "ci", ExpiresInDays: 30})).Secret
	age := func(d string) {
		e.mustOwnerExec("UPDATE users SET directory_checked_at = now() - interval '" + d + "' WHERE username = 'nina'")
	}

	e.dir.down = true
	age("2 hours")
	e.must(200, tok, "GET", "/me", nil) // a short outage is tolerated
	age("25 hours")
	e.must(401, tok, "GET", "/me", nil) // a long one is not

	e.dir.down, e.dir.missing["nina"] = false, true
	// A new service instance has no outage back-off to wait for.
	h, err := New(Options{Store: e.store, Auth: auth.New(e.store, e.dir), RegistryHost: "r", Metrics: prometheus.NewRegistry()})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	age("2 hours")
	e.must(401, tok, "GET", "/me", nil)
	e.must(401, nina, "GET", "/me", nil)
	age("1 second")
	e.must(401, tok, "GET", "/me", nil) // disabled, not merely unverified
	if w := e.must(200, e.login("breakglass"), "GET", "/platform/audit?action=user.disabled", nil); !strings.Contains(w.Body.String(), `"actor":"system"`) {
		t.Errorf("audit: %s", w.Body)
	}
}

func TestAudit(t *testing.T) {
	e := newEnv(t)
	bg := e.login("breakglass")
	id := e.project(bg, "mine", "olivia")
	o := e.login("olivia")
	body := oas.UpdateProjectSettings{DisplayName: "=cmd()", Description: "new"}
	e.must(200, o, "PUT", "/projects/"+id+"/settings", body)

	t.Run("records who, when, scope, before and after", func(t *testing.T) {
		page := decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit?projectId="+id, nil))
		if len(page.Entries) != 1 {
			t.Fatalf("got %+v", page)
		}
		a := page.Entries[0]
		b, _ := json.Marshal([]any{a.Before, a.After})
		if a.Actor != "olivia" || a.Scope != "project" || a.At.IsZero() || a.RemoteIp != "192.0.2.1" || a.RequestId == "" ||
			string(b) != `[{"description":"","displayName":"mine"},{"description":"new","displayName":"=cmd()"}]` {
			t.Errorf("got %+v %s", a, b)
		}
	})
	t.Run("a change that changes nothing is not recorded", func(t *testing.T) {
		e.must(200, o, "PUT", "/projects/"+id+"/settings", body)
		if n := len(decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit?projectId="+id, nil)).Entries); n != 1 {
			t.Errorf("got %d", n)
		}
	})
	t.Run("no audit row, no change", func(t *testing.T) {
		e.mustOwnerExec("REVOKE INSERT ON audit_log FROM ocisync_test_app")
		e.must(500, o, "PUT", "/projects/"+id+"/settings", oas.UpdateProjectSettings{DisplayName: "sneaky", Description: ""})
		e.must(500, o, "PUT", "/projects/"+id+"/members/dave", oas.MemberRoleRequest{Role: "owner"})
		e.mustOwnerExec("GRANT INSERT ON audit_log TO ocisync_test_app")
		if s := decode[oas.ProjectSettings](t, e.must(200, o, "GET", "/projects/"+id+"/settings", nil)); s.DisplayName != "=cmd()" || len(s.Owners) != 1 {
			t.Errorf("the change survived: %+v", s)
		}
	})
	t.Run("rows cannot be changed, even by the owner", func(t *testing.T) {
		for _, sql := range []string{"UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"} {
			if _, err := e.store.Pool.Exec(context.Background(), sql); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("service role, %s: %v", sql, err)
			}
			if err := e.ownerExec(sql); err == nil || !strings.Contains(err.Error(), "append-only") {
				t.Errorf("owner, %s: %v", sql, err)
			}
		}
		if _, err := e.store.Pool.Exec(context.Background(), "CREATE TABLE x ()"); err == nil {
			t.Error("the service role can create tables")
		}
	})
	t.Run("paging and filters", func(t *testing.T) {
		var seen []int64
		path := "/platform/audit?limit=2"
		for {
			page := decode[oas.AuditPage](t, e.must(200, bg, "GET", path, nil))
			for _, a := range page.Entries {
				seen = append(seen, a.Id)
			}
			if page.Next == nil {
				break
			}
			path = fmt.Sprintf("/platform/audit?limit=2&before=%d", *page.Next)
		}
		for i := 1; i < len(seen); i++ {
			if seen[i] >= seen[i-1] {
				t.Errorf("out of order: %v", seen)
			}
		}
		all := decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit", nil))
		if len(seen) != len(all.Entries) || len(seen) < 4 {
			t.Errorf("paged %d, listed %d", len(seen), len(all.Entries))
		}
		future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		if n := len(decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit?since="+future, nil)).Entries); n != 0 {
			t.Errorf("since: %d", n)
		}
		if n := len(decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit?q=SETTINGS_up", nil)).Entries); n != 1 {
			t.Errorf("search: %d", n)
		}
		if n := len(decode[oas.AuditPage](t, e.must(200, bg, "GET", "/platform/audit?q=%25", nil)).Entries); n != 0 {
			t.Errorf("a wildcard was not literal: %d", n)
		}
	})
	t.Run("CSV export", func(t *testing.T) {
		w := e.must(200, bg, "GET", "/platform/audit.csv", nil)
		if !strings.HasPrefix(w.Body.String(), "id,at,actor,") || strings.Count(w.Body.String(), "\n") < 5 {
			t.Errorf("got %s", w.Body)
		}
	})
}

func TestLastOwner(t *testing.T) {
	e := newEnv(t)
	bg := e.login("breakglass")
	id := e.project(bg, "mine", "olivia")
	o := e.login("olivia")
	e.must(409, o, "DELETE", "/projects/"+id+"/members/olivia", nil)
	e.must(409, o, "PUT", "/projects/"+id+"/members/olivia", oas.MemberRoleRequest{Role: "developer"})

	// Two owners removing each other at once must not leave none.
	for range 10 {
		e.must(204, bg, "PUT", "/platform/projects/"+id+"/owners/olivia", nil)
		e.must(204, bg, "PUT", "/platform/projects/"+id+"/owners/oscar", nil)
		creds := []string{e.login("olivia"), e.login("oscar")}
		var wg sync.WaitGroup
		for i, victim := range []string{"oscar", "olivia"} {
			wg.Go(func() { e.do(creds[i], "DELETE", "/projects/"+id+"/members/"+victim, nil) })
		}
		wg.Wait()
		if n, err := e.store.CountOwners(context.Background(), uuid.MustParse(id)); err != nil || n != 1 {
			t.Fatalf("%d owners left, %v", n, err)
		}
	}
}

func TestProjects(t *testing.T) {
	e := newEnv(t)
	bg := e.login("breakglass")
	id := e.project(bg, "mine", "olivia")
	o := e.login("olivia")
	create := func(slug, owner string) oas.CreateProjectRequest {
		return oas.CreateProjectRequest{Slug: slug, DisplayName: "x", Owner: owner}
	}
	e.must(409, bg, "POST", "/platform/projects", create("mine", "olivia"))
	e.must(422, bg, "POST", "/platform/projects", create("oci-sync", "olivia"))
	e.must(422, bg, "POST", "/platform/projects", create("fine", "ghost"))
	for _, slug := range []string{"a", "Upper", "../x", "a/b", "-a", "a-", "a..b", strings.Repeat("a", 64)} {
		e.must(400, bg, "POST", "/platform/projects", create(slug, "olivia"))
	}

	e.must(200, bg, "PUT", "/platform/projects/"+id+"/archived", oas.ArchivedRequest{Archived: true})
	e.must(409, o, "PUT", "/projects/"+id+"/settings", oas.UpdateProjectSettings{DisplayName: "x", Description: ""})
	e.must(409, o, "PUT", "/projects/"+id+"/members/dave", oas.MemberRoleRequest{Role: "developer"})
	e.must(409, bg, "PUT", "/platform/risk-managers/"+id+"/rita", nil)
	e.must(200, o, "GET", "/projects/"+id, nil)
	e.must(200, bg, "PUT", "/platform/projects/"+id+"/archived", oas.ArchivedRequest{Archived: false})
	e.must(204, o, "PUT", "/projects/"+id+"/members/dave", oas.MemberRoleRequest{Role: "developer"})
	e.must(204, bg, "PUT", "/platform/risk-managers/"+id+"/rita", nil)
	e.must(204, bg, "DELETE", "/platform/risk-managers/"+id+"/rita", nil)
	e.must(403, e.login("rita"), "GET", "/projects/"+id, nil)
}

func TestErrorsLeakNothing(t *testing.T) {
	e := newEnv(t)
	bg := e.login("breakglass")
	id := e.project(bg, "mine", "olivia")
	// Access is decided before the body is looked at.
	e.must(403, e.login("nina"), "PUT", "/projects/"+id+"/settings", map[string]any{"bogus": 1})
	for _, path := range []string{"/projects/not-a-uuid", "/platform/audit?limit=abc"} {
		e.must(403, e.login("nina"), "GET", path, nil)
		e.must(401, "", "GET", path, nil)
	}
	e.must(400, bg, "GET", "/platform/audit?limit=abc", nil)
	e.must(400, bg, "GET", "/platform/audit?limit=201", nil)
	w := e.must(400, "", "POST", "/auth/login", map[string]any{"username": 5, "password": strings.Repeat("hunter2", 200)})
	if strings.Contains(w.Body.String(), "hunter2") {
		t.Errorf("the password was echoed: %s", w.Body)
	}
	e.must(404, bg, "GET", "/nope", nil)
	e.must(400, bg, "POST", "/platform/projects", map[string]any{"slug": "ok", "displayName": strings.Repeat("x", maxBody+1), "owner": "o"})
}

func TestRemoteIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, c := range []struct{ remote, xff, want string }{
		{"192.0.2.9:1", "1.1.1.1", "192.0.2.9"},            // untrusted peer: header ignored
		{"10.0.0.1:1", "192.0.2.5", "192.0.2.5"},           // one proxy
		{"10.0.0.1:1", "6.6.6.6, 192.0.2.5", "192.0.2.5"},  // forged prefix
		{"10.0.0.1:1", "192.0.2.5, 10.0.0.2", "192.0.2.5"}, // proxy chain
		{"10.0.0.1:1", "", "10.0.0.1"},
		{"10.0.0.1:1", "garbage", "10.0.0.1"},
		{"[::ffff:10.0.0.1]:1", "192.0.2.5", "192.0.2.5"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := remoteIP(r, trusted); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "@x": "'@x", "-1": "'-1", "plain": "plain", "": ""} {
		if got := csvSafe(in); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func principalOf(me oas.Me) *authz.Principal {
	p := &authz.Principal{UserID: me.Id, Roles: map[uuid.UUID]authz.Role{}}
	for _, a := range me.Projects {
		if a.Role != nil {
			p.Roles[a.ProjectId] = authz.Role(*a.Role)
		}
	}
	return p
}
