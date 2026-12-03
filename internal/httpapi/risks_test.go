// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/notify"
	"ocisync/internal/policy"
	"ocisync/internal/scan"
	"ocisync/internal/scan/scantest"
	"ocisync/internal/secrets"
)

// bench is a project with blocked images and two risk managers, but no builder:
// scans are written directly, so that every finding is under control.
type bench struct {
	*env
	bg, olivia, dave, rita, rene, audrey, rob string
	project, other                            string
	reg                                       uuid.UUID
	rule                                      uuid.UUID
}

func newBench(t *testing.T) *bench {
	e := newEnv(t)
	b := &bench{env: e, bg: e.login("breakglass")}
	b.project, b.other = e.project(b.bg, "mine", "olivia"), e.project(b.bg, "other", "oscar")
	b.olivia = e.login("olivia")
	for u, role := range map[string]oas.ProjectRole{"dave": "developer", "rob": "read_only"} {
		e.must(204, b.olivia, "PUT", "/projects/"+b.project+"/members/"+u, oas.MemberRoleRequest{Role: role})
	}
	for _, u := range []string{"rita", "rene"} {
		e.must(204, b.bg, "PUT", "/platform/risk-managers/"+b.project+"/"+u, nil)
	}
	e.must(204, b.bg, "PUT", "/platform/roles/auditor/audrey", nil)
	b.dave, b.rob, b.rita, b.rene, b.audrey = e.login("dave"), e.login("rob"), e.login("rita"), e.login("rene"), e.login("audrey")
	ctx := context.Background()
	reg, err := e.store.CreateRegistry(ctx, gen.CreateRegistryParams{Alias: "hub", Name: "Hub", Type: "oci", Url: "docker.io",
		Connection: []byte(`{"type":"oci","url":"docker.io","auth":"anonymous"}`), MaxParallelPulls: 3, TestedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	b.reg = reg.ID
	next := time.Now().Add(time.Hour)
	rule, err := e.store.CreateRule(ctx, gen.CreateRuleParams{ProjectID: uuid.MustParse(b.project), RegistryID: reg.ID, Repository: "team/app", Filter: []byte("{}"), Cron: "0 3 * * *", Enabled: true, NextRunAt: &next})
	if err != nil {
		t.Fatal(err)
	}
	b.rule = rule.ID
	return b
}

// scanned records a processed tag whose only platform has these findings.
func (b *bench) scanned(repo, tag string, fs ...scan.Finding) uuid.UUID {
	b.t.Helper()
	ctx := context.Background()
	raw, _ := json.Marshal(fs)
	run := uuid.New()
	img, err := b.store.UpsertImage(ctx, gen.UpsertImageParams{RegistryID: b.reg, Repository: repo, Digest: dig(repo + tag), Platform: "linux/amd64", Size: 1})
	if err != nil {
		b.t.Fatal(err)
	}
	sc, err := b.store.CreateScan(ctx, gen.CreateScanParams{ImageID: img.ID, Feeds: []byte("{}"), Reasons: []string{}, Findings: raw, Counts: []byte("{}")})
	if err == nil {
		err = b.store.SetLatestScan(ctx, gen.SetLatestScanParams{ID: img.ID, ScanID: &sc.ID})
	}
	if err == nil {
		err = b.store.CreateRun(ctx, gen.CreateRunParams{ID: run, RuleID: b.rule, RuleVersion: 1, Trigger: "schedule"})
	}
	if err == nil {
		_, err = b.store.StartProcessing(ctx, gen.StartProcessingParams{ID: run, TagsSeen: 1})
	}
	if err == nil {
		err = b.store.AddItems(ctx, gen.AddItemsParams{RunID: run, Repositories: []string{repo}, Tags: []string{tag}, Digests: []string{dig(repo + tag)}})
	}
	if err == nil {
		err = b.store.LinkItemImage(ctx, gen.LinkItemImageParams{RunID: run, Repository: repo, Tag: tag, ImageID: img.ID})
	}
	if err == nil {
		_, err = b.store.FinishItem(ctx, gen.FinishItemParams{RunID: run, Repository: repo, Tag: tag, Status: "blocked", Blocking: int32(len(fs))})
	}
	if err == nil {
		_, err = b.store.FinishProcessing(ctx, run)
	}
	if err != nil {
		b.t.Fatal(err)
	}
	return img.ID
}

func finding(vuln string, s scan.Severity) scan.Finding {
	return scan.Finding{Vuln: vuln, Family: "npm", Package: "lodash", Version: "4.17.0", Fixed: "4.17.21", Severity: s, Rated: true, Sources: []string{"osv", "trivy"}}
}

func in(days int) openapi_types.Date {
	return openapi_types.Date{Time: time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, days)}
}

func assess(mod ...func(*oas.Assessment)) oas.Assessment {
	a := oas.Assessment{Exposure: "internal", Likelihood: 2, Impact: 3, Treatment: "accept", Justification: "the vulnerable code is not used", ExpiresOn: in(60)}
	for _, m := range mod {
		m(&a)
	}
	return a
}

func (b *bench) request(vuln string, a oas.Assessment) oas.SubmitRiskRequest {
	return oas.SubmitRiskRequest{RegistryId: b.reg, Repository: "team/app", Vuln: vuln, Family: "npm", Package: "lodash", Version: "4.17.0", Assessment: a}
}

func (b *bench) risks() string { return "/projects/" + b.project + "/risks" }

func (b *bench) submit(vuln string, mod ...func(*oas.Assessment)) string {
	b.t.Helper()
	return decode[oas.RiskRef](b.t, b.must(201, b.dave, "POST", b.risks(), b.request(vuln, assess(mod...)))).RiskId.String()
}

func (b *bench) entry(id string) oas.RiskDetail {
	b.t.Helper()
	return decode[oas.RiskDetail](b.t, b.must(200, b.rob, "GET", b.risks()+"/"+id, nil))
}

func (b *bench) status(id, want string) {
	b.t.Helper()
	if got := b.entry(id).Entry.Status; string(got) != want {
		b.t.Errorf("status %s, want %s", got, want)
	}
}

func (b *bench) inbox() []oas.InboxItem {
	b.t.Helper()
	return decode[[]oas.InboxItem](b.t, b.must(200, b.rob, "GET", b.risks()+"/inbox", nil))
}

func (b *bench) why() string {
	b.t.Helper()
	out := []string{}
	for _, i := range b.inbox() {
		out = append(out, i.Vuln+" "+string(i.Why))
	}
	return strings.Join(out, ", ")
}

var ok = oas.DecideRequest{Action: "validate", Comment: "agreed"}
var no = oas.DecideRequest{Action: "reject", Comment: "not convincing"}

func (b *bench) kev(vuln string) {
	b.t.Helper()
	if err := b.store.PutKEV(context.Background(), []string{vuln}); err != nil {
		b.t.Fatal(err)
	}
}

func TestInbox(t *testing.T) {
	b := newBench(t)
	crit, high, kev := finding("CVE-2026-0001", scan.Critical), finding("CVE-2026-0002", scan.High), finding("CVE-2026-0003", scan.High)
	kev.KEV, kev.Fixed = true, ""
	low := finding("CVE-2026-0004", scan.Medium)
	img := b.scanned("team/app", "1.0", crit, high, kev, low)
	b.scanned("team/app", "1.1", high)
	got := b.inbox()
	if len(got) != 3 || got[0].Vuln != kev.Vuln || got[1].Vuln != crit.Vuln || got[2].Vuln != high.Vuln {
		t.Fatalf("KEV first, then severity, and nothing below High: %+v", got)
	}
	if k := got[0]; k.Suggested.Likelihood != 4 || k.Suggested.Treatment != "mitigate" || k.Why != "new" || k.EntryId != nil || k.Places[0].ImageId != img {
		t.Errorf("%+v", k)
	}
	if h := got[2]; len(h.Places) != 2 || h.Suggested.Treatment != "until_fix" || *h.Fixed != "4.17.21" || !h.Suggested.ExpiresOn.After(time.Now()) {
		t.Errorf("%+v", h)
	}
	// Other projects see nothing of it.
	if n := len(decode[[]oas.InboxItem](t, b.must(200, b.login("oscar"), "GET", "/projects/"+b.other+"/risks/inbox", nil))); n != 0 {
		t.Errorf("%d items leaked", n)
	}
	id := b.submit(high.Vuln)
	if w := b.why(); w != "CVE-2026-0003 new, CVE-2026-0001 new" {
		t.Errorf("a pending risk is still in the inbox: %s", w)
	}
	b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", no)
	last := b.inbox()[2]
	if last.Vuln != high.Vuln || last.Why != "rejected" || last.EntryId.String() != id || last.Suggested.Justification != assess().Justification || last.Suggested.Likelihood != 2 {
		t.Errorf("the rejected assessment must prefill the form: %+v", last)
	}
	id = b.submit(high.Vuln)
	b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", ok)
	if w := b.why(); w != "CVE-2026-0003 new, CVE-2026-0001 new" {
		t.Errorf("%s", w)
	}
	d := decode[oas.ImageDetail](t, b.must(200, b.rob, "GET", "/projects/"+b.project+"/images/"+img.String(), nil))
	for _, f := range d.Findings {
		has := f.Decision != nil
		if has != (f.Id == high.Vuln) || has && (!f.Decision.Covers || f.Decision.Status != "validated" || f.Decision.Comment != "agreed" || f.Decision.EntryId.String() != id) {
			t.Errorf("%s: %+v", f.Id, f.Decision)
		}
	}
	b.mustOwnerExec("UPDATE risk_entries SET expires_on = current_date - 1 WHERE state = 'validated'")
	if w := b.why(); w != "CVE-2026-0003 new, CVE-2026-0001 new, CVE-2026-0002 expired" {
		t.Errorf("%s", w)
	}
	// The scanner now rates it higher than what was accepted.
	b.mustOwnerExec("UPDATE risk_entries SET expires_on = current_date + 30 WHERE state = 'validated'")
	high.Severity = scan.Critical
	b.scanned("team/app", "1.1", high)
	if w := b.why(); w != "CVE-2026-0003 new, CVE-2026-0001 new, CVE-2026-0002 worse" {
		t.Errorf("%s", w)
	}
}

func TestSubmit(t *testing.T) {
	b := newBench(t)
	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High), finding("CVE-2026-0002", scan.Medium))
	id := b.submit("CVE-2026-0001")
	d := b.entry(id)
	if e := d.Entry; e.Status != "pending" || e.Severity != "high" || e.Requester != "dave" || e.Score != 6 || e.Level != "medium" || e.Registry != "hub" || *e.Fixed != "4.17.21" ||
		len(d.Assessments) != 1 || d.Assessments[0].ByManager || len(d.Decisions) != 1 || d.Decisions[0].Action != "submitted" {
		t.Errorf("%+v", d)
	}
	b.refused(409, "already_open", b.olivia, "POST", b.risks(), b.request("CVE-2026-0001", assess()))

	mod := func(fn func(*oas.SubmitRiskRequest)) oas.SubmitRiskRequest {
		r := b.request("CVE-2026-0001", assess())
		fn(&r)
		return r
	}
	for name, c := range map[string]struct {
		code string
		req  oas.SubmitRiskRequest
	}{
		"medium cannot be whitelisted": {"no_finding", b.request("CVE-2026-0002", assess())},
		"unknown CVE":                  {"no_finding", b.request("CVE-2026-9999", assess())},
		"another version":              {"no_finding", mod(func(r *oas.SubmitRiskRequest) { r.Version = "4.17.1" })},
		"another package":              {"no_finding", mod(func(r *oas.SubmitRiskRequest) { r.Package = "other" })},
		"another ecosystem":            {"no_finding", mod(func(r *oas.SubmitRiskRequest) { r.Family = "pypi" })},
		"another repository":           {"no_finding", mod(func(r *oas.SubmitRiskRequest) { r.Repository = "team/web" })},
		"another registry":             {"no_finding", mod(func(r *oas.SubmitRiskRequest) { r.RegistryId = uuid.New() })},
		"critical residual":            {"invalid_risk", mod(func(r *oas.SubmitRiskRequest) { r.Assessment.Likelihood, r.Assessment.Impact = 4, 5 })},
		"expired":                      {"invalid_risk", mod(func(r *oas.SubmitRiskRequest) { r.Assessment.ExpiresOn = in(0) })},
		"too long": {"invalid_risk", mod(func(r *oas.SubmitRiskRequest) {
			r.Assessment.Likelihood, r.Assessment.Impact, r.Assessment.ExpiresOn = 4, 4, in(250)
		})},
		"no justification": {"invalid_risk", mod(func(r *oas.SubmitRiskRequest) { r.Assessment.Justification = "          " })},
	} {
		w := b.do(b.olivia, "POST", b.risks(), c.req)
		if got := decode[oas.Error](t, w).Code; w.Code != 422 || got != c.code {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for _, who := range []string{b.rob, b.rita, b.audrey, b.bg, b.login("oscar")} {
		b.must(403, who, "POST", b.risks(), b.request("CVE-2026-0001", assess()))
	}
	// Scans of another project's images are not this project's findings.
	b.must(422, b.login("oscar"), "POST", "/projects/"+b.other+"/risks", b.request("CVE-2026-0001", assess()))

	t.Run("withdraw", func(t *testing.T) {
		path := b.risks() + "/" + id + "/withdraw"
		b.must(204, b.olivia, "PUT", "/projects/"+b.project+"/members/dina", oas.MemberRoleRequest{Role: "developer"})
		b.must(403, b.login("dina"), "POST", path, nil)
		b.must(404, b.login("oscar"), "POST", "/projects/"+b.other+"/risks/"+id+"/withdraw", nil)
		b.must(204, b.dave, "POST", path, nil)
		b.must(409, b.dave, "POST", path, nil)
		b.must(409, b.rita, "POST", b.risks()+"/"+id+"/decision", ok)
		if w := b.why(); w != "CVE-2026-0001 new" {
			t.Errorf("%s", w)
		}
		again := b.submit("CVE-2026-0001")
		b.must(204, b.olivia, "POST", b.risks()+"/"+again+"/withdraw", nil) // a project owner
	})
	t.Run("an undecided request that expired does not block a new one", func(t *testing.T) {
		old := b.submit("CVE-2026-0001")
		b.mustOwnerExec("UPDATE risk_entries SET expires_on = current_date - 1 WHERE state = 'pending'")
		b.refused(409, "decided", b.rita, "POST", b.risks()+"/"+old+"/decision", ok)
		fresh := b.submit("CVE-2026-0001")
		b.status(old, "withdrawn")
		b.status(fresh, "pending")
	})
	t.Run("archived", func(t *testing.T) {
		open := b.risks() + "/" + decode[oas.RiskList](t, b.must(200, b.rob, "GET", b.risks(), nil)).Entries[0].Id.String()
		b.must(200, b.bg, "PUT", "/platform/projects/"+b.project+"/archived", oas.ArchivedRequest{Archived: true})
		b.refused(409, "archived", b.dave, "POST", b.risks(), b.request("CVE-2026-0001", assess()))
		b.refused(409, "archived", b.rita, "POST", open+"/decision", ok)
		b.refused(409, "archived", b.dave, "POST", open+"/withdraw", nil)
	})
}

func TestDecisions(t *testing.T) {
	b := newBench(t)
	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High), finding("CVE-2026-0002", scan.Critical), finding("CVE-2026-0003", scan.High))
	decision := func(id string) string { return b.risks() + "/" + id + "/decision" }

	t.Run("only the project's risk managers decide", func(t *testing.T) {
		id := b.submit("CVE-2026-0001")
		b.must(204, b.bg, "PUT", "/platform/risk-managers/"+b.other+"/rolf", nil)
		for _, who := range []string{b.dave, b.olivia, b.rob, b.audrey, b.bg, b.login("rolf"), b.login("oscar")} {
			b.must(403, who, "POST", decision(id), ok)
		}
		// Nor through a project whose risks they do manage.
		b.must(404, b.login("rolf"), "POST", "/projects/"+b.other+"/risks/"+id+"/decision", ok)
		b.must(400, b.rita, "POST", decision(id), oas.DecideRequest{Action: "validate"})
		b.refused(422, "comment_required", b.rita, "POST", decision(id), oas.DecideRequest{Action: "validate", Comment: "   "})
		b.status(id, "pending")
		b.must(204, b.rita, "POST", decision(id), ok)
		d := b.entry(id)
		if d.Entry.Status != "validated" || !slices.Equal(d.Entry.Validators, []string{"rita"}) || d.Entry.LastComment != "agreed" {
			t.Errorf("%+v", d.Entry)
		}
		b.refused(409, "decided", b.rene, "POST", decision(id), ok)
		b.must(204, b.rene, "POST", decision(id), no) // revokes it
		b.status(id, "rejected")
		b.refused(409, "decided", b.rene, "POST", decision(id), no)
	})

	t.Run("a risk manager cannot decide on their own request", func(t *testing.T) {
		b.must(204, b.olivia, "PUT", "/projects/"+b.project+"/members/rita", oas.MemberRoleRequest{Role: "developer"})
		id := decode[oas.RiskRef](t, b.must(201, b.rita, "POST", b.risks(), b.request("CVE-2026-0002", assess()))).RiskId.String()
		b.refused(403, "own_request", b.rita, "POST", decision(id), ok)
		b.refused(403, "own_request", b.rita, "POST", decision(id), no)
		res := decode[[]oas.BulkResult](t, b.must(200, b.rita, "POST", "/risks/decisions", oas.BulkRequest{Entries: []uuid.UUID{uuid.MustParse(id)}, Comment: "mine"}))
		if res[0].Ok {
			t.Error("bulk validation allowed it")
		}
		for _, e := range decode[[]oas.RiskEntry](t, b.must(200, b.rita, "GET", "/risks/decisions", nil)) {
			if e.Id.String() == id {
				t.Error("their own request is in their inbox")
			}
		}
		// Even code that forgot the rule could not record it.
		rita := decode[oas.Me](t, b.must(200, b.rita, "GET", "/me", nil)).Id
		if err := b.store.AddDecision(context.Background(), gen.AddDecisionParams{EntryID: uuid.MustParse(id), ActorID: rita, Actor: "rita", Action: "validated"}); err == nil {
			t.Error("the database accepted it")
		}
		b.must(204, b.rene, "POST", decision(id), ok)
		b.must(204, b.olivia, "DELETE", "/projects/"+b.project+"/members/rita", nil)
	})

	t.Run("an adjustment keeps both versions and is checked again", func(t *testing.T) {
		id := b.submit("CVE-2026-0003", func(a *oas.Assessment) { a.ExpiresOn = in(300) })
		// 4×4 = 16 is High: 300 days are too many. 5×5 cannot be accepted.
		b.refused(422, "invalid_risk", b.rita, "POST", decision(id), oas.DecideRequest{Action: "validate", Comment: "x", Likelihood: ptr(4), Impact: ptr(4)})
		b.refused(422, "invalid_risk", b.rita, "POST", decision(id), oas.DecideRequest{Action: "validate", Comment: "x", Likelihood: ptr(5), Impact: ptr(5)})
		b.must(400, b.rita, "POST", decision(id), oas.DecideRequest{Action: "validate", Comment: "x", Likelihood: ptr(6)})
		if d := b.entry(id); len(d.Assessments) != 1 || d.Entry.Status != "pending" {
			t.Errorf("a refused adjustment left traces: %+v", d)
		}
		b.must(204, b.rita, "POST", decision(id), oas.DecideRequest{Action: "validate", Comment: "more likely than that", Likelihood: ptr(3)})
		d := b.entry(id)
		if len(d.Assessments) != 2 || d.Assessments[0].Score != 6 || d.Assessments[1].Score != 9 || !d.Assessments[1].ByManager || d.Assessments[1].Author != "rita" || d.Assessments[0].Author != "dave" ||
			d.Entry.Score != 9 || !d.Entry.ByManager || d.Assessments[1].Assessment.Justification != d.Assessments[0].Assessment.Justification {
			t.Errorf("%+v", d)
		}
	})

	t.Run("history cannot be rewritten", func(t *testing.T) {
		for _, sql := range []string{"UPDATE risk_assessments SET likelihood = 1", "DELETE FROM risk_assessments", "UPDATE risk_decisions SET actor = 'x'", "DELETE FROM risk_decisions", "DELETE FROM risk_entries"} {
			if _, err := b.store.Pool.Exec(context.Background(), sql); err == nil {
				t.Errorf("the service role may: %s", sql)
			}
		}
		for _, sql := range []string{"UPDATE risk_assessments SET likelihood = 1", "DELETE FROM risk_decisions"} {
			if err := b.ownerExec(sql); err == nil {
				t.Errorf("even the owner must not: %s", sql)
			}
		}
	})
	t.Run("audit", func(t *testing.T) {
		body := b.must(200, b.bg, "GET", "/platform/audit?limit=200&projectId="+b.project, nil).Body.String()
		for _, want := range []string{"risk.submitted", "risk.validated", "risk.rejected", `"state":"pending"`, `"state":"validated"`} {
			if !strings.Contains(body, want) {
				t.Errorf("no %s", want)
			}
		}
	})
}

func TestKnownExploited(t *testing.T) {
	b := newBench(t)
	f := finding("CVE-2026-0001", scan.High)
	f.KEV = true
	b.scanned("team/app", "1.0", f, finding("CVE-2026-0002", scan.High))
	b.kev(f.Vuln)
	decision := func(id string) string { return b.risks() + "/" + id + "/decision" }

	id := b.submit(f.Vuln)
	b.must(204, b.rita, "POST", decision(id), ok)
	b.status(id, "pending_second")
	if len(b.inbox()) != 1 {
		t.Errorf("%s", b.why())
	}
	b.refused(409, "decided", b.rita, "POST", decision(id), ok)
	res := decode[[]oas.BulkResult](t, b.must(200, b.rita, "POST", "/risks/decisions", oas.BulkRequest{Entries: []uuid.UUID{uuid.MustParse(id)}, Comment: "again"}))
	if res[0].Ok {
		t.Error("one person validated twice")
	}
	rita := decode[oas.Me](t, b.must(200, b.rita, "GET", "/me", nil)).Id
	if err := b.store.AddDecision(context.Background(), gen.AddDecisionParams{EntryID: uuid.MustParse(id), ActorID: rita, Actor: "rita", Action: "validated"}); err == nil {
		t.Error("the database accepted a second validation by one person")
	}
	b.refused(422, "no_adjustment", b.rene, "POST", decision(id), oas.DecideRequest{Action: "validate", Comment: "x", Impact: ptr(1)})
	b.must(204, b.rene, "POST", decision(id), ok)
	if d := b.entry(id); d.Entry.Status != "validated" || !slices.Equal(d.Entry.Validators, []string{"rita", "rene"}) {
		t.Errorf("%+v", d.Entry)
	}

	// Validated by one, and then it becomes known exploited.
	late := b.submit("CVE-2026-0002")
	b.must(204, b.rita, "POST", decision(late), ok)
	if len(b.inbox()) != 0 {
		t.Errorf("%s", b.why())
	}
	g := finding("CVE-2026-0002", scan.High)
	g.KEV = true
	b.kev(g.Vuln)
	b.scanned("team/app", "1.0", f, g)
	if w := b.why(); w != "CVE-2026-0002 needs_second" {
		t.Errorf("%s", w)
	}
	mine := func(who string) int {
		return len(decode[[]oas.RiskEntry](t, b.must(200, who, "GET", "/risks/decisions", nil)))
	}
	if mine(b.rita) != 0 || mine(b.rene) != 1 || mine(b.dave) != 0 || mine(b.audrey) != 0 {
		t.Errorf("rita %d, rene %d, dave %d", mine(b.rita), mine(b.rene), mine(b.dave))
	}
	b.must(204, b.rene, "POST", decision(late), ok)
	if len(b.inbox()) != 0 || mine(b.rene) != 0 {
		t.Errorf("%s", b.why())
	}

	// With a single risk manager there is no way around the second.
	b.must(204, b.bg, "DELETE", "/platform/risk-managers/"+b.project+"/rene", nil)
	h := finding("CVE-2026-0003", scan.High)
	h.KEV = true
	b.kev(h.Vuln)
	b.scanned("team/app", "1.0", h)
	alone := b.submit(h.Vuln)
	b.must(204, b.rita, "POST", decision(alone), ok)
	b.refused(409, "decided", b.rita, "POST", decision(alone), ok)
	b.status(alone, "pending_second")
}

func TestRenewal(t *testing.T) {
	b := newBench(t)
	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High))
	decision := func(id string) string { return b.risks() + "/" + id + "/decision" }
	old := b.submit("CVE-2026-0001")
	b.must(204, b.rita, "POST", decision(old), ok)
	renew := func(id string, a oas.Assessment) string {
		return decode[oas.RiskRef](t, b.must(201, b.dave, "POST", b.risks()+"/"+id+"/renew", a)).RiskId.String()
	}
	next := renew(old, assess(func(a *oas.Assessment) { a.ExpiresOn = in(90) }))
	if e := b.entry(next).Entry; e.Status != "pending" || e.Renews == nil || e.Renews.String() != old {
		t.Errorf("%+v", e)
	}
	b.status(old, "validated") // stays in force
	if len(b.inbox()) != 0 {
		t.Errorf("%s", b.why())
	}
	b.refused(409, "already_open", b.olivia, "POST", b.risks()+"/"+old+"/renew", assess())
	b.must(204, b.rita, "POST", decision(next), no)
	b.status(old, "validated") // a rejected renewal does not revoke it
	if len(b.inbox()) != 0 {
		t.Errorf("%s", b.why())
	}
	third := renew(old, assess(func(a *oas.Assessment) { a.ExpiresOn = in(120) }))
	b.must(204, b.rita, "POST", decision(third), ok)
	b.status(old, "superseded")
	b.status(third, "validated")
	b.must(404, b.login("oscar"), "POST", "/projects/"+b.other+"/risks/"+old+"/renew", assess())
	list := decode[oas.RiskList](t, b.must(200, b.rob, "GET", b.risks(), nil))
	if c := list.Counters; c.Validated != 1 || c.Pending != 0 || c.Expiring != 0 || c.ExpiredOrRejected != 1 || len(list.Entries) != 3 {
		t.Errorf("%+v", c)
	}
	for days, want := range map[int]int{30: 1, 31: 0, 0: 1} {
		b.mustOwnerExec(fmt.Sprintf("UPDATE risk_entries SET expires_on = (now() at time zone 'utc')::date + %d WHERE state = 'validated'", days))
		if c := decode[oas.RiskList](t, b.must(200, b.rob, "GET", b.risks(), nil)).Counters; c.Expiring != want {
			t.Errorf("%d days: %+v", days, c)
		}
	}
	// The package was updated: there is nothing left to renew.
	b.scanned("team/app", "1.0")
	b.refused(422, "no_finding", b.dave, "POST", b.risks()+"/"+third+"/renew", assess())
}

func TestBulkValidation(t *testing.T) {
	b := newBench(t)
	var fs []scan.Finding
	for i := range 4 {
		fs = append(fs, finding(fmt.Sprintf("CVE-2026-000%d", i), scan.High))
	}
	b.scanned("team/app", "1.0", fs...)
	var ids []uuid.UUID
	for _, f := range fs {
		ids = append(ids, uuid.MustParse(b.submit(f.Vuln)))
	}
	b.must(204, b.rita, "POST", b.risks()+"/"+ids[0].String()+"/decision", no)
	// One already decided, one unknown: the others still go through.
	res := decode[[]oas.BulkResult](t, b.must(200, b.rita, "POST", "/risks/decisions", oas.BulkRequest{Entries: append(slices.Clone(ids), uuid.New()), Comment: "reviewed together"}))
	got := []bool{}
	for _, r := range res {
		got = append(got, r.Ok)
	}
	if !slices.Equal(got, []bool{false, true, true, true, false}) {
		t.Errorf("%+v", res)
	}
	for _, id := range ids[1:] {
		d := b.entry(id.String())
		if d.Entry.Status != "validated" || d.Decisions[1].Comment != "reviewed together" || d.Decisions[1].Actor != "rita" {
			t.Errorf("%+v", d)
		}
	}
	n := len(decode[oas.AuditPage](t, b.must(200, b.bg, "GET", "/platform/audit?action=risk.validated", nil)).Entries)
	if n != 3 {
		t.Errorf("%d audit records for 3 validations", n)
	}
	// Nobody else can use it, for anything.
	b.scanned("team/app", "1.0", finding("CVE-2026-0000", scan.High))
	open := uuid.MustParse(b.submit("CVE-2026-0000"))
	b.must(204, b.bg, "PUT", "/platform/risk-managers/"+b.other+"/rolf", nil)
	for _, who := range []string{b.dave, b.olivia, b.audrey, b.bg, b.login("rolf")} {
		if r := decode[[]oas.BulkResult](t, b.must(200, who, "POST", "/risks/decisions", oas.BulkRequest{Entries: []uuid.UUID{open}, Comment: "x"})); r[0].Ok {
			t.Error("someone else validated")
		}
	}
	b.status(open.String(), "pending")
	b.must(400, b.rita, "POST", "/risks/decisions", oas.BulkRequest{Entries: make([]uuid.UUID, 201), Comment: "x"})
}

// Only the validation that leaves nothing blocking queues the image.
func TestLastValidationQueues(t *testing.T) {
	b := newBench(t)
	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High), finding("CVE-2026-0002", scan.High))
	b.scanned("team/other", "1.0", finding("CVE-2026-0003", scan.High))
	queued := func() (n int) {
		if err := b.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sync_runs WHERE trigger = 'risk'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	validate := func(id string) { t.Helper(); b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", ok) }
	first, second := b.submit("CVE-2026-0001"), b.submit("CVE-2026-0002")
	validate(first)
	if queued() != 0 {
		t.Error("queued while something still blocks")
	}
	validate(second)
	if queued() != 1 {
		t.Errorf("%d runs", queued())
	}
	// While that run is going, another tag is unblocked: it must not be forgotten.
	b.scanned("team/app", "2.0", finding("CVE-2026-0004", scan.High))
	validate(b.submit("CVE-2026-0004"))
	var soon bool
	if err := b.store.Pool.QueryRow(context.Background(), "SELECT next_run_at < now() + interval '3 minutes' FROM rules").Scan(&soon); err != nil || !soon || queued() != 1 {
		t.Errorf("soon %v, %d runs, %v", soon, queued(), err)
	}
}

// Two managers press the button at the same moment.
func TestConcurrentDecisions(t *testing.T) {
	b := newBench(t)
	f := finding("CVE-2026-0001", scan.High)
	b.scanned("team/app", "1.0", f)
	for range 10 {
		id := b.submit(f.Vuln)
		var wg sync.WaitGroup
		codes := make([]int, 4)
		for i, c := range []struct {
			who string
			d   oas.DecideRequest
		}{{b.rita, ok}, {b.rene, no}, {b.rita, ok}, {b.rene, ok}} {
			wg.Go(func() { codes[i] = b.do(c.who, "POST", b.risks()+"/"+id+"/decision", c.d).Code })
		}
		wg.Wait()
		d := b.entry(id)
		validations := 0
		for _, x := range d.Decisions {
			if x.Action == "validated" {
				validations++
			}
		}
		if validations > 1 || slices.Contains(codes, 500) || d.Entry.Status != "validated" && d.Entry.Status != "rejected" {
			t.Fatalf("%v %+v", codes, d.Decisions)
		}
		if d.Entry.Status == "validated" {
			b.must(204, b.rene, "POST", b.risks()+"/"+id+"/decision", no)
		}
	}
	// And two people submit the same risk.
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Go(func() {
			codes[i] = b.do([]string{b.dave, b.olivia}[i%2], "POST", b.risks(), b.request(f.Vuln, assess())).Code
		})
	}
	wg.Wait()
	slices.Sort(codes)
	if !slices.Equal(codes, []int{201, 409, 409, 409, 409, 409}) {
		t.Errorf("%v", codes)
	}
}

func TestPolicies(t *testing.T) {
	b := newBench(t)
	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High), finding("CVE-2026-0002", scan.Critical))
	path := "/projects/" + b.project + "/settings/policy"
	pol := func(mod ...func(*oas.Policy)) oas.Policy {
		p := toPolicy(policy.Default())
		for _, m := range mod {
			m(&p)
		}
		return p
	}
	get := func() oas.ProjectPolicy { return decode[oas.ProjectPolicy](t, b.must(200, b.rita, "GET", path, nil)) }
	if p := get(); p.Project != nil || p.Effective != pol() || p.Platform != pol() {
		t.Errorf("%+v", p)
	}
	for _, c := range []struct {
		code string
		p    oas.Policy
	}{{"not_stricter", pol(func(p *oas.Policy) { p.SecondForKev = false })}, {"not_stricter", pol(func(p *oas.Policy) { p.MaxMonthsHigh = 9 })}, {"not_stricter", pol(func(p *oas.Policy) { p.HighFrom = 12 })},
		{"invalid_policy", pol(func(p *oas.Policy) { p.HighFrom = 3 })}} {
		b.refused(422, c.code, b.olivia, "PUT", path, c.p)
	}
	for _, who := range []string{b.dave, b.rob, b.audrey} {
		b.must(403, who, "GET", path, nil)
	}
	b.must(200, b.bg, "GET", path, nil)
	b.must(403, b.rita, "PUT", path, pol())

	// Stricter: 2×3 = 6 now counts as High, for two months at most.
	b.must(204, b.olivia, "PUT", path, pol(func(p *oas.Policy) { p.MediumFrom, p.HighFrom, p.MaxMonthsHigh = 3, 6, 1 }))
	b.refused(422, "invalid_risk", b.dave, "POST", b.risks(), b.request("CVE-2026-0001", assess()))
	id := b.submit("CVE-2026-0001", func(a *oas.Assessment) { a.ExpiresOn = in(20) })
	if e := b.entry(id).Entry; e.Level != "high" {
		t.Errorf("%+v", e)
	}
	b.must(204, b.olivia, "DELETE", path, nil)
	late := b.submit("CVE-2026-0002")
	// Tightened between the request and the decision: the decision is checked.
	b.must(204, b.olivia, "PUT", path, pol(func(p *oas.Policy) { p.MediumFrom, p.HighFrom, p.MaxMonthsHigh = 3, 6, 1 }))
	b.refused(422, "invalid_risk", b.rita, "POST", b.risks()+"/"+late+"/decision", ok)
	b.must(204, b.olivia, "DELETE", path, nil)

	// A second validation for every Critical, for this project only.
	b.must(204, b.olivia, "PUT", path, pol(func(p *oas.Policy) { p.SecondForCritical = true }))
	b.must(204, b.rita, "POST", b.risks()+"/"+late+"/decision", ok)
	b.status(late, "pending_second")
	b.must(204, b.rene, "POST", b.risks()+"/"+late+"/decision", ok)
	b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", ok)
	b.status(id, "validated")

	t.Run("platform", func(t *testing.T) {
		strict := oas.Rating{}
		set := func(p oas.Policy, r oas.Rating) *httptest.ResponseRecorder {
			return b.do(b.bg, "PUT", "/platform/policy", oas.PlatformPolicy{Policy: p, Rating: r})
		}
		for name, p := range map[string]oas.Policy{"no KEV rule": pol(func(p *oas.Policy) { p.SecondForKev = false }), "nine months": pol(func(p *oas.Policy) { p.MaxMonthsHigh = 9 }), "inverted": pol(func(p *oas.Policy) { p.MediumFrom = 24 })} {
			if w := set(p, strict); w.Code != 422 {
				t.Errorf("%s: %d", name, w.Code)
			}
		}
		// Tightened below a project that had its own, looser choice.
		if w := set(pol(func(p *oas.Policy) { p.MaxMonthsHigh, p.BlockUnscannable = 2, true }), strict); w.Code != 204 {
			t.Fatal(w.Body)
		}
		if p := get(); p.Effective.MaxMonthsHigh != 2 || !p.Effective.BlockUnscannable || !p.Effective.SecondForCritical || p.Project.MaxMonthsHigh != 8 {
			t.Errorf("%+v", p)
		}
		if w := set(pol(), oas.Rating{IgnoreCopiedScores: true}); w.Code != 204 {
			t.Error(w.Body)
		}
		if p := decode[oas.PlatformPolicy](t, b.must(200, b.bg, "GET", "/platform/policy", nil)); !p.Rating.IgnoreCopiedScores || p.Rating.UnratedMedium {
			t.Errorf("%+v", p)
		}
		body := b.must(200, b.bg, "GET", "/platform/audit?action=policy.platform_set", nil).Body.String()
		if strings.Count(body, "policy.platform_set") != 2 || !strings.Contains(body, `"ignoreCopiedScores":true`) {
			t.Errorf("loosening the gate must be on record: %s", body)
		}
	})
}

func TestRegister(t *testing.T) {
	b := newBench(t)
	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High))
	id := b.submit("CVE-2026-0001", func(a *oas.Assessment) { a.Justification = "=HYPERLINK(\"http://evil\") Überprüft 日本 \x07" })
	b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", oas.DecideRequest{Action: "validate", Comment: "@SUM(1)"})
	w := b.must(200, b.audrey, "GET", "/projects/"+b.project+"/risk-register.csv", nil).Body.String()
	if !strings.Contains(w, "'=HYPERLINK") || !strings.Contains(w, "'@SUM") || !strings.Contains(w, "CVE-2026-0001,hub,team/app,npm,lodash,4.17.0,4.17.21,high,no,validated") || !strings.Contains(w, "rita") {
		t.Errorf("%s", w)
	}
	p := b.must(200, b.rob, "GET", "/projects/"+b.project+"/risk-register.pdf", nil)
	if !strings.HasPrefix(p.Body.String(), "%PDF-") || p.Header().Get("Content-Type") != "application/pdf" || p.Body.Len() < 2000 {
		t.Errorf("%d bytes, %s", p.Body.Len(), p.Header())
	}
	for who, want := range map[string]int{b.bg: 200, b.login("oscar"): 403} {
		b.must(want, who, "GET", "/projects/"+b.project+"/risk-register.csv", nil)
		b.must(want, who, "GET", "/projects/"+b.project+"/risk-register.pdf", nil)
	}
	long := []oas.RiskEntry{}
	for i := range 500 {
		long = append(long, oas.RiskEntry{Vuln: fmt.Sprint("CVE-", i), Package: strings.Repeat("🙂x", 300), Requester: strings.Repeat("é", 500)})
	}
	for _, list := range [][]oas.RiskEntry{nil, long} {
		if out, err := registerPDF("P\x00roject", list, time.Now()); err != nil || len(out) < 1000 {
			t.Errorf("%d bytes, %v", len(out), err)
		}
	}
}

// --- notifications

// smtpServer accepts mail over TLS and keeps what it received.
type smtpServer struct {
	addr string
	mu   sync.Mutex
	got  []string
	fail bool
}

func newSMTP(t *testing.T, cert tls.Certificate) *smtpServer {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &smtpServer{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(l string) { _, _ = io.WriteString(c, l+"\r\n") }
	say("220 test")
	var log strings.Builder
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		log.WriteString(l)
		switch cmd := strings.ToUpper(strings.TrimSpace(l)); {
		case strings.HasPrefix(cmd, "EHLO"):
			say("250 test")
		case cmd == "DATA":
			s.mu.Lock()
			fail := s.fail
			s.mu.Unlock()
			if fail {
				say("451 later")
				continue
			}
			say("354 go")
			for {
				d, err := r.ReadString('\n')
				if err != nil {
					return
				}
				log.WriteString(d)
				if d == ".\r\n" {
					break
				}
			}
			s.mu.Lock()
			s.got = append(s.got, log.String())
			s.mu.Unlock()
			say("250 ok")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (s *smtpServer) mails() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

func TestNotifications(t *testing.T) {
	b := newBench(t)
	var mu sync.Mutex
	var hooks []string
	status, redirect := 200, ""
	var elsewhere int
	evil := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer evil.Close()
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		hooks = append(hooks, r.URL.Path+" "+string(raw))
		if redirect != "" {
			w.Header().Set("Location", redirect)
		}
		w.WriteHeader(status)
	}))
	defer hook.Close()
	smtp := newSMTP(t, hook.TLS.Certificates[0])
	host, port, _ := net.SplitHostPort(smtp.addr)
	var n int
	fmt.Sscan(port, &n)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hook.Certificate().Raw})
	m, err := notify.NewMail(host, n, "", "", true, ca)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := secrets.NewHPKEDecrypter(b.priv)
	if err != nil {
		t.Fatal(err)
	}
	sender := &notify.Sender{Store: b.store, Secrets: dec, Egress: (&egress.Factory{}).AllowLoopbackForTests(), Options: egress.Options{Direct: true, CA: ca}, Mail: m, From: "oci-sync@example.test"}
	c, err := jobs.NewBuilder(b.store, nil, &jobs.Work{Notify: sender})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = c.StopAndCancel(ctx)
	}()

	path := "/projects/" + b.project + "/settings/notifications"
	secret := hook.URL + "/services/T0/s3cret-hook"
	for name, r := range map[string]oas.SetNotificationsRequest{
		"bad email": {Emails: []string{"nope"}}, "name": {Emails: []string{"A <a@example.test>"}}, "header injection": {Emails: []string{"a@example.test\r\nBcc: b@example.test"}},
		"http": {Webhook: ptr("http://hook.example/x")}, "credentials": {Webhook: ptr("https://u:p@hook.example/x")}, "no host": {Webhook: ptr("https:///x")},
	} {
		r.Events = []oas.NotificationEvent{}
		if r.Emails == nil {
			r.Emails = []string{}
		}
		if w := b.do(b.olivia, "PUT", path, r); w.Code != 422 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	b.must(400, b.olivia, "PUT", path, map[string]any{"emails": []string{}, "events": []string{"nonsense"}})
	set := func(r oas.SetNotificationsRequest) { t.Helper(); b.must(204, b.olivia, "PUT", path, r) }
	set(oas.SetNotificationsRequest{Emails: []string{"sec@example.test", "dev@example.test"}, Webhook: &secret, Events: []oas.NotificationEvent{"risk_submitted", "risk_rejected", "risk_expiring"}})
	got := b.must(200, b.rita, "GET", path, nil).Body.String()
	all := got + b.must(200, b.bg, "GET", "/platform/audit?limit=200", nil).Body.String()
	if !strings.Contains(got, `"hasWebhook":true`) || strings.Contains(all, "s3cret-hook") {
		t.Errorf("the webhook URL is a credential: %s", got)
	}

	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High))
	wait := func(want int) (string, string) {
		t.Helper()
		eventually(t, "the notifications", func() (int, bool) {
			mu.Lock()
			defer mu.Unlock()
			return 0, len(hooks) >= want && len(smtp.mails()) >= want
		})
		b.settled("notify")
		mu.Lock()
		defer mu.Unlock()
		if len(hooks) != want || len(smtp.mails()) != want {
			t.Fatalf("%d hooks and %d mails, want %d", len(hooks), len(smtp.mails()), want)
		}
		return hooks[want-1], smtp.mails()[want-1]
	}
	id := b.submit("CVE-2026-0001")
	h, mail := wait(1)
	if !strings.HasPrefix(h, "/services/T0/s3cret-hook ") || !strings.Contains(h, `"event":"risk_submitted"`) || !strings.Contains(h, "CVE-2026-0001") {
		t.Errorf("%s", h)
	}
	if !strings.Contains(mail, "Subject: [OCI Sync] mine: CVE-2026-0001 waits for validation") || !strings.Contains(mail, "RCPT TO:<sec@example.test>") || strings.Contains(mail, "\nTo:") || strings.Contains(mail, "\nBcc:") {
		t.Errorf("%s", mail)
	}
	b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", ok) // not subscribed
	b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", no)
	if h, _ := wait(2); !strings.Contains(h, "risk_rejected") || !strings.Contains(h, "not convincing") {
		t.Errorf("%s", h)
	}

	t.Run("reminders, 30 and 7 days ahead, once each", func(t *testing.T) {
		id := b.submit("CVE-2026-0001")
		wait(3)
		b.must(204, b.rita, "POST", b.risks()+"/"+id+"/decision", ok)
		now := time.Now().UTC()
		remind := func(days int) {
			t.Helper()
			b.mustOwnerExec(fmt.Sprintf("UPDATE risk_entries SET expires_on = '%s'::date WHERE state = 'validated'", now.AddDate(0, 0, days).Format(time.DateOnly)))
			for range 2 {
				if err := jobs.SendReminders(context.Background(), b.store, c, now); err != nil {
					t.Fatal(err)
				}
			}
			b.settled("notify")
		}
		remind(31)
		wait(3)
		remind(30)
		if h, _ := wait(4); !strings.Contains(h, "risk_expiring") || !strings.Contains(h, "within 30 days") || !strings.Contains(h, "CVE-2026-0001") {
			t.Errorf("%s", h)
		}
		remind(8)
		wait(4)
		remind(7)
		if h, _ := wait(5); !strings.Contains(h, "within 7 days") {
			t.Errorf("%s", h)
		}
		// The first reminder comes late: only the one that still says something.
		b.mustOwnerExec("DELETE FROM risk_reminders")
		remind(5)
		if h, _ := wait(6); !strings.Contains(h, "within 7 days") {
			t.Errorf("%s", h)
		}
		remind(0)
		wait(6)
		remind(-1) // expired: it is in the inbox now
		wait(6)
	})

	t.Run("a failing channel is retried and named, never with its address", func(t *testing.T) {
		mu.Lock()
		status = 500
		mu.Unlock()
		b.mustOwnerExec("UPDATE risk_entries SET state = 'rejected' WHERE state = 'validated'")
		b.submit("CVE-2026-0001")
		var msg string
		eventually(t, "the failure", func() (int, bool) {
			err := b.store.Pool.QueryRow(context.Background(), "SELECT message FROM notifications WHERE sent_at IS NULL AND message <> ''").Scan(&msg)
			return 0, err == nil
		})
		var jobErr string
		eventually(t, "the job error", func() (int, bool) {
			err := b.store.Pool.QueryRow(context.Background(), "SELECT errors::text FROM river_job WHERE kind = 'notify' AND state = 'retryable'").Scan(&jobErr)
			return 0, err == nil
		})
		if msg != "webhook: the receiver answered 500" || strings.Contains(jobErr+msg, "s3cret") || strings.Contains(jobErr, "127.0.0.1") {
			t.Errorf("%q %q", msg, jobErr)
		}
		mu.Lock()
		status, redirect = 302, evil.URL
		mu.Unlock()
		n, err := b.store.Pool.Query(context.Background(), "SELECT id FROM notifications WHERE sent_at IS NULL")
		if err != nil {
			t.Fatal(err)
		}
		n.Next()
		var nid uuid.UUID
		_ = n.Scan(&nid)
		n.Close()
		row, err := b.store.Notification(context.Background(), nid)
		if err != nil {
			t.Fatal(err)
		}
		if err := sender.Send(context.Background(), row); err == nil || elsewhere != 0 {
			t.Errorf("a redirect was followed: %v, %d", err, elsewhere)
		}
		strict := *sender
		strict.Egress = &egress.Factory{}
		if err := strict.Send(context.Background(), row); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("an internal address was used: %v", err)
		}
		strict = *sender
		strict.Mail = nil
		mu.Lock()
		status, redirect = 200, ""
		mu.Unlock()
		if err := strict.Send(context.Background(), row); err == nil || err.Error() != "email: no mail server is configured" {
			t.Errorf("%v", err)
		}
		if plain, err := notify.NewMail("127.0.0.1", n2(smtp.addr), "", "", false, ca); err != nil {
			t.Error(err)
		} else {
			strict.Mail = plain // expects STARTTLS on a server that speaks TLS at once
			if err := strict.Send(context.Background(), row); err == nil {
				t.Error("mail was sent without the configured TLS mode")
			}
		}
	})

	t.Run("an unreachable webhook does not reveal its address", func(t *testing.T) {
		dead := httptest.NewTLSServer(nil)
		url := dead.URL + "/services/T0/s3cret-hook"
		dead.Close()
		set(oas.SetNotificationsRequest{Emails: []string{}, Webhook: &url, Events: []oas.NotificationEvent{"risk_submitted"}})
		err := sender.Send(context.Background(), gen.Notification{ProjectID: uuid.MustParse(b.project), Body: []byte("{}")})
		if err == nil || err.Error() != "webhook: the request failed" {
			t.Errorf("%v", err)
		}
	})
	t.Run("mail is never sent in the clear", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		plain := &smtpServer{} // offers no STARTTLS
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go plain.serve(c)
			}
		}()
		m, err := notify.NewMail("127.0.0.1", n2(ln.Addr().String()), "", "", false, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := *sender
		s.Mail = m
		set(oas.SetNotificationsRequest{Emails: []string{"sec@example.test"}, Webhook: ptr(""), Events: []oas.NotificationEvent{"risk_submitted"}})
		if err := s.Send(context.Background(), gen.Notification{ProjectID: uuid.MustParse(b.project), Body: []byte("{}")}); err == nil || len(plain.mails()) != 0 {
			t.Errorf("%v, %d mails", err, len(plain.mails()))
		}
		set(oas.SetNotificationsRequest{Emails: []string{}, Webhook: &secret, Events: []oas.NotificationEvent{"risk_submitted"}})
	})

	t.Run("keep, replace and remove the webhook", func(t *testing.T) {
		has := func(want bool) {
			t.Helper()
			if v := decode[oas.Notifications](t, b.must(200, b.olivia, "GET", path, nil)); v.HasWebhook != want {
				t.Errorf("%+v", v)
			}
		}
		set(oas.SetNotificationsRequest{Emails: []string{}, Events: []oas.NotificationEvent{}})
		has(true)
		b.mustOwnerExec("UPDATE secrets SET created_at = now() - interval '3 hours'")
		if _, err := b.store.DeleteUnusedSecrets(context.Background()); err != nil {
			t.Fatal(err)
		}
		has(true)
		set(oas.SetNotificationsRequest{Emails: []string{}, Events: []oas.NotificationEvent{}, Webhook: ptr("")})
		has(false)
		if n, err := b.store.DeleteUnusedSecrets(context.Background()); err != nil || n != 1 {
			t.Errorf("%d secrets removed, %v", n, err)
		}
	})
}

func n2(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	var n int
	fmt.Sscan(p, &n)
	return n
}

// The requirement end to end: a blocked image, and a validated risk that
// unblocks it, through the real builder, queue and scanners.
func TestValidatedRiskUnblocksAnImage(t *testing.T) {
	l := newLine(t)
	l.feeds(opensslHigh)
	l.up.image(t, "team/app", "1.0", scantest.Image(t, scantest.Alpine()))
	rule := l.create(l.spec("team/app", oas.Filter{}))
	l.is(l.sync(rule)["1.0"], "blocked", "1 Critical or High")
	if l.cached() != 0 {
		t.Error("a blocked image is cached")
	}
	for _, u := range []string{"rita", "rene"} {
		l.must(204, l.bg, "PUT", "/platform/risk-managers/"+l.project+"/"+u, nil)
	}
	rita, rene := l.login("rita"), l.login("rene")
	risks := "/projects/" + l.project + "/risks"
	inbox := decode[[]oas.InboxItem](t, l.must(200, l.dave, "GET", risks+"/inbox", nil))
	if len(inbox) != 1 || !inbox[0].Kev || inbox[0].Package != "openssl" {
		t.Fatalf("%+v", inbox)
	}
	i := inbox[0]
	a := i.Suggested // the form, prefilled
	a.Justification, a.Mitigations, a.Impact = "reachable only from the batch network", ptr("the port is closed in the firewall"), 3
	id := decode[oas.RiskRef](t, l.must(201, l.dave, "POST", risks, oas.SubmitRiskRequest{RegistryId: i.RegistryId, Repository: i.Repository, Vuln: i.Vuln, Family: i.Family,
		Package: i.Package, Version: i.Version, Assessment: a})).RiskId.String()
	runs := func() []oas.Run {
		return decode[[]oas.Run](t, l.must(200, l.dave, "GET", l.rules()+"/"+rule.Id.String()+"/runs", nil))
	}
	l.is(l.sync(rule)["1.0"], "blocked", "") // pending covers nothing
	n := len(runs())
	l.settled("sync_rule")
	l.settled("process_item")
	l.must(204, rita, "POST", risks+"/"+id+"/decision", ok)
	if len(runs()) != n { // known exploited: one validation is not enough
		t.Error("the image was queued after the first of two validations")
	}
	l.must(204, rene, "POST", risks+"/"+id+"/decision", ok)
	rs := runs()
	if len(rs) != n+1 || rs[0].Trigger != "risk" || *rs[0].RequestedBy != "rene" {
		t.Fatalf("the last validation must queue the image: %+v", rs[0])
	}
	d := l.await(l.rules()+"/"+rule.Id.String()+"/runs/"+rs[0].Id.String(), func(d oas.RunDetail) bool { return d.Run.Status == "done" })
	l.is(d.Items[0], "pushed", "")
	if in := decode[[]oas.InboxItem](t, l.must(200, l.dave, "GET", risks+"/inbox", nil)); len(in) != 0 {
		t.Errorf("the inbox still shows what was accepted and pushed: %+v", in)
	}
	if l.cached() != 1 {
		t.Error("what was pushed stays cached until it expires")
	}

	t.Run("fixed upstream", func(t *testing.T) {
		// Nothing accepted here: the vulnerable version is simply gone.
		l.up.image(t, "team/fixed", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "v", "1.0.0")))
		r := l.create(l.spec("team/fixed", oas.Filter{}))
		l.is(l.sync(r)["1.0"], "blocked", "")
		waiting := func() (n int) {
			for _, i := range decode[[]oas.InboxItem](t, l.must(200, l.dave, "GET", risks+"/inbox", nil)) {
				if i.Repository == "team/fixed" {
					n++
				}
			}
			return
		}
		if waiting() != 1 {
			t.Error("a blocked image is not in the inbox")
		}
		l.up.image(t, "team/fixed", "1.0", scantest.Image(t, scantest.Files{"etc/os-release": "ID=alpine\nVERSION_ID=3.18.4\n", "etc/alpine-release": "3.18.4\n", "lib/apk/db/installed": "P:musl\nV:1.2.4-r0\nA:x86_64\no:musl\nL:MIT\n\n"}))
		l.is(l.sync(r)["1.0"], "pushed", "")
		if waiting() != 0 {
			t.Error("the inbox shows a finding of a version that is gone")
		}
		if err := l.work.Cache.Purge(context.Background()); err != nil { // the subtests below count what is cached
			t.Error(err)
		}
	})
	t.Run("revoked", func(t *testing.T) {
		l.must(204, rita, "POST", risks+"/"+id+"/decision", no)
		l.is(l.sync(rule)["1.0"], "blocked", "")
		if l.cached() != 0 {
			t.Error("it stayed in the cache")
		}
	})
	t.Run("expired", func(t *testing.T) {
		l.mustOwnerExec("UPDATE risk_entries SET state = 'validated'")
		l.is(l.sync(rule)["1.0"], "pushed", "")
		l.mustOwnerExec("UPDATE risk_entries SET expires_on = (now() at time zone 'utc')::date - 1")
		l.is(l.sync(rule)["1.0"], "blocked", "")
		l.mustOwnerExec("UPDATE risk_entries SET expires_on = (now() at time zone 'utc')::date")
		l.is(l.sync(rule)["1.0"], "pushed", "")
	})
	t.Run("accepted for another repository, ecosystem or project", func(t *testing.T) {
		for _, set := range []string{"repository = 'team/other'", "family = 'npm'", "package = 'musl'", "version = '3.1.0-r9'", "vuln = 'CVE-2026-9999'", "registry_id = gen_random_uuid()", "project_id = '" + l.other + "'", "severity = 2 + 1, state = 'pending'"} {
			l.mustOwnerExec("CREATE TABLE keep AS SELECT * FROM risk_entries")
			l.mustOwnerExec("UPDATE risk_entries SET " + set)
			i := l.sync(rule)["1.0"]
			l.mustOwnerExec("UPDATE risk_entries e SET repository = k.repository, family = k.family, package = k.package, version = k.version, vuln = k.vuln, registry_id = k.registry_id, project_id = k.project_id, severity = k.severity, state = k.state FROM keep k WHERE k.id = e.id")
			l.mustOwnerExec("DROP TABLE keep")
			if i.Status != "blocked" {
				t.Errorf("%s: %s", set, i.Status)
			}
		}
		l.is(l.sync(rule)["1.0"], "pushed", "")
	})
	t.Run("a project that blocks unscannable content", func(t *testing.T) {
		p := toPolicy(policy.Default())
		p.BlockUnscannable = true
		l.must(204, l.olivia, "PUT", "/projects/"+l.project+"/settings/policy", p)
		l.mustOwnerExec(`UPDATE images SET unscannable = '[{"path":"/x","reason":"y"}]'`)
		l.is(l.sync(rule)["1.0"], "incomplete", "no source can judge")
		l.must(204, l.olivia, "DELETE", "/projects/"+l.project+"/settings/policy", nil)
		l.is(l.sync(rule)["1.0"], "pushed", "")
	})
	t.Run("a blocked image is announced once", func(t *testing.T) {
		l.must(204, l.olivia, "PUT", "/projects/"+l.project+"/settings/notifications", oas.SetNotificationsRequest{Emails: []string{"a@example.test"}, Events: []oas.NotificationEvent{"image_blocked"}})
		count := func() (n int) {
			if err := l.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM notifications").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		l.mustOwnerExec("UPDATE risk_entries SET state = 'rejected'")
		for range 3 {
			l.is(l.sync(rule)["1.0"], "blocked", "")
		}
		if n := count(); n != 1 {
			t.Errorf("%d notifications", n)
		}
	})
}

// A platform admin has an owner's rights everywhere. Deciding is not one of them.
func TestAdminsOwnEveryProject(t *testing.T) {
	b := newBench(t)
	b.must(204, b.bg, "PUT", "/platform/roles/platform_admin/adam", nil)
	adam := b.login("adam")
	b.scanned("team/app", "1.0", finding("CVE-2026-0001", scan.High), finding("CVE-2026-0002", scan.High))
	set := oas.UpdateProjectSettings{DisplayName: "mine", Description: "", OwnersOnlyRules: true}

	for name, cred := range map[string]string{"adam": adam, "breakglass": b.bg} {
		for _, id := range []string{b.project, b.other} {
			b.must(200, cred, "GET", "/projects/"+id, nil)
			b.must(200, cred, "GET", "/projects/"+id+"/risks", nil)
		}
		b.must(200, cred, "PUT", "/projects/"+b.project+"/settings", set)
		b.must(204, cred, "PUT", "/projects/"+b.project+"/members/nina", oas.MemberRoleRequest{Role: "read_only"})
		b.must(204, cred, "DELETE", "/projects/"+b.project+"/members/nina", nil)
		// Owners keep editing rules that are restricted to them, under the lock too.
		if w := b.do(cred, "POST", "/projects/"+b.project+"/rules/"+b.rule.String()+"/run", nil); w.Code >= 400 && w.Code != 409 {
			t.Errorf("%s cannot run a rule restricted to owners: %d %s", name, w.Code, w.Body)
		}
		// The last owner is protected from admins as well.
		b.refused(409, "last_owner", cred, "DELETE", "/projects/"+b.project+"/members/olivia", nil)
	}

	// A project that does not exist is missing, for reading and for writing.
	none := "/projects/" + uuid.NewString()
	for _, c := range [][2]string{{"GET", ""}, {"GET", "/risks"}, {"GET", "/settings"}, {"GET", "/members"}, {"GET", "/pipeline"}, {"DELETE", "/settings/policy"}} {
		b.refused(404, "not_found", adam, c[0], none+c[1], nil)
	}
	b.refused(404, "not_found", adam, "PUT", none+"/members/nina", oas.MemberRoleRequest{Role: "owner"})

	// A pending request of someone else: no decision, alone or in bulk, but an
	// owner's withdrawal.
	id := b.submit("CVE-2026-0001")
	for _, cred := range []string{adam, b.bg} {
		b.must(403, cred, "POST", b.risks()+"/"+id+"/decision", ok)
		b.must(403, cred, "POST", b.risks()+"/"+id+"/decision", no)
		res := decode[[]oas.BulkResult](t, b.must(200, cred, "POST", "/risks/decisions", oas.BulkRequest{Entries: []uuid.UUID{uuid.MustParse(id)}, Comment: "x"}))
		if len(res) != 1 || res[0].Ok {
			t.Errorf("an admin validated in bulk: %+v", res)
		}
	}
	b.status(id, "pending")
	b.must(204, adam, "POST", b.risks()+"/"+id+"/withdraw", nil)

	// An admin can request, but then not decide, even as a risk manager.
	own := decode[oas.RiskRef](t, b.must(201, adam, "POST", b.risks(), b.request("CVE-2026-0001", assess()))).RiskId.String()
	b.must(204, b.bg, "PUT", "/platform/risk-managers/"+b.project+"/adam", nil)
	b.refused(403, "own_request", adam, "POST", b.risks()+"/"+own+"/decision", ok)
	b.must(204, b.rita, "POST", b.risks()+"/"+own+"/decision", ok)

	// The break-glass account is nobody in particular, so it requests nothing:
	// neither in a session nor with a token, and it cannot renew.
	tok := "Bearer " + decode[oas.CreatedToken](t, b.must(201, b.bg, "POST", "/me/tokens", oas.CreateTokenRequest{Name: "t", ExpiresInDays: 1})).Secret
	for _, cred := range []string{b.bg, tok} {
		b.refused(403, "local_account", cred, "POST", b.risks(), b.request("CVE-2026-0002", assess()))
		b.refused(403, "local_account", cred, "POST", b.risks()+"/"+own+"/renew", assess())
	}

	// The rights end with the role.
	b.must(204, b.bg, "DELETE", "/platform/roles/platform_admin/adam", nil)
	b.must(204, b.bg, "DELETE", "/platform/risk-managers/"+b.project+"/adam", nil)
	b.must(403, adam, "GET", "/projects/"+b.project, nil)
}
