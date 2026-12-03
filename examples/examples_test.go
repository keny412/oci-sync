// SPDX-License-Identifier: Apache-2.0

// Package examples tests that every example is accepted as it is.
package examples

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"ocisync/internal/policy"
	"ocisync/internal/registry"
	"ocisync/internal/rules"
	"ocisync/internal/schedule"
	"ocisync/internal/signing"
	"ocisync/internal/signing/signtest"
	"ocisync/internal/trust"
	"ocisync/internal/trust/trusttest"
)

// files reads a directory of examples, and checks each against the API's schema.
func files(t *testing.T, dir, schema string) map[string][]byte {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	list, _ := filepath.Glob(dir + "/*.json")
	if len(list) == 0 {
		t.Fatalf("no examples in %s", dir)
	}
	out := map[string][]byte{}
	for _, p := range list {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[p] = b
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Errorf("%s: %v", p, err)
		} else if err := doc.Components.Schemas[schema].Value.VisitJSON(v); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	return out
}

// decode refuses fields that nothing reads.
func decode(t *testing.T, p string, b []byte, into any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		t.Errorf("%s: %v", p, err)
	}
}

func TestRegistries(t *testing.T) {
	for p, b := range files(t, "registries", "RegistryConnection") {
		var c struct {
			Type, URL, Auth, Username, RoleArn string
			Direct                             bool
		}
		decode(t, p, b, &c)
		n := registry.Connection{Type: c.Type, URL: c.URL, Auth: c.Auth, Username: c.Username, RoleARN: c.RoleArn, Direct: c.Direct}
		if err := n.Normalize("registry.internal"); err != nil || n.URL != c.URL {
			t.Errorf("%s: %v %s", p, err, n.URL)
		}
	}
}

func TestRules(t *testing.T) {
	// What each selects from tags as they occur upstream.
	tags := map[string][]string{
		"latest-patches":     {"1.28.0-alpine", "1.29.1-alpine", "1.29.2-alpine", "1.30.0-alpine", "1.30.0", "1.30-alpine", "latest", "mainline-alpine"},
		"both-architectures": {"17.1-bookworm", "17.5-bookworm", "17.6-bookworm", "17.10-bookworm", "17.10-alpine", "18.1-bookworm", "17-bookworm"},
		"pinned":             {"1.37.0", "1.36.0", "latest"},
		"family":             {"v3.1.0", "v3.2.0", "v3.10.0", "v3.11.0-rc.0", "main"},
		"chart":              {"4.12.9", "4.13.0", "4.13.1", "4.14.0", "4.15.0"},
	}
	want := map[string][]string{
		"latest-patches": {"1.29.1-alpine", "1.29.2-alpine", "1.30.0-alpine"}, "both-architectures": {"17.10-bookworm", "17.5-bookworm", "17.6-bookworm"},
		"pinned": {"1.37.0"}, "family": {"v3.10.0", "v3.2.0"}, "chart": {"4.13.1", "4.14.0", "4.15.0"},
	}
	for p, b := range files(t, "rules", "RuleSpec") {
		var r struct {
			RegistryID, Repository, Cron string
			RepositoryRegex, Enabled     bool
			Filter                       rules.Filter
		}
		decode(t, p, b, &r)
		if _, err := schedule.Parse(r.Cron); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		if r.RepositoryRegex {
			got, err := rules.MatchRepositories(r.Repository, []string{"prometheus/prometheus", "prometheus/alertmanager", "prometheus/node-exporter", "prometheus/prometheus-evil", "x/prometheus/prometheus"})
			if err != nil || len(got) != 3 {
				t.Errorf("%s: %v %v", p, got, err)
			}
		} else if err := registry.ValidRepository(map[bool]string{true: registry.Helm, false: registry.OCI}[strings.Contains(p, "chart")], "docker.io", r.Repository); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		r.Filter.MaxAgeDays = 0 // needs upstream's dates
		c, err := r.Filter.Compile()
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		n := strings.TrimSuffix(filepath.Base(p), ".json")
		var got []string
		res, err := c.Evaluate(tags[n], time.Now(), nil)
		for _, m := range res.Matched {
			got = append(got, m.Tag)
		}
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want[n]) {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
}

func TestTrustPolicies(t *testing.T) {
	for p, b := range files(t, "trust", "TrustSpec") {
		var x trust.Policy
		decode(t, p, b, &x)
		// Where an example says to paste something, the test does.
		if strings.HasPrefix(x.CA, "PASTE") {
			x.CA = signtest.NewCA(t, "vendor").PEM()
		}
		if strings.HasPrefix(x.TrustedRoot, "PASTE") {
			x.TrustedRoot = trusttest.New(t).TrustedRoot
		}
		v, err := trust.Compile(x)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		in := map[string]string{"cosign-keyless.json": "ghcr.io/example/app"}[filepath.Base(p)]
		if in == "" {
			in = "registry.vendor.example/team/app"
		}
		// A dot that is not escaped would also trust look-alike hosts.
		if !v.InScope(in) || v.InScope(strings.Replace(in, ".", "x", 1)) || v.InScope("evil.example/"+in) || v.InScope("docker.io/library/nginx") {
			t.Errorf("%s: wrong scope", p)
		}
	}
}

func TestRiskPolicies(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	read := func(name, schema string, into any) {
		b, err := os.ReadFile("risk/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		if err := doc.Components.Schemas[schema].Value.VisitJSON(v); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		decode(t, name, b, into)
	}
	type platform struct {
		Policy policy.Policy
		Rating struct{ IgnoreCopiedScores, UnratedMedium bool }
	}
	var def, strict platform
	var project policy.Policy
	read("platform-default", "PlatformPolicy", &def)
	read("platform-strict", "PlatformPolicy", &strict)
	read("project-internet-facing", "Policy", &project)
	if def.Policy != policy.Default() || def.Rating.IgnoreCopiedScores || def.Rating.UnratedMedium {
		t.Errorf("%+v is not the default", def)
	}
	for n, err := range map[string]error{"strict": strict.Policy.ValidatePlatform(), "strict against default": strict.Policy.Stricter(def.Policy), "project": project.Validate(), "project against default": project.Stricter(def.Policy)} {
		if err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	if list, _ := filepath.Glob("risk/*.json"); len(list) != 3 {
		t.Errorf("an example is not tested: %v", list)
	}
}

var update = flag.Bool("update", false, "write the cluster examples again")

// The cluster examples are what the platform exports, with an example's CA.
func TestClusterExamples(t *testing.T) {
	chain, err := os.ReadFile("signing/example-chain.pem")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"kyverno", "ratify"} {
		got, err := signing.Export(f, "registry.internal", []string{string(chain)})
		if err != nil {
			t.Fatal(err)
		}
		p := "cluster/" + f + ".yaml"
		if *update {
			_ = os.WriteFile(p, []byte(got), 0o644)
		}
		if have, _ := os.ReadFile(p); string(have) != got {
			t.Errorf("%s is out of date: run go test ./examples -update", p)
		}
	}
}

// No example may carry anything that looks like a secret.
func TestNoSecrets(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, ".go") {
			return err
		}
		b, err := os.ReadFile(p)
		if regexp.MustCompile(`PRIVATE KEY|"secret"|"password"`).Match(b) {
			t.Errorf("%s holds a secret", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
