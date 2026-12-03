// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ocisync/internal/scan/scantest"
)

func chartDir(t *testing.T, files map[string]string) string {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "chart.tgz"), scantest.Tar(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

const chartPod = "apiVersion: v1\nkind: Pod\nmetadata: {name: x}\nspec:\n  containers:\n  - {name: x, image: \"x:1\", securityContext: {privileged: true}}\n"

func TestChart(t *testing.T) {
	r := runner(t)
	bundle := t.TempDir()
	untarInto(t, scantest.Checks(t, map[string]string{"policies/checks/kubernetes/own.rego": ownCheck}), bundle)
	base := func() map[string]string {
		return map[string]string{"app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.2.3\ndescription: d\n", "app/values.yaml": "a: 1\n", "app/templates/pod.yaml": chartPod}
	}
	find := func(c *ChartInfo, text string) bool {
		for _, m := range c.Misconfigs {
			if strings.Contains(m.ID+" "+m.Title+" "+m.Message, text) {
				return true
			}
		}
		return false
	}
	for name, checks := range map[string]string{"the scanner's own": "", "the mirrored": bundle} {
		c, err := r.Chart(context.Background(), Chart{Dir: chartDir(t, base()), Checks: checks})
		if err != nil {
			t.Fatal(name, err)
		}
		if c.Unchecked != "" || c.Name != "app" || c.Version != "1.2.3" || c.Description != "d" || !find(c, "rivileged") || c.Misconfigs[0].Severity < High || !strings.Contains(string(c.Metadata), `"name":"app"`) {
			t.Errorf("%s checks: %+v", name, c)
		}
		if find(c, "OWN-1") != (checks != "") {
			t.Errorf("%s checks: the mirrored bundle was used: %v", name, checks != "")
		}
	}
	broken := t.TempDir()
	untarInto(t, scantest.Checks(t, map[string]string{"policies/checks/kubernetes/own.rego": strings.Replace(ownCheck, "result.new", "no_such_function", 1)}), broken)
	if c, err := r.Chart(context.Background(), Chart{Dir: chartDir(t, base()), Checks: broken}); err != nil || !find(c, "rivileged") || !strings.Contains(c.Unchecked, "scanner's own were used") {
		t.Errorf("a bundle that does not compile: %+v %v", c, err)
	}
	run := func(mod func(map[string]string)) (*ChartInfo, error) {
		f := base()
		mod(f)
		return r.Chart(context.Background(), Chart{Dir: chartDir(t, f)})
	}
	for name, mod := range map[string]func(map[string]string){
		"required": func(f map[string]string) { f["app/templates/x.yaml"] = `{{ required "x" .Values.missing }}` },
		"fail":     func(f map[string]string) { f["app/templates/x.yaml"] = `{{ fail "x" }}` },
		"syntax":   func(f map[string]string) { f["app/templates/x.yaml"] = `{{ ` },
	} {
		if c, err := run(mod); err != nil || !strings.Contains(c.Unchecked, "do not render") {
			t.Errorf("%s: an unchecked chart looks clean: %+v %v", name, c, err)
		}
	}
	if c, err := run(func(f map[string]string) { delete(f, "app/templates/pod.yaml") }); err != nil || c.Unchecked == "" {
		t.Errorf("a chart no check applies to looks checked: %+v %v", c, err)
	}
	for name, mod := range map[string]func(map[string]string){
		"no Chart.yaml": func(f map[string]string) { delete(f, "app/Chart.yaml") },
		"no version":    func(f map[string]string) { f["app/Chart.yaml"] = "apiVersion: v2\nname: app\n" },
		"not YAML":      func(f map[string]string) { f["app/Chart.yaml"] = "\t: [" },
	} {
		if c, err := run(mod); err == nil {
			t.Errorf("%s: %+v", name, c)
		}
	}
	dep := "dependencies:\n- {name: dep, version: ^1.0, repository: https://charts.example}\n"
	withDep := func(f map[string]string) { f["app/Chart.yaml"] += dep }
	if c, err := run(withDep); err != nil || len(c.Missing) != 1 || c.Missing[0] != (Dependency{Name: "dep", Version: "^1.0", Repository: "https://charts.example"}) {
		t.Errorf("%+v %v", c, err)
	}
	sub := func(v string) string {
		return string(scantest.Tar(t, map[string]string{"dep/Chart.yaml": "apiVersion: v2\nname: dep\nversion: " + v + "\n"}))
	}
	if c, err := run(func(f map[string]string) { withDep(f); f["app/charts/dep-1.1.0.tgz"] = sub("1.1.0") }); err != nil || len(c.Missing) != 0 {
		t.Errorf("%+v %v", c, err)
	}
	if c, err := run(func(f map[string]string) { withDep(f); f["app/charts/dep-2.0.0.tgz"] = sub("2.0.0") }); err != nil || len(c.Missing) != 0 {
		t.Errorf("a vendored chart would be changed: %+v %v", c, err)
	}
	lock := func(v, repo string) func(map[string]string) {
		return func(f map[string]string) {
			withDep(f)
			f["app/Chart.lock"] = "dependencies:\n- {name: dep, version: " + v + ", repository: " + repo + "}\ndigest: x\ngenerated: \"2026-01-01T00:00:00Z\"\n"
		}
	}
	if c, err := run(lock("1.3.0", "https://charts.example")); err != nil || c.Missing[0].Locked != "1.3.0" {
		t.Errorf("%+v %v", c, err)
	}
	for _, l := range [][2]string{{"2.0.0", "https://charts.example"}, {"1.3.0", "https://evil.example"}} { // stale locks
		if c, err := run(lock(l[0], l[1])); err != nil || c.Missing[0].Locked != "" {
			t.Errorf("%+v %v", c, err)
		}
	}
	nested := string(scantest.Tar(t, map[string]string{"dep/Chart.yaml": "apiVersion: v2\nname: dep\nversion: 1.1.0\n" + strings.Replace(dep, "name: dep", "name: inner", 1)}))
	if c, err := run(func(f map[string]string) { withDep(f); f["app/charts/dep-1.1.0.tgz"] = nested }); err != nil || len(c.Missing) != 1 || !c.Missing[0].Nested {
		t.Errorf("%+v %v", c, err)
	}
}

const ownCheck = `# METADATA
# title: Own check
# custom:
#   id: OWN-1
#   severity: LOW
#   input:
#     selector:
#     - type: kubernetes
package builtin.own.own1

import rego.v1

deny contains res if {
	input.kind == "Pod"
	res := result.new("own check", {})
}
`

func untarInto(t *testing.T, tgz []byte, dir string) {
	z, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		t.Fatal(err)
	}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err != nil {
			return
		}
		p := filepath.Join(dir, h.Name)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		b, _ := io.ReadAll(r)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
