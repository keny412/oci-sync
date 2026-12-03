// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every setting is in the README, and the README has no setting that nothing reads.
func TestDocumented(t *testing.T) {
	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{"DATABASE_URL": true}
	for _, m := range regexp.MustCompile(`(?:\bg|size|pem)\("([A-Z0-9_]+)"`).FindAllStringSubmatch(string(src), -1) {
		known[m[1]] = true
	}
	if len(known) < 60 {
		t.Fatalf("only %d settings found", len(known))
	}
	for n := range known {
		if !strings.Contains(string(readme), "`OCISYNC_"+n+"`") {
			t.Errorf("OCISYNC_%s is not in the README", n)
		}
	}
	for _, m := range regexp.MustCompile("OCISYNC_([A-Z0-9_]+)").FindAllStringSubmatch(string(readme), -1) {
		n := m[1]
		if !known[n] && !strings.HasPrefix(n, "TEST_") && !strings.HasPrefix(n, "P11_") && n != "X" && n != "X_FILE" {
			t.Errorf("nothing reads OCISYNC_%s", n)
		}
	}
}
