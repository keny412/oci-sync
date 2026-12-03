// SPDX-License-Identifier: Apache-2.0

//go:build linkcheck

package linkcheck

import (
	_ "github.com/anchore/syft/syft"
	_ "github.com/aquasecurity/trivy/pkg/commands/artifact"
	_ "github.com/google/osv-scanner/v2/pkg/osvscanner"
	_ "github.com/notaryproject/notation-go"
	_ "github.com/notaryproject/notation-go/verifier"
	_ "github.com/regclient/regclient"
	_ "github.com/riverqueue/river"
	_ "github.com/riverqueue/river/riverdriver/riverpgxv5"
	_ "github.com/sigstore/cosign/v3/pkg/cosign"
	_ "helm.sh/helm/v3/pkg/downloader"
	_ "modernc.org/sqlite"
)
