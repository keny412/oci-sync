// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/filecataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/spdxjson"
	"github.com/anchore/syft/syft/pkg/cataloger/java"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	_ "github.com/aquasecurity/trivy/pkg/fanal/analyzer/all" // registers the analyzers
	"github.com/aquasecurity/trivy/pkg/fanal/applier"
	"github.com/aquasecurity/trivy/pkg/fanal/artifact"
	"github.com/aquasecurity/trivy/pkg/fanal/artifact/image"
	_ "github.com/aquasecurity/trivy/pkg/fanal/handler/all" // registers the handlers
	fimage "github.com/aquasecurity/trivy/pkg/fanal/image"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/javadb"
	ttypes "github.com/aquasecurity/trivy/pkg/types"
)

const maxUnscannable = 500

func analyze(ctx context.Context, req Analyze) (*Analysis, error) {
	img, err := fimage.NewArchiveImage(req.Layout)
	if err != nil {
		return nil, fmt.Errorf("opening the image: %w", err)
	}
	if err := checkLayers(img, req.MaxUncompressed); err != nil {
		return nil, err
	}
	out := &Analysis{Packages: []Package{}, Unscannable: []Unscannable{}, Reasons: []string{}}
	if err := runSyft(ctx, req, out); err != nil {
		return nil, fmt.Errorf("syft: %w", err)
	}
	if err := runTrivy(ctx, req, img, out); err != nil {
		return nil, fmt.Errorf("trivy: %w", err)
	}
	return out, nil
}

// checkLayers reads every layer once before any scanner does. It stops
// decompression bombs, and proves the content is what the config declares.
func checkLayers(img v1.Image, limit int64) error {
	cfg, err := img.ConfigFile()
	if err != nil {
		return err
	}
	layers, err := img.Layers()
	if err != nil {
		return err
	}
	if len(cfg.RootFS.DiffIDs) != len(layers) {
		return errors.New("the image's config and layers do not match")
	}
	var total int64
	for i, l := range layers {
		r, err := l.Uncompressed()
		if err != nil {
			return err
		}
		h, n, err := v1.SHA256(io.LimitReader(r, limit-total+1))
		r.Close()
		if err != nil {
			return err
		}
		if total += n; total > limit {
			return errors.New("the image is larger than allowed when unpacked")
		}
		if h != cfg.RootFS.DiffIDs[i] {
			return errors.New("a layer does not match the digest in the image's config")
		}
	}
	return nil
}

func runSyft(ctx context.Context, req Analyze, out *Analysis) error {
	src, err := syft.GetSource(ctx, req.Layout, syft.DefaultGetSourceConfig().WithSources("oci-dir"))
	if err != nil {
		return err
	}
	defer src.Close()

	jcfg := java.DefaultArchiveCatalogerConfig().WithUseNetwork(req.MavenURL != "").WithUseMavenLocalRepository(false).
		WithResolveTransitiveDependencies(req.MavenURL != "")
	if req.MavenURL != "" {
		jcfg = jcfg.WithMavenBaseURL(req.MavenURL)
	}
	pkgs := pkgcataloging.DefaultConfig().WithJavaArchiveConfig(jcfg)
	pkgs.Golang = pkgs.Golang.WithSearchRemoteLicenses(false).WithSearchLocalModCacheLicenses(false)
	pkgs.JavaScript = pkgs.JavaScript.WithSearchRemoteLicenses(false)
	pkgs.Python = pkgs.Python.WithSearchRemoteLicenses(false)
	// pom.xml files in the image are resolved with their whole tree. For archives,
	// what they contain is the resolved tree: resolving each nested archive's own
	// POM would list versions the application does not ship.
	cfg := syft.DefaultCreateSBOMConfig().WithPackagesConfig(pkgs).WithParallelism(4).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithAdditions("java-pom-cataloger")).
		WithFilesConfig(filecataloging.DefaultConfig().WithSelection(file.AllFilesSelection)).
		WithUnknownsConfig(cataloging.UnknownsConfig{IncludeExecutablesWithoutPackages: true, IncludeUnexpandedArchives: true, RemoveWhenPackagesDefined: true}).
		WithTool("oci-sync", "0")
	doc, err := syft.CreateSBOM(ctx, src, cfg)
	if err != nil {
		return err
	}
	spdx, err := spdxjson.NewFormatEncoderWithConfig(spdxjson.DefaultEncoderConfig())
	if err != nil {
		return err
	}
	cdx, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	if err != nil {
		return err
	}
	if out.SPDX, err = format.Encode(*doc, spdx); err != nil {
		return err
	}
	if out.CycloneDX, err = format.Encode(*doc, cdx); err != nil {
		return err
	}

	for p := range doc.Artifacts.Packages.Enumerate() {
		where := p.Name
		if l := p.Locations.ToSlice(); len(l) > 0 {
			where = l[0].RealPath
		}
		if p.Version == "" || p.Version == "UNKNOWN" || p.PURL == "" {
			out.Unscannable = append(out.Unscannable, Unscannable{where, "package " + p.Name + " has no version or identity"})
			continue
		}
		e := Package{Name: p.Name, Version: p.Version, PURL: p.PURL}
		if u, err := packageurl.FromString(p.PURL); err == nil {
			// syft writes "upstream=name@version", or "name" when versions match.
			if up := u.Qualifiers.Map()["upstream"]; up != "" && u.Type != "rpm" {
				e.Source, e.SourceVers, _ = strings.Cut(up, "@")
				e.SourceVers = cmp.Or(e.SourceVers, p.Version)
			}
		}
		out.Packages = append(out.Packages, e)
	}
	for where, why := range doc.Artifacts.Unknowns {
		out.Unscannable = append(out.Unscannable, Unscannable{where.RealPath, strings.Join(why, "; ")})
	}
	slices.SortFunc(out.Packages, func(a, b Package) int { return cmp.Or(cmp.Compare(a.PURL, b.PURL), cmp.Compare(a.Version, b.Version)) })
	out.Packages = slices.Compact(out.Packages)
	slices.SortFunc(out.Unscannable, func(a, b Unscannable) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason))
	})
	if n := len(out.Unscannable); n > maxUnscannable {
		out.Unscannable = append(out.Unscannable[:maxUnscannable], Unscannable{"", fmt.Sprintf("and %d more", n-maxUnscannable)})
	}
	return nil
}

func runTrivy(ctx context.Context, req Analyze, img ftypes.Image, out *Analysis) error {
	// What an installed image contains comes from installed packages. Lock files
	// describe what might have been. Secrets and misconfiguration are not our job.
	disabled := append([]analyzer.Type{analyzer.TypeSecret, analyzer.TypeImageConfigSecret, analyzer.TypeLicenseFile, analyzer.TypeDpkgLicense,
		analyzer.TypeHistoryDockerfile, analyzer.TypeApkCommand, analyzer.TypeCrypto, analyzer.TypeExecutable}, analyzer.TypeLockfiles...)
	disabled = append(disabled, analyzer.TypeConfigFiles...)
	if req.JavaDB == "" {
		disabled = append(disabled, analyzer.TypeJar)
	} else {
		// Its check runs once per process and reports success the second time,
		// so fail here if the database cannot be used.
		javadb.Init(req.JavaDB, []name.Reference{}, true, true, ftypes.RegistryOptions{})
		c, err := javadb.NewClient()
		if err != nil {
			return errors.New("the Java database is not usable")
		}
		_ = c.Close()
	}
	mem := cache.NewMemoryCache()
	// The "unpackaged" handler sends digests of unknown executables to a public
	// Rekor server, even when offline.
	art, err := image.NewArtifact(img, mem, artifact.Option{DisabledAnalyzers: disabled, DisabledHandlers: []ftypes.HandlerType{ftypes.UnpackagedPostHandler}, NoProgress: true, Offline: true, Parallel: 4})
	if err != nil {
		return err
	}
	ref, err := art.Inspect(ctx)
	if err != nil {
		return err
	}
	detail, err := applier.NewApplier(mem).ApplyLayers(ctx, ref.ID, ref.BlobIDs)
	// An image without an OS or packages, such as a static binary, is normal.
	if err != nil && !errors.Is(err, analyzer.ErrUnknownOS) && !errors.Is(err, analyzer.ErrNoPkgsDetected) {
		return err
	}
	for i := range detail.Packages {
		detail.Packages[i].InstalledFiles = nil // large, and not needed to match
	}
	out.Target, err = json.Marshal(ttypes.ScanTarget{Name: "image", OS: detail.OS, Repository: detail.Repository,
		Packages: detail.Packages, Applications: detail.Applications})
	return err
}
