# Contributing to OCI Sync

Thank you for helping. This page explains what a contribution needs before it
can be merged.

## Ground rules

- **English only.** Code, comments, commit messages, UI text, errors, logs,
  API and documentation are all written in English.
- **No company-specific content.** Don't commit names, paths, domains or
  settings that belong to one organization. Make them configurable, and use
  reserved names such as `registry.internal` or `*.example` in examples.
- **License headers.** Every new source file starts with an SPDX header in
  the file's comment syntax:

  ```go
  // SPDX-License-Identifier: Apache-2.0
  ```

  Generated files (sqlc, oapi-codegen, openapi-typescript) and code under
  `third_party/` keep their own headers.

## Developer Certificate of Origin (DCO)

OCI Sync is licensed under the [Apache License 2.0](LICENSE). We don't ask
for a contributor license agreement. Instead, every commit must be signed off
under the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
By signing off, you certify that you wrote the change, or otherwise have the
right to submit it under the project's license.

You sign off by adding a `Signed-off-by` line with your real name and email
to the commit message. `git commit -s` does this for you:

```sh
git commit -s -m "Explain what the change does"
```

```
Explain what the change does

Signed-off-by: Jane Doe <jane.doe@example.com>
```

A CI check rejects a pull request if any of its commits lacks a
`Signed-off-by` line. To fix commits you've already made:

```sh
git commit --amend -s --no-edit     # the last commit
git rebase --signoff main           # every commit on your branch
git push --force-with-lease
```

## Signed commits

Please also sign your commits cryptographically, with a GPG or SSH key that
you have added to your GitHub account, so that each commit can be traced to
its author. GitHub then shows it as *Verified*.

```sh
git config --global gpg.format ssh                        # or leave the default for GPG
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
```

See GitHub's guide to [signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).
Sign-off (`-s`) and signing (`-S`) are different: the DCO check requires the
first, and we ask for the second.

## Building and testing

```sh
make build   # web UI (needs Node) and the Go binary
make test    # go vet and go test; see the Makefile for the test database
cd web && npm run check && npm test
```

Run `make generate` after changing `api/openapi.yaml` or the SQL in
`internal/db`. See the [README](README.md) for local development with Docker
Compose.
