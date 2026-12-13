# Releasing `github.com/useceleris/sdk-go-server`

A Go module has no registry upload. The version tag is the release. The **Release** workflow makes the tag and the GitHub release, after the checks pass and a reviewer approves. Do not push a version tag by hand.

## One-time setup

- A protected `release` branch. It holds the reviewed source of each release.
- A `release` environment with a required reviewer. The workflow selects this name, so do not change it.

## Prepare a release

1. Release the client version that this module needs. See `docs/release.md` in `sdk-go-client`.
2. Make sure that `main` has the changes and that its CI passes.
3. Make a `release-prep/x.y.z` branch from `main`.
4. In `go.mod`, require the released client version. Remove any `replace` of the client from `go.mod`. Run `GOWORK=off go mod tidy`. In `live/go.mod`, require the same client version.
5. For a new major version 2 or higher, the module path in `go.mod` must end in `/vN`, and every import must use that path.
6. Open a pull request from `release-prep/x.y.z` into `release`. Merge it after review.

## Release

1. In GitHub Actions, open **Release**. Click **Run workflow**, select the `release` branch, and type the version `x.y.z`. On any other branch, the workflow skips all jobs.
2. The workflow:
   - checks the version, the module path, and that the tag does not exist;
   - checks that the client version in `go.mod` is on the Go module proxy;
   - runs `make check` and `go mod tidy -diff` on Go 1.27, and vet and the unit suites on Go 1.25 and 1.26.

   It uses no `go.work`, so the module builds against the released client. The live module finds the client through its `replace` line, at a checkout of the client's release tag.
3. The `publish` job waits at the `release` environment. Review the run, then select **Approve and deploy**.
4. The job makes the tag `vx.y.z` on the release commit and the GitHub release. Then it asks the Go module proxy for the version, so that `go get` and pkg.go.dev find it.

A tag that the proxy has served cannot change. To correct a bad release, release a new version.
