---
description: >-
  Prepare a versioned ZeroAuthLite standalone image and verify its first public
  installation from GitHub Container Registry.
---

# Standalone Image Releases

`pyproject.toml` is the project version source. The standalone image workflow
runs the build and smoke test on pull requests, then runs the full regression
suite and builds the release image when a tagged GitHub Release is published.
The publish job uses the same Linux AMD64 and ARM64 archive that passed smoke
tests on runners of both architectures.

| Git release tag | `project.version` | GHCR image tag |
| --- | --- | --- |
| `v0.1.1` | `0.1.1` | `0.1.1` |
| `v0.1.1-alpha.1` | `0.1.1a1` | `0.1.1-alpha.1` |
| `v0.1.1-beta.1` | `0.1.1b1` | `0.1.1-beta.1` |
| `v0.1.1-rc.1` | `0.1.1rc1` | `0.1.1-rc.1` |

Use the prerelease setting on GitHub for tags with an alpha, beta, or release
candidate suffix. Publish an unsuffixed tag as an ordinary GitHub Release.
This classification controls image publication. The project maturity described
in the README still applies. The workflow updates `latest` only for a stable release that
GitHub identifies as its current latest release. Keep published versions
immutable and use the recorded digest when an exact image is required.

## Release checklist

- [ ] Merge the reviewed release changes into the main branch after the quality,
  documentation, and standalone image checks pass.
- [ ] Confirm the intended version in `pyproject.toml` and update the lockfile
  alongside a version change. Write release notes covering the standalone
  quickstart, supported platforms, maturity, and schema or configuration changes.
  Record the Alembic head that ships and preserve the released migration history.
- [ ] Check for an existing GHCR version. If the package already exists, confirm
  that this repository has Actions write access. Create and push the approved
  `v…` tag at the reviewed commit, then publish the GitHub Release for that tag.
  Select the corresponding prerelease or latest setting. A tag alone leaves
  the registry untouched.
- [ ] Verify the workflow completed the regression and both image smoke tests
  before pushing. Record the versioned image digest. Confirm the GHCR package
  links to `emmanuel-io/zero-auth-lite` and set its visibility to public.
- [ ] From a Docker session without GHCR credentials, pull
  `ghcr.io/emmanuel-io/zero-auth-lite:<image-tag>` and the recorded digest.
  Inspect the manifest for `linux/amd64` and `linux/arm64`. After a prerelease,
  verify the previous `latest` digest is unchanged, if that tag exists.
- [ ] Follow the published [standalone quickstart](https://github.com/emmanuel-io/zero-auth-lite#standalone-docker-quickstart)
  with the exact versioned image and an empty volume. Check readiness, private
  operator credential retrieval and login, captured email verification, and
  discovery. Stop and start the container and confirm the same volume retains
  its installation. Share the quickstart after the anonymous pull and fresh
  run succeed.
