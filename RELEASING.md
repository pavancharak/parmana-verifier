# Releasing parmana-verifier

The npm package is `@parmana/verifier`. The Python package is `parmana-verifier`. Both carry the same version. The version is `version` in `package.json`, and `version` in `python/pyproject.toml` and `__version__` in `python/parmana_verifier/__init__.py`. Change all three together.

## 1. Prepare

1. Bump the three version fields above.
2. Add a `CHANGELOG.md` entry for the new version.
3. Run `node scripts/release/check-version.mjs`. It fails if the three fields or the newest changelog entry differ. CI runs the same check through `npm test`.
4. Make sure CI is green on `main`.

## 2. Create a GitHub release

On GitHub, go to Releases, choose **Draft a new release**, create the tag `verifier-v<version>` targeting `main`, and publish it.

Publishing the release runs `.github/workflows/release.yml`. It runs the tests, builds the npm and Python packages, writes an SBOM for the npm package, attaches the files to the release, and attaches signed SLSA provenance (`multiple.intoto.jsonl`). Wait for the run to be green. The release should show the npm tarball, its `.cdx.json` SBOM, the Python wheel and source distribution, and the provenance.

## 3. Publish (CI)

Publishing runs in the same release workflow, after the build job. The `publish-npm` and `publish-pypi` jobs download the files attached to the release, check each file against the build job's SHA-256 hashes, and publish those exact files. They run in the `release` environment, using trusted publishing, so no token is stored.

Before the first CI publish, configure trusted publishers for this repository, workflow `release.yml` and environment `release`: on npmjs.com for `@parmana/verifier`, and on pypi.org for `parmana-verifier`. Create the `release` environment in the repository settings.

If a publish job fails partway, check each registry with `npm view` and the PyPI page before anything else, and do not publish a version that is already live.

## 4. Check

Confirm the registries show the new version, for example with `npm view @parmana/verifier version`.
