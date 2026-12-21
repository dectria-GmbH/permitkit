# Releasing

The workflow `.github/workflows/release.yml` publishes permitkit to npm. Except for the one-time
manual release 0.1.0 (next section), nobody publishes from a local machine, and the repository
holds no npm token.

## First release 0.1.0 (manual, one time)

The owner publishes 0.1.0 by hand, because the trusted publisher on npm is not set up yet. This
release has no npm provenance: npm creates provenance only when the release workflow publishes the
package (trusted publishing from GitHub Actions). All later releases come from the workflow below.

Publish the checked tarball, not the folder. The repository `.npmrc` sets `ignore-scripts`, and
`package.json` has no build lifecycle script. `dist` is not in git. `npm publish` from the folder
would therefore ship no `dist` and exit 0, and a published version cannot be replaced. The tarball
route mirrors the workflow.

1. Use a clean checkout of `main`. `git status` must print nothing.
2. Run `git fetch` and confirm that `git rev-parse HEAD` equals `git rev-parse origin/main`.
3. Run `pnpm install --frozen-lockfile`.
4. Run `pnpm check`. Its exit code must be 0. It builds `dist` and runs the pack check.
5. Run `npm pack`. It writes `permitkit-0.1.0.tgz`. Check that the tarball holds `dist`.
   The command fails if it does not:

   ```sh
   test "$(tar -tzf permitkit-0.1.0.tgz | grep -c '^package/dist/')" -gt 0
   ```

6. Run `npm publish ./permitkit-0.1.0.tgz --provenance=false --auth-type=web`, and confirm the
   login in the browser.
7. Check the result with `npm view permitkit@0.1.0`.

## Make a release

The version 0.1.0 exists on npm and cannot be replaced. The first workflow release must therefore
be 0.1.1 or higher. The version 0.2.0 ([#20](https://github.com/dectria-GmbH/permitkit/pull/20)) was never tagged or published to npm, and 0.3.0
contains all its changes. Never push the tag `v0.2.0`.

1. On a branch, set `version` in `package.json` to the new version, for example `0.4.0`. Change
   the version in the install command in `README.md` too.
2. Merge the change to `main` after CI passes.
3. Tag the commit on `main` that holds the new version, and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a v0.4.0 -m "permitkit 0.4.0"
   git push origin v0.4.0
   ```

4. The workflow starts on the tag. It stops if the tagged commit is not on `main` or if the tag is
   not `v` plus the `package.json` version. It runs `pnpm check`, packs the tarball and runs the
   smoke test on Node 22.3.0. Then it publishes the tarball with provenance through the GitHub
   environment `npm`. If the environment has a required reviewer, the publish job waits for that
   approval first.
5. Check the release with `npm view permitkit@0.4.0` and `npm audit signatures` in a project that
   installs it.

Only tags of the form `vX.Y.Z` start the workflow. A pre-release tag such as `v1.0.0-rc.1` does
not. A published version cannot be replaced. If a release is wrong, publish a new patch version.

If the publish job fails, fix the cause, then re-run only the failed job of the same run. It
publishes the tarball that the check job built. That tarball expires after 7 days. After that,
re-run all jobs of the run instead: they build the tarball again from the same tag. Do not move
the tag or push a new one for the same version.

## One-time setup

### GitHub

- Make the repository public before the first workflow release. npm creates provenance only for
  packages built in a public repository.
- Settings, Environments: create the environment `npm` before the first tag, and limit it to
  tags that match `v*`. If the environment does not exist, GitHub creates it on the first run
  without protection rules. A required reviewer is optional. Without one, the publish job starts
  as soon as the checks pass.
- Settings, Rules: add a tag ruleset for `v*` that lets only repository admins create, update or
  delete release tags. GitHub runs the `release.yml` of the tagged commit, so a tag on a commit with
  a changed workflow could skip the checks. npm checks only the repository, the workflow file name
  and the environment, not the commit. Without a required reviewer, this ruleset is the only guard
  against such a tag. With a reviewer, the reviewer also confirms that the run is for a tag on
  `main`.
- In the security section of the repository settings, turn on private vulnerability reporting
  (see `SECURITY.md`).

### npm

On npmjs.com, open the package `permitkit`, Settings, Trusted publishing, and add a GitHub Actions
publisher:

| Field                | Value          |
| -------------------- | -------------- |
| Organization or user | `dectria-GmbH` |
| Repository           | `permitkit`    |
| Workflow filename    | `release.yml`  |
| Environment name     | `npm`          |

All fields are case-sensitive, and npm does not check them when you save. A new trusted publisher
expires if no publish succeeds through it within 2 days, so add it shortly before the first tag.
Under allowed actions, allow `npm publish`. A new trusted publisher allows only
`npm stage publish` by default, and the workflow runs `npm publish`.

After the first release through the workflow, set Settings, Publishing access to "Require
two-factor authentication and disallow tokens". Trusted publishing keeps working, because it does
not use a token.

Trusted publishing needs npm 11.5.1 or newer and Node 22.14.0 or newer on the runner. The workflow
uses Node 26 and fails if its npm is older. Reference: https://docs.npmjs.com/trusted-publishers
