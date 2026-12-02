# Contributing to kms-issuer

We're glad you want to make a contribution!

Fork this repository and send in a pull request when you're finished with your changes. Link any relevant issues in too.

Take note of the build status of your pull request, only builds that pass will be accepted. Please also keep to our conventions and style so we can keep this repository as clean as possible.

## License

By contributing your code, you agree to license your contribution under the terms of the APLv2: [Licence](https://github.com/Skyscanner/kms-issuer/blob/main/LICENCE)

All files are released with the Apache 2.0 license.

If you are adding a new file it should have a header like this:

```
/**
 * Copyright 2020 Skyscanner Limited.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
```

## Dependencies

- [`pre-commit`](https://pre-commit.com/) - required for automated local checks and linting
- [`make`](https://www.gnu.org/software/make/)
- [`kubebuilder`](https://github.com/kubernetes-sigs/kubebuilder) - Kms-Issuer was built using the [Kubebuilder](https://book.kubebuilder.io/) framework, see the [official documentation](https://book.kubebuilder.io/quick-start.html) to get started
- [`Docker`](https://www.docker.com/)
- [`go`](https://golang.org/)
- [`kustomize`](https://kustomize.io/)
- [`kind`](https://kind.sigs.k8s.io/) - for testing
- [`golangci-lint`](https://golangci-lint.run/) - `make lint` installs the Lint workflow's version
- [`helm-docs`](https://github.com/norwoodj/helm-docs) - for generating Helm chart documentation
- [`kubectl`](https://kubernetes.io/docs/tasks/tools/install-kubectl/)

## Hooks

Install the hooks once per clone; until then, none of the checks in `.pre-commit-config.yaml` run:

```console
pre-commit install --hook-type pre-commit --hook-type pre-push
```

Before each commit they check YAML, lint the workflows (actionlint), run golangci-lint and regenerate the
chart docs; before each push, `go fmt` and `make test`.

## Testing

Run tests:

```console
make test
```

## Releasing

Never release a version with a known nightly fuzz failure: one the nightly failed on, or one that doesn't fix a
failure the nightly has found. There's no need to wait for a nightly to release. The nightly is a search for
new cases; what it finds goes under `testdata/fuzz` once its pull request is merged, and the release gate
replays the rest.

Release only with the `Release` workflow (Actions, "Release", "Run workflow"): give the version (`vX.Y.Z`,
higher than the latest release and every `vX.Y.Z` tag, upstream's included) and optionally the commit
(default: `main`'s latest). Nothing is public unless its gates pass:

1. It checks the version and that the commit is on `main`. For every nightly of the last 100 on `main` that
   failed a target, the commit must carry that failure's fix record (`.github/fuzz-fixes/<run>-<target>`,
   from the decrypted bundle; README, "A nightly failure is private") and the failing inputs it names: their
   secrets and contents must reproduce every commitment that night published. A later passing night doesn't
   count as a fix. A failure with nothing to check against (a timeout, a build failure) needs a later night
   where that target passed at the commit being released; if there isn't one yet, run `Fuzz` by hand on
   `main` at that commit first. Every attempt of a night counts: a re-run that passes doesn't hide a failed
   one. Releasing an older commit is held to the same records, even for failures introduced after it.
2. The gate runs `make test` and `make vulncheck` on that commit, with every input the nightly has saved
   added as a seed, committed or not, so the release passes every input the fuzzer has found.
3. If the gate fails, its output is encrypted and attached to a draft release for the version (visible only
   with write access); the log says only which gate failed. Open it as for a nightly failure (README, "A
   nightly failure is private"), judge whether it is a vulnerability, fix it, delete the draft, and run
   `Release` again.
4. If it passes, it tags the commit, creates a draft release with generated notes, and starts `Release build`
   at the tag, which builds and signs `kms-ca`, the image and the chart, attaches them and publishes the
   release. The tag is public from this step; the release follows when the build finishes. A re-run of a
   `Release` run stops before this step: its check job isn't run again, so start a new run instead.

`Release build` refuses to run unless the `Release` run it is given passed its gates, on `main`'s workflow,
for exactly that version and commit, and both that workflow's commit and the tagged commit are on `main`,
so a tag pushed by hand can't skip them. If it fails after the gates (a registry or signing outage), re-run
its failed jobs.

## Repository rules

Three rulesets (Settings, Rules) and one environment hold this together; they are set by hand, so they are
recorded here:

- `main: pull requests with passing checks` (the default branch): no deletion, no force push, changes only
  through a pull request, and these checks must pass: `lint`, `actionlint`, `test-build`, `e2e`,
  `test-helm-chart`, `helm-docs` (each from GitHub Actions) and `claude-code-review` (from the
  `sunsofterp-reviewer` app). No approvals are required, and nobody can bypass it.
- `version tags: never moved or deleted` (`refs/tags/v*`): a version tag can't be updated, force-moved or
  deleted, so the commit `Release` gated is the one the tag names. Nobody can bypass it.
- `version tags: created only by Release` (`refs/tags/v*`): only a deploy key can create a version tag. The
  repository has one deploy key, `Release tag job (environment release)`, with write access; its private half
  is the secret `RELEASE_TAG_KEY` of the `release` environment, whose deployment branch policy allows only
  `main`. So `Release`'s tag job, running `main`'s workflow, is the one thing that can create a version tag; a
  tag pushed by hand, or by a workflow on any other branch, is refused before `Release build` is involved. To
  replace the key, add a new write deploy key, set the secret to its private half, and remove the old key;
  nothing else needs the private half, so it isn't kept anywhere else.
