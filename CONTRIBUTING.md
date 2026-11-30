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
- [`golangci-lint`](https://golangci-lint.run/)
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

Cut a release only from a commit the nightly `Fuzz` workflow has passed on, all four targets green. The
release workflow runs `make test` (the fuzz targets' seeds and committed inputs) but no fuzzing; the nightly
is what catches a regression on `main` before it ships. Check the last run for the commit:

```console
gh run list --repo sunsofterp/kms-issuer --workflow fuzz.yml --commit <commit> --json conclusion,headSha
```
