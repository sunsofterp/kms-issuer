# Security Policy

## Supported Versions

Only the latest release is supported. Bugs in unreleased commits on `main` are not treated as
vulnerabilities.

The pre-commit hooks are outside this policy: they run on a contributor's machine, catch mistakes early,
and build nothing that is released. Every check that guards a release runs again in the GitHub workflows,
and those are in scope.

## Reporting a Vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](https://github.com/sunsofterp/kms-issuer/security/advisories/new),
not in a public issue.

The nightly fuzzing keeps its own findings private the same way: a failure's output and input are encrypted
before they are uploaded, and the run's public log says only which target failed (README, "A nightly failure
is private").
