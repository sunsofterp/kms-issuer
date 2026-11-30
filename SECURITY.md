# Security Policy

## Supported Versions

Only the latest release is supported. Bugs in unreleased commits on `main` are not treated as
vulnerabilities.

## Reporting a Vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](https://github.com/sunsofterp/kms-issuer/security/advisories/new),
not in a public issue.

The nightly fuzzing keeps its own findings private the same way: a failure's output and input are encrypted
before they are uploaded, and the run's public log says only which target failed (README, "A nightly failure
is private").
