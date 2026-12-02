# KMS Issuer

[![Build Status](https://github.com/sunsofterp/kms-issuer/actions/workflows/test-build.yml/badge.svg?branch=main)](https://github.com/sunsofterp/kms-issuer/actions)
[![E2E Tests](https://github.com/sunsofterp/kms-issuer/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/sunsofterp/kms-issuer/actions)
[![Helm Chart Tests](https://github.com/sunsofterp/kms-issuer/actions/workflows/helm.yml/badge.svg?branch=main)](https://github.com/sunsofterp/kms-issuer/actions)

KMS issuer is a [cert-manager](https://cert-manager.io/) external issuer that signs certificates with an
[AWS KMS](https://aws.amazon.com/kms/) asymmetric key, so CA private keys never leave KMS.

This is a hardened fork of [Skyscanner/kms-issuer](https://github.com/Skyscanner/kms-issuer), meant to be a
private CA that devices trust.

## The CA: two tiers

- **Root** — its own KMS key, which the controller can never use (no IAM permission). Self-signed by hand with
  `kms-ca root`: path length 1, critically name-constrained to your domains, 20 years by default. This is the
  certificate devices trust. The controller pins it (`--root-certificate`).
- **Intermediate** — signed by the root key, by hand, with `kms-ca intermediate`, for the issuing KMS key:
  path length 0, server auth only, critically name-constrained inside the root's, at most (and by default)
  183 days. A KMSIssuer names it.
- **Leaves** — signed by the controller with the issuing key, under the intermediate: 30 days by default,
  renewed automatically by cert-manager.

Every client enforces name constraints on an intermediate, so nothing the issuing key signs is trusted for a
name outside the intermediate's domains, whatever the client does with constraints on roots. Whoever can use
the issuing key (the controller, or its IAM role) can sign only what the intermediate allows (TLS server
certificates, inside its domains), and only until it expires; making another intermediate takes the root
key, which only administrators hold.

## What it will sign

Each issued certificate is built from fields the issuer has checked, never from the request's raw
extensions:

- **Server certificates only, never a CA.** `isCA` requests are refused. Usages may be only
  `digital signature`, `key encipherment` and `server auth`; the certificate gets server auth, and key
  encipherment only for RSA keys.
- **DNS names inside the issuer's `permittedDNSDomains` only.** IP addresses, URIs, email addresses and
  other name types are refused, as are wildcards unless `allowWildcards` is set. A common name must be one
  of the DNS names and at most 64 characters; the subject is the common name alone.
- **Bounded lifetime.** A request longer than `maxCertificateDuration` (default 30 days) is refused, and
  no certificate outlives the intermediate. Validity is exactly the requested duration.
- **Approved requests only.** A CertificateRequest must be approved; denied requests are failed. Approval
  should come from a policy approver such as cert-manager
  [approver-policy](https://cert-manager.io/docs/policy/approval/approver-policy/), not cert-manager's
  built-in approver (which approves everything). The chart grants the built-in approver rights only if
  `certManagerApprovalRBAC.enable` is set, and then only over the issuers it names.
- **Only from allowed issuers, within the operator's ceilings.** The controller's required
  `--allowed-issuer-namespaces` and `--allowed-key-ids` flags name the namespaces a KMSIssuer may live in
  and the KMS keys it may use (by ID or ARN, never alias). Its `--permitted-dns-domains` (required),
  `--allow-wildcards` and `--max-certificate-duration` flags bound every issuer: whoever can write a
  KMSIssuer can narrow its policy, never widen it past them. Any other KMSIssuer signs nothing. Permitted
  domains must be lower-case names of two labels or more; `--max-intermediate-duration` must be above zero
  and at most 183 days, and `--max-certificate-duration` less than half of it (so a fresh full-length
  intermediate doesn't start inside its expiry-warning window; a shorter one may). Issuer domains must be
  lower-case names of two labels or more too: a wildcard or leading dot is refused, not left matching
  nothing.
- **Only under a verified intermediate.** At signing time, the issuer's intermediate must be for its KMS
  key, issued and signed by the pinned root (full path validation), named (not empty, not the root's
  name), with no subject alternative name, path length 0, critically
  name-constrained inside the operator's domains and covering the issuer's, and valid now. A KMSIssuer
  cannot change the root: it is the controller's.

What is handed out: `tls.crt` is the leaf followed by the intermediate that signed it; `ca.crt` is the
pinned root that intermediate chains to. Every issuance is logged with its serial, names, validity, issuer,
key and requester.

A certificate signed but not yet recorded (a failed status write) is kept, with its chain, and recorded on
the next attempt rather than signed again, unless the issuer as it is by then would not sign it (under an
hour left, a name outside its domains, longer than its maximum, a wildcard it no longer allows) or its chain
is no longer current (the issuer now uses another key, the intermediate that signed it has expired, or its
root is no longer a pinned root valid now): then it is dropped and a new one signed. That holds within one
controller process: if the controller
restarts or loses leadership between signing and recording, the request is signed a second time. Both
certificates are in the issuance log; only the recorded one is handed out.

## Making the CA (by hand, with administrator credentials)

Create two asymmetric `SIGN_VERIFY` KMS keys (RSA 3072 or 4096) outside the cluster: the root key, which no
workload may use, and the issuing key. Then:

Use the `kms-ca` binary attached to the release you deploy, after verifying that the release build workflow
signed it at that release's tag and commit (a signature from any other workflow, branch or commit is refused):

```console
TAG=v5.3.0                                   # the release you deploy
COMMIT=<the full commit hash the tag names>  # e.g. from `git rev-list -n 1 "${TAG}"` in a checkout
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/sunsofterp/kms-issuer/.github/workflows/release-build.yml@refs/tags/${TAG}" \
  --certificate-github-workflow-sha "${COMMIT}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
kms-ca root --key-id <root key ARN> --common-name "Example Root" --domains example.internal --out root.pem
kms-ca intermediate --root-key-id <root key ARN> --root-certificate root.pem \
  --key-id <issuing key ARN> --common-name "Example Issuing" --domains example.internal --out intermediate.pem
```

`kms-ca` refuses aliases (keys are named by ID or ARN), domains that aren't lower-case names of two labels or
more, an intermediate longer than 183 days, longer-lived than the root, wider than the root, named like the
root, or on the root key. It creates the output file before asking KMS to sign anything and never
overwrites one, checks a new intermediate exactly as the controller will, and prints what it made: subject,
validity, path length, usages, every constraint, the public key and certificate SHA-256 fingerprints, which
keys signed, and the AWS identity and KMS endpoint it used. The root key is only ever used through AWS's own
endpoints: `kms-ca` ignores proxy settings (`HTTPS_PROXY` and the like) for every AWS call it makes,
credential fetches included (a `credential_process` program is its own), and refuses to run with any `AWS_ENDPOINT_URL*` variable, an `endpoint_url` or `services`
section in the AWS profile, a custom CA bundle (`AWS_CA_BUNDLE`, `ca_bundle`), or `SSL_CERT_FILE` /
`SSL_CERT_DIR`. Where credentials come from (a profile, `credential_process`, the instance or container
metadata endpoint) is left to your AWS configuration; the identity they give is printed. Run it from a
clean environment on a machine you trust: it can't detect a CA added to the system trust store. Keep that
output as the ceremony record. `kms-ca show <file>` prints a certificate's details again.

## Install

Give the controller's service account an AWS identity (e.g. EKS Pod Identity) allowed only `kms:Sign` and
`kms:GetPublicKey` on the issuing key, never on the root key. Recommended IAM conditions:
`kms:SigningAlgorithm` = `RSASSA_PKCS1_V1_5_SHA_256` and `kms:MessageType` = `DIGEST`.

```console
helm upgrade --install kms-issuer oci://ghcr.io/sunsofterp/charts/kms-issuer \
  --namespace kms-issuer-system --create-namespace \
  --set awsRegion=us-east-1 \
  --set-file rootCertificate=root.pem \
  --set "args.allowedIssuerNamespaces={my-ca-namespace}" \
  --set "args.allowedKeyIds={<issuing key ARN>}" \
  --set "args.permittedDNSDomains={example.internal}" \
  --set image.digest=sha256:...
```

`image.digest` is required: use the digest a release records. Release images and the chart are signed with
cosign (keyless) by the release build workflow; images also carry SBOM and provenance attestations. Verify
(or enforce at admission) that exact signer identity, never a pattern over the repository:

```console
cosign verify ghcr.io/sunsofterp/kms-issuer@sha256:... \
  --certificate-identity "https://github.com/sunsofterp/kms-issuer/.github/workflows/release-build.yml@refs/tags/${TAG}" \
  --certificate-github-workflow-sha "${COMMIT}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The controller watches and has permissions in the allowed issuer namespaces only (a Role in each); it is
cluster-wide only for KMSKeys, when that controller is enabled. Keep the allowed namespaces to platform
administrators: whoever can create Certificates there and get them approved can obtain any name inside the
issuer's domains.

Metrics (authenticated; bind the `<release>-metrics-reader` ClusterRole to your scraper):
`kms_issuer_intermediate_not_after_timestamp_seconds` and `kms_issuer_root_not_after_timestamp_seconds`
(alert well before either expires), `kms_issuer_leaves_truncated`, `kms_issuer_certificates_issued_total`,
`kms_issuer_requests_refused_total`.

Events (events.k8s.io/v1) tell what happened, but the `Ready` condition is the current state: the events API
merges repeated events of one reason on one version of one object, keeping the first note, and notes are cut to
1024 bytes. A KMS error appears in a condition as its operation and error code (`KMS Sign: AccessDeniedException`),
and in the event also with the AWS message; a failure without an AWS error (network, credentials) appears as
`KMS <operation> failed (the controller log has the details)`. The controller's log has the full error, with its
request ID.
A request left pending raises a warning event whose reason is the cause (`IssuerUnavailable`,
`IssuerNotReady`, `IssuerCannotSign`, `Waiting`, `SigningFailed`); its `Ready` condition says `Pending` with
the current message in full.

## Create an issuer and a certificate

```yaml
apiVersion: cert-manager.skyscanner.net/v1alpha1
kind: KMSIssuer
metadata:
  name: internal-ca
  namespace: my-ca-namespace
spec:
  keyId: <issuing key ARN> # immutable
  permittedDNSDomains: [example.internal]
  maxCertificateDuration: 720h
  intermediateCertificate: |
    -----BEGIN CERTIFICATE-----
    ...the contents of intermediate.pem...
    -----END CERTIFICATE-----
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: svc
  namespace: my-ca-namespace
spec:
  secretName: svc-tls
  dnsNames: [svc.example.internal]
  issuerRef:
    name: internal-ca
    kind: KMSIssuer
    group: cert-manager.skyscanner.net
```

## Renewal

**Intermediate (by hand, every 183 days at most).** Make a new one with `kms-ca intermediate` and replace the
issuer's `intermediateCertificate`; devices are unaffected (they trust the root). Leaves are cut short to end
with the intermediate in its last `maxCertificateDuration`, so renew before then:

- the issuer raises `IntermediateExpiringSoon` warning events from twice `maxCertificateDuration` (at least
  30 days) before expiry;
- `kms_issuer_intermediate_not_after_timestamp_seconds` is the expiry to alert on, and
  `kms_issuer_leaves_truncated` turns 1 once leaves are being cut short (an overdue renewal);
- under an hour of intermediate left, requests wait (`Ready=False`, reason `Pending`, saying the intermediate
  must be renewed) rather than get a uselessly short certificate.

**Root replacement (planned, no hard cutover).**

1. Make the new root on a new KMS key (`kms-ca root`), and distribute it to every device that trusts the old
   one.
2. Pin both: set `rootCertificate` to the old and new roots concatenated. The controller accepts
   intermediates from either; each certificate's `ca.crt` is the root its intermediate chains to.
3. Make a new intermediate under the new root and replace each issuer's `intermediateCertificate`.
4. Once every certificate has renewed under the new root, remove the old root from `rootCertificate` and
   from devices, and schedule the old root key's deletion.

Intermediates may chain only to the pinned roots valid at the moment of signing: an expired root is never
used (the controller logs `PINNED ROOT EXPIRED` at startup: remove it), and a root not valid yet is used
from its notBefore, without a restart. The controller refuses to start only when no pinned root is valid
now. The key of every pinned root, valid or not, is refused as an issuing key. A root that is not a root of
this CA at all, or wider than `--permitted-dns-domains`, is always fatal.

`rootCertificate` lives in an immutable ConfigMap named by its content, so every change is a rollout.

**Revocation.** There is no CRL or OCSP. What contains a compromise is the lifetimes:

- A leaked leaf key: it stops working when the leaf expires (at most `maxCertificateDuration`). Replace the
  certificate (delete its Secret; cert-manager issues a new one) and fix the leak.
- Misuse of the issuing key (anything that could call `kms:Sign` on it): within the intermediate's
  constraints, certificates it signed can last until the intermediate expires (at most 183 days), and a
  self-issued sub-CA under the intermediate is accepted by some clients (OpenSSL) until then. Cut access
  (IAM), rotate the issuing key: new KMS key, new intermediate, new `keyId` (a new KMSIssuer), and expect
  the old intermediate's window to run out. If that window is unacceptable, replace the root (above).
- Root key compromise: replace the root, removing the old one from every device first.

**Watch the issuing key.** Alert (CloudTrail) on `kms:Sign` calls for the issuing key by any identity but the
controller's, and reconcile the controller's calls against its `issued certificate` log lines. Treat the
controller's namespace as CA-critical: nobody else creates pods or execs there, since its service account
can use the key.

A KMS error never makes an issuer stop issuing while its intermediate is still valid: the controller retries
with backoff and stays ready.

## KMSKey (optional)

The KMSKey controller creates and deletes KMS keys from the cluster. It is off by default
(`--enable-kmskey-controller`); creating keys outside the cluster is recommended, and the root key must never
be created this way. When on, it tags each key it creates with the KMSKey's UID
(`kms-issuer.cert-manager.skyscanner.net/kmskey-uid`), and adopts or deletes only keys carrying that tag. A
key whose alias can't be created is scheduled for deletion again rather than left behind.

## API reference

The CRDs in `charts/kms-issuer/crds` document every field.

## Contributing

Kms-Issuer is built using the [Kubebuilder](https://book.kubebuilder.io/) framework. `make test` runs the unit
tests and the controller tests against a local API server (envtest); `make vulncheck` checks the built binary
for known vulnerabilities.

The signing policy (`pkg/policy`) and intermediate validation (`pkg/kmsca`) have Go fuzz targets. `make test`
runs their seeds as fixed cases: the inputs in the test code (accepted ones, and one per rule that breaks
only that rule) and every input committed under `<package>/testdata/fuzz/<target>/`. To fuzz one target
locally:

```sh
go test -run='^$' -fuzz='^FuzzTemplateNames$' -fuzztime=5m ./pkg/policy
```

Go keeps each input that reaches code no earlier input reached in its cache (`$(go env GOCACHE)/fuzz/`), and
starts the next fuzzing run from them; a plain `go test` never reads that cache. Committing those inputs under
`testdata/fuzz` makes them seeds: every `go test` then replays them, and a change that makes one fail fails
its pull request. Go names each by its SHA-256, so the same input never lands twice. A failing input is
written to `testdata/fuzz` directly; commit it there with the fix.

The `Fuzz` workflow fuzzes each target for 10 minutes every night, starting from the committed inputs and the
corpus the last passing night saved. Each target's new inputs (those that aren't committed) are first replayed
as tests. When every target passes, a separate job adds them to one open pull request (a new one if none is
open) and comments the night's count per target, zero included; counts that stay near zero mean the fuzzer is
finding little that is new. That job's token could write anywhere in the repository; its script stages only
new files at input paths and stops on anything else. The first count on a new pull request covers the whole
saved corpus, not one night's. GitHub runs no checks on a pull request a workflow opened or pushed to; close
and reopen it to run CI. An input deleted from that pull request, or in one closed without merging, is
proposed again by the next passing night while the saved corpus still holds it.

### A nightly failure is private

What this protects is released versions. Only the latest release is supported (SECURITY.md), and a release
never contains a known nightly failure (CONTRIBUTING, "Releasing"). The nightly fuzzes `main`, so a failure
there may mean the latest release has the same bug; the input is withheld until the fix is merged and
released together.

Not every failure is a vulnerability. Sealing every failure is a precaution in case one is. Once it is
decrypted, decide whether it can be exploited in a released version. If it can, fix it privately and release
the fix as below. If it can't, fix it like any other bug, in an ordinary pull request that also commits the
failing input under `testdata/fuzz` and the fix record (below).

It does not make the fuzz corpus private. Every saved input is public: in the corpus cache, in the
`new-inputs-<target>` artifacts, and in the inputs pull request. A change on `main` that makes a saved input
fail is therefore public at once. That is accepted: `main` is not a release, and a bug in unreleased work is
not treated as a vulnerability.

This repository, its logs and its artifacts are public, and a fuzz failure may be a recipe for getting
something past the signing policy of a released version. So the nightly never prints Go's output. When a target fails, its log says only which
one, its corpus is not saved, no pull request is opened, and the output, the failing input and the night's
new inputs are encrypted (`hack/fuzzseal`) to an RSA 4096 KMS key and uploaded as the artifact
`fuzz-failure-<target>`. The next night starts from the last passing night's corpus. It fails again if the
failure came from a saved input; one found by random search may not recur, and a passing night then proposes
its new inputs as usual, the bug still unfixed. Either way the Release workflow keeps refusing until the
release commit carries that failure's fix record (CONTRIBUTING, "Releasing"): a later passing night doesn't
fix it. The nightly needs only the key's public half, `.github/fuzz-key.pem`, and
has no AWS access; only someone allowed `kms:Decrypt` on the key can read the artifact.

What stays public: that a run failed, which target, and how long into the ten minutes. The fuzz targets are
public too, so what the nightly found, others can find again with similar effort; sealing withholds the
input, not the fact that there is one. Fix quickly.

Open the artifact in a directory outside the clone, so the plain output never sits in the working tree of a
public repository (`.gitignore` also names these files):

```sh
d="$(mktemp -d)"
gh run download <run ID> --repo sunsofterp/kms-issuer --name fuzz-failure-<target> --dir "$d"
go run ./hack/fuzzseal open -in "$d/fuzz.sealed" -out "$d/fuzz.tar.gz" && tar -xzf "$d/fuzz.tar.gz" -C "$d"
```

That gives `fuzz-failure/fuzz.log`, the failing input under `fuzz-failure/failing/pkg/...`, the night's new
inputs under `fuzz-failure/new-inputs/pkg/...`, each at its repository path, and the fix record under
`fuzz-failure/fix-record/.github/fuzz-fixes/<run>-<target>`. Commit the failing input and the fix record, at
those paths, with the fix: the record holds a random secret per failing input, and the nightly published only
a hash of that secret and the input (its commitment). The Release workflow refuses to release a commit unless,
for every nightly failure of the last 100 nights, it carries a record that reproduces every commitment
(CONTRIBUTING, "Releasing"); without the decrypted bundle, nobody can write one. A sealed file is encrypted, not
signed: anyone can seal a file to the public key. That it came from the nightly rests on downloading it from
that run.

For a vulnerability: fix the bug and commit the inputs and the fix record in a private fork of a
[draft security advisory](https://github.com/sunsofterp/kms-issuer/security/advisories/new). GitHub runs no
CI in an advisory's private fork, so run `make test`, `make vulncheck` and `make lint` locally
(CONTRIBUTING) first. The advisory's own "Merge pull request(s)" button is not the way to `main`: `main`'s
ruleset requires the checks, which can't run in the private fork (GitHub's docs don't say whether that merge
honors rulesets; reports say the button is blocked). Then, together: push the fix as an ordinary pull request,
merge it once its checks pass, run the Release workflow for that commit at once (no need to wait for a
nightly; CONTRIBUTING, "Releasing"), and publish the advisory once the release is out. The fix is public
from the pull request; the release follows as soon as its checks and gates pass and its build finishes.

The key is `arn:aws:kms:us-east-1:169494030102:key/be621f52-cc46-4501-848c-94af6bd5a152`
(`alias/kms-issuer-fuzz`), made by hand, with the key policy `.github/fuzz-key-policy.json`. Only the user
`michaelj` is allowed `kms:Decrypt`. The account's administrators manage the key, so an administrator could
give themselves decryption (a grant, or a changed key policy); CloudTrail records that and every decryption.

```sh
aws kms create-key --region us-east-1 --key-spec RSA_4096 --key-usage ENCRYPT_DECRYPT \
  --policy file://.github/fuzz-key-policy.json --tags TagKey=purpose,TagValue=kms-issuer-fuzz \
  --description "kms-issuer fuzz nightly: failing inputs are encrypted to this key's public key (sunsofterp/kms-issuer .github/fuzz-key.pem)"
aws kms create-alias --region us-east-1 --alias-name alias/kms-issuer-fuzz --target-key-id <key ID>
aws kms get-public-key --region us-east-1 --key-id alias/kms-issuer-fuzz --query PublicKey --output text  # PEM body of .github/fuzz-key.pem
```

`hack/fuzzseal` refuses to seal to any public key other than this one: `publicKeySHA256` in
`hack/fuzzseal/main.go` pins it, so a changed `.github/fuzz-key.pem` fails its tests. To replace the key, make
a new one the same way, commit its public key, and change `defaultKey` and `publicKeySHA256`
(`openssl pkey -pubin -in .github/fuzz-key.pem -outform DER | sha256sum`); artifacts from before need the old
key.

GitHub disables scheduled workflows in a public repository after 60 days without activity, and a stopped
nightly fails nothing. `gh workflow list --all --repo sunsofterp/kms-issuer` shows its state;
`gh workflow enable fuzz.yml --repo sunsofterp/kms-issuer` turns it back on. (In a clone with an `upstream`
remote, `gh` without `--repo` may answer for the upstream repository.)

## Security

Check [SECURITY.md](SECURITY.md).
