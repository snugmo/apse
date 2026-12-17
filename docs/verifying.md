# Verifying an apse release

Every asset in a GitHub Release is verifiable two ways: **Sigstore
keyless signatures** (cosign bundles, shipped as assets) and
**GitHub artifact attestations** (SLSA provenance + the SBOM, in
GitHub's attestation store). The recipes below are copy-pasteable;
the identity strings are the ones the release workflow signs under.

## What ships

| Asset | What it is |
|---|---|
| `apse_<ver>_linux_amd64` | the release binary (stripped) |
| `apse_<ver>_linux_amd64.sigstore.json` | cosign bundle for the binary |
| `sbom.spdx.json` | SPDX SBOM of the Cargo.lock dependency graph |
| `SHA256SUMS` | hashes of the binaries, bundles, and SBOM |
| `SHA256SUMS.sigstore.json` | cosign bundle for SHA256SUMS — the whole asset set as a unit |

Attestations (not assets, queried via `gh attestation`):

| Attestation | Subject(s) | Predicate |
|---|---|---|
| build job | the release binary | SLSA v1 build provenance |
| release job | the SBOM **and** the release binary | in-toto SBOM statement (the SBOM↔binary link) |

## The identity and issuer

The release workflow signs keyless under the GitHub Actions OIDC
identity, so every verification pins:

- **identity:** `https://github.com/snugmo/apse/.github/workflows/release.yml@refs/tags/v<ver>`
  (the workflow file at the pushed tag ref)
- **issuer:** `https://token.actions.githubusercontent.com`

## 1. Verify a binary's signature (offline)

```sh
cosign verify-blob \
  --bundle apse_0.4.0_linux_amd64.sigstore.json \
  --certificate-identity="https://github.com/snugmo/apse/.github/workflows/release.yml@refs/tags/v0.4.0" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  apse_0.4.0_linux_amd64
```

The bundle carries the signature, the Fulcio certificate, and the
Rekor transparency-log entry, so this works with no network lookup
against a registry; the Rekor entry is checked against the log's
public key when `--bundle` verification runs online (the default —
cosign contacts Rekor to confirm the entry exists; it is recorded at
sign time either way).

## 2. Verify the whole asset set (one signature)

```sh
sha256sum -c SHA256SUMS   # first: the hashes match what you downloaded
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity="https://github.com/snugmo/apse/.github/workflows/release.yml@refs/tags/v0.4.0" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  SHA256SUMS
```

## 3. Verify the build provenance (SLSA)

```sh
gh attestation verify apse_0.4.0_linux_amd64 \
  --repo snugmo/apse \
  --signer-workflow snugmo/apse/.github/workflows/release.yml
```

This checks the attestation against the workflow that built the
artifact — the SLSA predicate binds it to this repo, this workflow,
and the tag's commit.

## 4. Verify the SBOM attestation

The SBOM's attestation has **two subjects** — the SBOM file and the
release binary — so verifying either one surfaces it:

```sh
gh attestation verify sbom.spdx.json --repo snugmo/apse
gh attestation verify apse_0.4.0_linux_amd64 --repo snugmo/apse
```

The binary thus carries two attestations (SLSA provenance from the
build job, the SBOM statement from the release job); `gh attestation
verify` lists both.

## Why keyless, and what it buys

No long-lived key to store or rotate: the signing certificate is
minted per-run by Fulcio from the workflow's OIDC token, and the
signature is recorded in the Rekor transparency log at sign time.
A consumer who trusts the identity/issuer pair above trusts *this
repository's release workflow* — nothing else could have produced a
verifying signature. The trade-off: verification pins the workflow
*file path* and *ref*, so a renamed workflow or a moved tag breaks
verification (deliberately — it forces a conscious re-pin).
