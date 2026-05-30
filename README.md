# knosys-app/valhalla-builds

Cross-platform binary pipeline for the [knosys-maps](https://github.com/knosys-app/atlas-maps) plugin.

This repo produces and signs the Valhalla routing engine binaries that the plugin downloads on first region install, plus the planetiler PMTiles builder and osmium-tool bundles. Every artifact is SHA-256 + Ed25519 signed; the plugin embeds the same public-key fingerprint and rejects any download that doesn't verify against it.

## Repo layout

```
.
├── .github/workflows/      # CI: matrix builds + manifest signing + publishing
├── scripts/
│   ├── sign-manifest.mjs   # Ed25519 sign every artifact + stamp fingerprint
│   ├── verify-manifest.mjs # Reverse — used as a CI gate before each release
│   └── generate-manifest.mjs (TODO PR #2) — collects per-job artifacts into a manifest skeleton
├── tests/                  # Node's built-in test runner
├── docs/
│   ├── TRUST-CHAIN.md      # End-to-end: how a download arrives signed
│   └── KEY-ROTATION.md     # Process for rotating the signing key
├── manifest.json           # The live, signed manifest the plugin fetches
└── manifest.schema.json    # JSON Schema for the manifest shape
```

## What the plugin sees

The plugin fetches `https://raw.githubusercontent.com/knosys-app/valhalla-builds/main/manifest.json` and:

1. Compares the manifest's `signingKeyFingerprint` against the public-key fingerprint embedded in `main.js` at plugin build time. Mismatch → refuse to install.
2. For the requested Valhalla version + current platform, downloads the archive at `url`.
3. Computes SHA-256 of the downloaded bytes; compares against `sha256`. Mismatch → refuse to install (fatal, no retry).
4. Verifies the artifact's `signature` (Ed25519 over the `sha256` hex string) against the embedded public key.
5. Caches to `~/.knosys/cache/valhalla/{version}/{platform}/bin/...` and runs.

The cache is per-version, immutable, and shared across plugins — a future `knosys-hiking` plugin could reuse the same binaries with no re-download.

## Local development

```bash
npm install      # no runtime deps; Node 22+ built-in crypto only
npm test         # roundtrip sign + verify against a synthetic manifest

# Sign a manifest with a private key (PEM, PKCS#8 Ed25519)
SIGNING_KEY_PEM="$(cat /path/to/private-key.pem)" npm run sign

# Verify the signed manifest against the public key (PEM SPKI Ed25519)
SIGNING_PUBLIC_KEY_PEM="$(cat /path/to/public-key.pem)" npm run verify
```

## Signing key

Ed25519 PKCS#8. Generate with:

```bash
# Private key (keep this safe — never commit)
openssl genpkey -algorithm ed25519 -out signing-key.pem

# Derive public key from it
openssl pkey -in signing-key.pem -pubout -out signing-key.pub.pem

# Compute the fingerprint that goes into the plugin's main.js
node -e "
  const { createPublicKey, createHash } = require('node:crypto')
  const fs = require('node:fs')
  const pub = createPublicKey({ key: fs.readFileSync('signing-key.pub.pem'), format: 'pem' })
  const der = pub.export({ format: 'der', type: 'spki' })
  console.log(createHash('sha256').update(der).digest().toString('base64url'))
"
```

The private key goes into GitHub Actions secrets as `VALHALLA_SIGNING_KEY` (PEM PKCS#8 contents). The public key + fingerprint go into the plugin's source at PR #5 of the Phase 1 roll-out. The fingerprint also appears in `signing-key.pub.fingerprint` in this repo (committed) so reviewers can sanity-check rotations.

See [`docs/KEY-ROTATION.md`](docs/KEY-ROTATION.md) for the rotation procedure.

## Release process

Tied to GitHub Actions matrix builds — manual `workflow_dispatch` on a Valhalla version tag triggers per-platform builds, SHA-256s, signing, and a manifest PR. Detailed flow lands in PR #2 of this repo (macOS-first build), then PR #3 (Linux + Windows matrix), then PR #4 (planetiler + osmium bundles).

## Status

| PR | Scope | Status |
|---|---|---|
| #1 | Repo scaffold + manifest schema + sign/verify scripts + trust-chain docs | **in flight** |
| #2 | macOS Valhalla build workflow + first signed release | next |
| #3 | Linux x64 + Linux arm64 + Windows x64 matrix | queued |
| #4 | Planetiler bundle (JAR + portable JRE) + osmium-tool per platform | queued |
| #5 (atlas-maps repo) | Embed public-key fingerprint + wire `routing-binaries.ts` to fetch the real manifest | queued |

## License

MIT. See [`LICENSE`](LICENSE).
