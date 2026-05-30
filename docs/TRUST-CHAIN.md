# Trust chain

How a Valhalla binary download arrives on a user's machine and is proven authentic.

## Roots of trust

Two:

1. **Knosys binaries Ed25519 public key.** Generated once, fingerprint embedded in `knosys-maps`'s `main.js` at plugin build time. Cannot be changed without shipping a new plugin release.
2. **The knosys-app GitHub org**, indirectly — the manifest is published at `raw.githubusercontent.com/knosys-app/valhalla-builds/main/manifest.json`. A compromise of that org could swap the manifest URL contents, but couldn't forge signatures without the private key.

The first is the load-bearing one. GitHub's repo control alone isn't enough — the attacker would also need the signing key.

## End-to-end flow

```
                ┌──────────────────────────────────────┐
                │ Plugin author (Knosys team)          │
                │                                       │
                │ 1. openssl genpkey ed25519           │
                │ 2. Compute SHA-256(SPKI DER) →       │
                │    base64url fingerprint              │
                │ 3. Embed fingerprint in plugin's     │
                │    routing-binaries.ts at build      │
                └──────────────────────────────────────┘
                                  │
                                  ▼
                ┌──────────────────────────────────────┐
                │ CI build (this repo)                 │
                │                                       │
                │ 1. Matrix: build Valhalla per        │
                │    platform → tar.gz                  │
                │ 2. Compute SHA-256 of each archive   │
                │ 3. Write manifest.json with url,     │
                │    sha256, sizeBytes per artifact     │
                │ 4. Run sign-manifest.mjs:            │
                │    - For each artifact, sign the     │
                │      sha256 hex with the private     │
                │      key → base64 signature           │
                │    - Compute fingerprint from the    │
                │      derived public key → stamp it   │
                │      onto signingKeyFingerprint       │
                │ 5. Run verify-manifest.mjs as a      │
                │    pre-publish gate (catches sign/   │
                │    verify drift)                      │
                │ 6. Commit + push manifest.json,      │
                │    upload archives to GH Releases    │
                └──────────────────────────────────────┘
                                  │
                                  ▼
                ┌──────────────────────────────────────┐
                │ End user opens knosys-maps + clicks  │
                │ "Install Washington" in Settings     │
                │                                       │
                │ 1. Plugin fetches manifest.json over │
                │    HTTPS                              │
                │ 2. Compares manifest's               │
                │    signingKeyFingerprint to embedded │
                │    fingerprint → match or refuse     │
                │ 3. Picks the right (version,         │
                │    platform) artifact entry           │
                │ 4. Downloads the archive over HTTPS  │
                │ 5. Computes SHA-256 of bytes →       │
                │    compares to artifact.sha256       │
                │ 6. Verifies artifact.signature over  │
                │    the sha256 hex against the        │
                │    embedded public key                │
                │ 7. Extracts to                       │
                │    ~/.knosys/cache/valhalla/{ver}/   │
                │    {platform}/                        │
                │ 8. chmod 0o755 on the executables,   │
                │    spawns the routing service         │
                └──────────────────────────────────────┘
```

## Why we sign `sha256` rather than the archive bytes

The signing payload is the artifact's lowercase-hex SHA-256 string (32 bytes hex = 64 ASCII chars). Two reasons:

- The signer never needs the archive bytes on the manifest-signing host — it just needs the SHA-256 string the build job already computed. This means signing can run on a different machine from where the archive was built, which matters for keeping the private key off build runners.
- The verifier doesn't have to keep the full archive in memory to verify the signature — it can hash, then verify the much smaller signed message. Matters less in practice (we already hash for SHA-256 comparison) but keeps the recipes symmetric.

The chain is: `signature ↔ sha256 string ↔ archive bytes`. A break at any link is fatal.

## What an attacker can and cannot do

| Capability | Compromise needed | Detection |
|---|---|---|
| Swap the manifest URL contents on GitHub | Org access to `knosys-app/valhalla-builds` | Signature verification fails for any forged artifact |
| Forge a single artifact entry | Private signing key | Cannot be detected (this is why the key is the root of trust) |
| Replay an old signed artifact | None — old signed manifests are public | Plugin always uses the latest manifest; a downgrade would need version-pinning logic that doesn't exist yet (track for v3.1+) |
| MITM the download | TLS + sha256 + signature all checked | All three would have to break simultaneously |

The downgrade case is the weakest link currently. v3.1 should add a per-plugin "minimum acceptable Valhalla version" pin in addition to "preferred version" to harden against this.

## Verifying a release out-of-band

Anyone can verify any released artifact manually:

```bash
# Get the manifest and the public key (publish fingerprint matches embedded)
curl https://raw.githubusercontent.com/knosys-app/valhalla-builds/main/manifest.json > m.json

# Download an archive
curl -L -o archive.tar.gz \
  "$(jq -r '.builds["3.5.0"].platforms["darwin-universal"].url' m.json)"

# Compare SHA-256
shasum -a 256 archive.tar.gz | cut -d' ' -f1
jq -r '.builds["3.5.0"].platforms["darwin-universal"].sha256' m.json

# Verify signature
SIGNING_PUBLIC_KEY_PEM="$(cat signing-key.pub.pem)" \
  node scripts/verify-manifest.mjs
```

If you spot a mismatch on a published release, file an issue at https://github.com/knosys-app/valhalla-builds/issues immediately.
