# Key rotation

The Ed25519 signing key is the root of trust for every binary the plugin downloads. Rotation is a multi-step coordinated change because the fingerprint is embedded in published plugin releases — you cannot rotate without shipping a new plugin release.

## When to rotate

- **Compromise** (suspected or confirmed). Rotate immediately; revoke + republish every signed artifact under the new key; ship an emergency plugin release with the new fingerprint.
- **Scheduled hygiene.** Once every 18-24 months as a defense-in-depth measure. Not strictly required because Ed25519 has no known weakening — this is purely operational hygiene.

## What rotation breaks

Existing plugin installs continue to work — but only against the *old* manifest, frozen at the moment they last pulled it. Any plugin install older than the rotation will refuse to install new engine versions because the new manifest's fingerprint won't match the embedded one.

The fix is the new plugin release. Users on the old plugin keep their currently-cached engine; users on the new plugin get the new fingerprint and can pull new engine versions.

## Procedure

### 1. Generate the new key (off-runner)

On a trusted machine (not a CI runner):

```bash
openssl genpkey -algorithm ed25519 -out signing-key-2027.pem
openssl pkey -in signing-key-2027.pem -pubout -out signing-key-2027.pub.pem

# Compute fingerprint (base64url SHA-256 of SPKI DER)
node -e "
  const { createPublicKey, createHash } = require('node:crypto')
  const fs = require('node:fs')
  const pub = createPublicKey({ key: fs.readFileSync('signing-key-2027.pub.pem'), format: 'pem' })
  const der = pub.export({ format: 'der', type: 'spki' })
  console.log(createHash('sha256').update(der).digest().toString('base64url'))
" > signing-key-2027.fingerprint
```

### 2. Update GitHub Actions secret

Repo Settings → Secrets and variables → Actions → `VALHALLA_SIGNING_KEY`. Paste the PEM contents of `signing-key-2027.pem`. Old value is overwritten — keep an out-of-band copy of the old key for forensic / audit purposes, but it's no longer used for signing.

### 3. Re-sign the live manifest

Trigger the `sign-and-publish.yml` workflow. It re-runs `scripts/sign-manifest.mjs` against the existing artifacts (URLs and sha256s unchanged) under the new key. The signatures change; `signingKeyFingerprint` changes.

### 4. Update the plugin

In `atlas-maps`:

```ts
// apps/desktop/electron/plugins/routing-binaries.ts (renderer-side: src/services/routing-binaries.ts)
export const KNOSYS_BINARIES_PUBKEY_FINGERPRINT =
  'NEW_BASE64URL_FINGERPRINT'
```

Cut a plugin release (`v3.0.X` patch). Push through the Browse Store update flow.

### 5. Announce

Post to the user-facing changelog with: "Binary signing key rotated. Open Knosys → Settings → Plugins → Update to receive the new plugin release; older plugin versions will continue to work with their currently-cached routing engine but cannot install new versions until updated."

## Trust-on-first-use anti-pattern

We deliberately *don't* support TOFU. Every plugin install carries the trusted fingerprint compiled in; there's no `--accept-new-key` flag. This means rotation requires a plugin release, which is the right friction — it makes "swap the signing key silently" impossible.

If we ever need quieter rotation (e.g. for a planned cadence), the right structural change is to embed an *array* of trusted fingerprints in the plugin so the next plugin release can pre-trust the upcoming key. Don't bolt this on under pressure during an incident — design it before you need it.
