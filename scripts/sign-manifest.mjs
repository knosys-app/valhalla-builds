#!/usr/bin/env node
/**
 * Sign every artifact entry in `manifest.json` with the Ed25519 private
 * key supplied via `SIGNING_KEY_PEM` (a PEM-encoded PKCS#8 Ed25519 key).
 *
 * The signing payload is the artifact's lowercase-hex `sha256` string
 * (no newline, no prefix) — short and unambiguous so the verifier can
 * reconstruct it identically without depending on a canonical-JSON
 * library. The signature lands back in the artifact entry as a
 * base64-encoded string.
 *
 * The script also stamps the top-level `signingKeyFingerprint` with
 * the SHA-256 of the public key (base64url, no padding), which lets
 * the plugin verify it's about to trust the same key it was built
 * against without having to embed the full public key.
 *
 * Usage:
 *   SIGNING_KEY_PEM="$(cat signing-key.pem)" node scripts/sign-manifest.mjs
 *
 * In CI the PEM is supplied via the `VALHALLA_SIGNING_KEY` repo secret;
 * a GitHub Actions step writes it to `SIGNING_KEY_PEM` and runs this
 * script. The private key never lands on disk.
 */

import { readFile, writeFile } from 'node:fs/promises'
import { createPrivateKey, createPublicKey, sign, createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)
const MANIFEST_PATH = resolve(__dirname, '..', 'manifest.json')

function fail(message) {
  console.error(`sign-manifest: ${message}`)
  process.exit(1)
}

function fingerprintFromPublicKey(privateKey) {
  // Derive the public key from the private key, export its DER bytes,
  // and base64url-encode the SHA-256. This is the same fingerprint
  // recipe the plugin uses at runtime — keep them aligned.
  const publicKey = createPublicKey(privateKey)
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' })
  const hash = createHash('sha256').update(spkiDer).digest()
  return hash.toString('base64url')
}

function signArtifact(privateKey, artifact, path) {
  if (typeof artifact.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(artifact.sha256)) {
    fail(`${path}: missing or malformed sha256 (expected lowercase 64-hex)`)
  }
  // Sign the sha256 hex string directly. Ed25519 doesn't need a
  // pre-hash step (the algorithm hashes internally), so we pass the
  // raw bytes. Using the hex *string* (not the raw 32 bytes) is
  // deliberate — keeps the verifier symmetric without needing to
  // hex-decode first.
  const message = Buffer.from(artifact.sha256, 'utf8')
  const signature = sign(null, message, privateKey).toString('base64')
  artifact.signature = signature
}

function walk(node, path, visit) {
  if (node && typeof node === 'object' && typeof node.sha256 === 'string') {
    visit(node, path)
    return
  }
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      walk(v, path ? `${path}.${k}` : k, visit)
    }
  }
}

async function main() {
  const pem = process.env.SIGNING_KEY_PEM
  if (!pem) fail('SIGNING_KEY_PEM env var is required')

  let privateKey
  try {
    privateKey = createPrivateKey({ key: pem, format: 'pem' })
  } catch (err) {
    fail(`failed to parse SIGNING_KEY_PEM (expected PEM PKCS#8 Ed25519): ${err.message}`)
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    fail(`expected ed25519 key, got ${privateKey.asymmetricKeyType}`)
  }

  const raw = await readFile(MANIFEST_PATH, 'utf8').catch((err) =>
    fail(`failed to read ${MANIFEST_PATH}: ${err.message}`),
  )
  const manifest = JSON.parse(raw)

  manifest.signingKeyFingerprint = fingerprintFromPublicKey(privateKey)
  manifest.schemaVersion = manifest.schemaVersion ?? 1

  let signed = 0
  walk(manifest.builds, 'builds', (artifact, path) => {
    signArtifact(privateKey, artifact, path)
    signed += 1
  })
  walk(manifest.bundles, 'bundles', (artifact, path) => {
    signArtifact(privateKey, artifact, path)
    signed += 1
  })
  walk(manifest.models, 'models', (artifact, path) => {
    signArtifact(privateKey, artifact, path)
    signed += 1
  })

  await writeFile(MANIFEST_PATH, JSON.stringify(manifest, null, 2) + '\n', 'utf8')
  console.log(
    `Signed ${signed} artifact(s) with key fingerprint ${manifest.signingKeyFingerprint}`,
  )
}

await main()
