#!/usr/bin/env node
/**
 * Verify every artifact signature in `manifest.json` against the
 * Ed25519 public key supplied via `SIGNING_PUBLIC_KEY_PEM` (PEM SPKI).
 *
 * Mirrors the verification logic the plugin runs at install time so a
 * pre-publish check in CI catches drift between the signing recipe
 * (`sign-manifest.mjs`) and the verification recipe (this script +
 * `apps/desktop/electron/plugins/routing-binaries.ts` in the host).
 * If the two disagree, the plugin will reject every published
 * artifact, which is the worst kind of bug to ship; the CI gate
 * stops it.
 *
 * Also checks `signingKeyFingerprint` matches the supplied public key
 * — catches the "we signed with the new key but the manifest says
 * the old fingerprint" footgun during rotation.
 *
 * Usage:
 *   SIGNING_PUBLIC_KEY_PEM="$(cat signing-key.pub.pem)" \
 *     node scripts/verify-manifest.mjs
 *
 * Exit codes:
 *   0 — all signatures valid + fingerprint matches
 *   1 — any failure (logs which artifact failed)
 */

import { readFile } from 'node:fs/promises'
import { createPublicKey, verify, createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)
const MANIFEST_PATH = resolve(__dirname, '..', 'manifest.json')

function fail(message) {
  console.error(`verify-manifest: ${message}`)
  process.exit(1)
}

function fingerprintFromPublicKey(publicKey) {
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' })
  return createHash('sha256').update(spkiDer).digest().toString('base64url')
}

function verifyArtifact(publicKey, artifact, path) {
  if (typeof artifact.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(artifact.sha256)) {
    fail(`${path}: missing or malformed sha256 (expected lowercase 64-hex)`)
  }
  if (typeof artifact.signature !== 'string' || artifact.signature.length < 86) {
    fail(`${path}: missing or malformed signature`)
  }
  const message = Buffer.from(artifact.sha256, 'utf8')
  const sig = Buffer.from(artifact.signature, 'base64')
  const ok = verify(null, message, publicKey, sig)
  if (!ok) fail(`${path}: signature verification FAILED`)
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
  const pem = process.env.SIGNING_PUBLIC_KEY_PEM
  if (!pem) fail('SIGNING_PUBLIC_KEY_PEM env var is required')

  let publicKey
  try {
    publicKey = createPublicKey({ key: pem, format: 'pem' })
  } catch (err) {
    fail(`failed to parse SIGNING_PUBLIC_KEY_PEM (expected PEM SPKI Ed25519): ${err.message}`)
  }
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    fail(`expected ed25519 key, got ${publicKey.asymmetricKeyType}`)
  }

  const raw = await readFile(MANIFEST_PATH, 'utf8').catch((err) =>
    fail(`failed to read ${MANIFEST_PATH}: ${err.message}`),
  )
  const manifest = JSON.parse(raw)

  const expectedFingerprint = fingerprintFromPublicKey(publicKey)
  if (manifest.signingKeyFingerprint !== expectedFingerprint) {
    fail(
      `signingKeyFingerprint mismatch — manifest says ${manifest.signingKeyFingerprint}, ` +
        `public key fingerprint is ${expectedFingerprint}. ` +
        `Did you sign with the new key but forget to update the fingerprint? ` +
        `Re-run sign-manifest.mjs (which derives the fingerprint from the private key) ` +
        `to fix.`,
    )
  }

  let verified = 0
  walk(manifest.builds, 'builds', (artifact, path) => {
    verifyArtifact(publicKey, artifact, path)
    verified += 1
  })
  walk(manifest.bundles, 'bundles', (artifact, path) => {
    verifyArtifact(publicKey, artifact, path)
    verified += 1
  })
  walk(manifest.models, 'models', (artifact, path) => {
    verifyArtifact(publicKey, artifact, path)
    verified += 1
  })

  console.log(
    `Verified ${verified} artifact signature(s) against key fingerprint ${expectedFingerprint}`,
  )
}

await main()
