/**
 * End-to-end roundtrip: generate a fresh Ed25519 keypair in-memory,
 * run sign-manifest against a synthetic manifest, then verify the
 * result with verify-manifest. Catches any drift between the sign
 * and verify scripts (signature format, fingerprint recipe, walk
 * order, etc.) before it can ship a release that the plugin will
 * reject.
 *
 * Run via `npm test`. No private key on disk at any point.
 */

import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, renameSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { generateKeyPairSync, createHash } from 'node:crypto'

const __dirname = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = resolve(__dirname, '..')
const SIGN = join(REPO_ROOT, 'scripts', 'sign-manifest.mjs')
const VERIFY = join(REPO_ROOT, 'scripts', 'verify-manifest.mjs')

function makeKeypair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' })
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' })
  const publicDer = publicKey.export({ format: 'der', type: 'spki' })
  const fingerprint = createHash('sha256').update(publicDer).digest().toString('base64url')
  return { privatePem, publicPem, fingerprint }
}

function withTemp(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'valhalla-builds-test-'))
  try {
    return fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function makeSyntheticManifest() {
  return {
    schemaVersion: 1,
    signingKeyFingerprint: '',
    builds: {
      '3.5.0': {
        tilesFormatVersion: 1,
        releasedAt: '2026-05-30T00:00:00.000Z',
        platforms: {
          'darwin-universal': {
            url: 'https://github.com/knosys-app/valhalla-builds/releases/download/v3.5.0/valhalla-darwin-universal.tar.gz',
            sha256: 'a'.repeat(64),
            sizeBytes: 42000000,
            signature: '',
          },
        },
      },
    },
    bundles: {
      planetiler: {
        version: '0.8.1',
        releasedAt: '2026-05-30T00:00:00.000Z',
        platforms: {
          'darwin-universal': {
            url: 'https://github.com/knosys-app/valhalla-builds/releases/download/planetiler-0.8.1/planetiler-darwin-universal.tar.gz',
            sha256: 'b'.repeat(64),
            sizeBytes: 130000000,
            signature: '',
          },
        },
      },
    },
    models: {},
  }
}

test('sign then verify roundtrips for a synthetic manifest', () => {
  withTemp((dir) => {
    // Drop a synthetic manifest at the path the scripts expect.
    // sign-manifest.mjs resolves manifest.json relative to its own
    // directory, so we run a script that imports its core but
    // points at our temp manifest. Simpler approach: copy the
    // scripts to the temp dir alongside a temp manifest and run
    // them via execFile.
    writeFileSync(join(dir, 'manifest.json'), JSON.stringify(makeSyntheticManifest(), null, 2))
    // Re-create the scripts directory inside the temp area so the
    // resolve(__dirname, '..', 'manifest.json') in each script lands
    // on our temp manifest.
    writeFileSync(join(dir, 'sign-manifest.mjs'), readFileSync(SIGN, 'utf8'))
    writeFileSync(join(dir, 'verify-manifest.mjs'), readFileSync(VERIFY, 'utf8'))
    // Move into a scripts/ subdir to match the resolve() in each script.
    mkdirSync(join(dir, 'scripts'))
    renameSync(join(dir, 'sign-manifest.mjs'), join(dir, 'scripts', 'sign-manifest.mjs'))
    renameSync(join(dir, 'verify-manifest.mjs'), join(dir, 'scripts', 'verify-manifest.mjs'))

    const { privatePem, publicPem, fingerprint } = makeKeypair()

    execFileSync('node', [join(dir, 'scripts', 'sign-manifest.mjs')], {
      env: { ...process.env, SIGNING_KEY_PEM: privatePem },
      cwd: dir,
    })

    const signed = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'))
    assert.equal(
      signed.signingKeyFingerprint,
      fingerprint,
      'top-level fingerprint should match the derived public key',
    )
    assert.match(
      signed.builds['3.5.0'].platforms['darwin-universal'].signature,
      /^[A-Za-z0-9+/=]{86,88}$/,
      'build artifact should have a base64 ed25519 signature',
    )
    assert.match(
      signed.bundles.planetiler.platforms['darwin-universal'].signature,
      /^[A-Za-z0-9+/=]{86,88}$/,
      'bundle artifact should have a base64 ed25519 signature',
    )

    execFileSync('node', [join(dir, 'scripts', 'verify-manifest.mjs')], {
      env: { ...process.env, SIGNING_PUBLIC_KEY_PEM: publicPem },
      cwd: dir,
      stdio: 'inherit',
    })
  })
})

test('verify rejects when signed with a different key', () => {
  withTemp((dir) => {
    writeFileSync(join(dir, 'manifest.json'), JSON.stringify(makeSyntheticManifest(), null, 2))
    writeFileSync(join(dir, 'sign-manifest.mjs'), readFileSync(SIGN, 'utf8'))
    writeFileSync(join(dir, 'verify-manifest.mjs'), readFileSync(VERIFY, 'utf8'))
    mkdirSync(join(dir, 'scripts'))
    renameSync(join(dir, 'sign-manifest.mjs'), join(dir, 'scripts', 'sign-manifest.mjs'))
    renameSync(join(dir, 'verify-manifest.mjs'), join(dir, 'scripts', 'verify-manifest.mjs'))

    const signer = makeKeypair()
    const verifier = makeKeypair() // different keypair

    execFileSync('node', [join(dir, 'scripts', 'sign-manifest.mjs')], {
      env: { ...process.env, SIGNING_KEY_PEM: signer.privatePem },
      cwd: dir,
    })

    // Verifier with a different public key should fail on fingerprint
    // check before even getting to the signature verify. execFileSync
    // throws on non-zero exit; the real error text is on `.stderr`,
    // not the thrown Error's `.message` (which is just a generic
    // "Command failed: ..."), so we capture and assert against stderr.
    let stderr = ''
    try {
      execFileSync('node', [join(dir, 'scripts', 'verify-manifest.mjs')], {
        env: { ...process.env, SIGNING_PUBLIC_KEY_PEM: verifier.publicPem },
        cwd: dir,
        stdio: 'pipe',
      })
      assert.fail('verify should have failed on fingerprint mismatch')
    } catch (err) {
      stderr = err.stderr ? err.stderr.toString() : ''
    }
    assert.match(stderr, /fingerprint mismatch/i, 'expected fingerprint mismatch error in stderr')
  })
})
