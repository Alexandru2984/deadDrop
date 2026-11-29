#!/usr/bin/env node
/**
 * Prove the vendored cryptography is upstream's, byte for byte.
 *
 *   node scripts/verify-vendor.mjs           # fetch, rewrite, diff
 *   node scripts/verify-vendor.mjs --offline # use a previously fetched cache
 *
 * The post-quantum half of the handshake is third-party code compiled into the
 * server binary, and it is the one part of this repository nobody here wrote. It
 * was vendored so the client stays free of package managers and third-party
 * origins — a real gain — but it moved the supply chain from "npm resolves it at
 * build time" to "somebody copied these files once", and the only thing standing
 * between that and a modified ML-KEM was a note asking the next person to diff.
 *
 * So: fetch the pinned tarballs, apply the one documented modification, and
 * compare. Anything else is a difference nobody approved.
 *
 * The rewrite is deliberately the narrowest possible transformation — bare
 * specifiers to relative paths, nothing else — because every character this
 * script is willing to change is a character an attacker could hide in.
 */

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, existsSync, rmSync, renameSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VENDOR = join(ROOT, 'web/js/vendor');
const CACHE = join(tmpdir(), 'deaddrop-vendor-cache');

const PACKAGES = {
  '@noble/post-quantum': '0.6.1',
  '@noble/hashes': '2.2.0',
  '@noble/curves': '2.2.0',
  jsqr: '1.4.0',
  'qrcode-generator': '1.5.2',
};

/**
 * Each tarball's sha512 as the registry published it for that version. A
 * download is checked against it before anything is read from it, and so is
 * the cached copy, every run. The cache lives in a temporary directory, and a
 * system that cleans those by age once emptied the unpacked files while
 * leaving the directories — which this script took for a cache, so it compared
 * the vendored files against nothing and failed every one. Now only the
 * tarball is kept, it has to hash to its pin, and it is unpacked afresh.
 */
const INTEGRITY = {
  '@noble/post-quantum': 'sha512-+pormrDZwjRw05U8ADK4JpHejo87+gBd+muRBB/ozztH5yhDLMDF4jHQWN3NQQAsu1zBNPWTG0ZwVI0CR29H0A==',
  '@noble/hashes': 'sha512-IYqDGiTXab6FniAgnSdZwgWbomxpy9FtYvLKs7wCUs2a8RkITG+DFGO1DM9cr+E3/RgADRpFjrKVaJ1z6sjtEg==',
  '@noble/curves': 'sha512-T/BoHgFXirb0ENSPBquzX0rcjXeM6Lo892a2jlYJkqk83LqZx0l1Of7DzlKJ6jkpvMrkHSnAcgb5JegL8SeIkQ==',
  jsqr: 'sha512-dxLob7q65Xg2DvstYkRpkYtmKm2sPJ9oFhrhmudT1dZvNFFTlroai3AWSpLey/w5vMcLBXRgOJsbXpdN9HzU/A==',
  'qrcode-generator': 'sha512-pItrW0Z9HnDBnFmgiNrY1uxRdri32Uh9EjNYLPVC2zZ3ZRIIEqBoDgm4DkvDwNNDHTK7FNkmr8zAa77BYc9xNw==',
};

/**
 * Every vendored file, where it came from, and the one modification it carries.
 *
 * `dir` is relative to web/js/vendor. `mode` names the accepted difference:
 *
 *   specifiers  — bare imports rewritten to relative paths, plus the utils.js
 *                 renames the flat noble directory forced. Statements only.
 *   prefix      — a provenance comment prepended. Every added line must be a
 *                 comment, and the rest has to match upstream exactly.
 *   suffix      — an exact trailing string appended, declared here in full so
 *                 there is nothing to interpret.
 *
 * Anything outside that is a difference nobody approved.
 */
const QRCODE_ESM_SUFFIX =
  '\n// ── ESM export (vendored verbatim above; MIT, Kazuhiko Arase) ──\nexport default qrcode;\n';

const FILES = {
  'noble/ml-kem.js': { pkg: '@noble/post-quantum', path: 'ml-kem.js', mode: 'specifiers' },
  'noble/_crystals.js': { pkg: '@noble/post-quantum', path: '_crystals.js', mode: 'specifiers' },
  'noble/pq-utils.js': { pkg: '@noble/post-quantum', path: 'utils.js', mode: 'specifiers' },
  'noble/sha3.js': { pkg: '@noble/hashes', path: 'sha3.js', mode: 'specifiers' },
  'noble/hash-utils.js': { pkg: '@noble/hashes', path: 'utils.js', mode: 'specifiers' },
  'noble/_u64.js': { pkg: '@noble/hashes', path: '_u64.js', mode: 'specifiers' },
  'noble/fft.js': { pkg: '@noble/curves', path: 'abstract/fft.js', mode: 'specifiers' },
  // Reads pixels from the camera during safety-code verification, so it parses
  // input an attacker can put in front of the lens.
  'jsqr.js': { pkg: 'jsqr', path: 'dist/jsQR.js', mode: 'prefix' },
  // Draws the verification QR. Its qrcode.js is byte-identical across 1.4.4,
  // 1.5.0 and 1.5.2; 1.5.2 is the newest of those. The 2.x line restructured
  // the package and has no qrcode.js at the root, so moving to it is a real
  // change rather than a version bump.
  'qrcode.js': { pkg: 'qrcode-generator', path: 'qrcode.js', mode: 'suffix', suffix: QRCODE_ESM_SUFFIX },
};

/**
 * The only accepted modification: bare package specifiers become relative paths,
 * because the bundle loads as plain same-origin ES modules under a CSP that
 * allows no other origin. Nothing here rewrites code.
 */
const SPECIFIERS = [
  ['@noble/post-quantum/utils.js', './pq-utils.js'],
  ['@noble/hashes/sha3.js', './sha3.js'],
  ['@noble/hashes/utils.js', './hash-utils.js'],
  ['@noble/hashes/_u64.js', './_u64.js'],
  ['@noble/curves/abstract/fft.js', './fft.js'],
  ['@noble/curves/utils.js', './hash-utils.js'],
];

/**
 * Two of the three packages ship a file called `utils.js`, so the flat vendor
 * directory had to rename them — and every relative specifier that pointed at
 * one had to follow. Which rename applies depends on the package the file came
 * from, so this is keyed by source package rather than applied globally.
 */
const RENAMES = {
  '@noble/post-quantum': [['./utils.js', './pq-utils.js']],
  '@noble/hashes': [['./utils.js', './hash-utils.js']],
  '@noble/curves': [['./utils.js', './hash-utils.js']],
};

/**
 * Rewrite specifiers on real import/export statements only.
 *
 * Not in comments. Upstream's JSDoc is full of `import { x } from '@noble/…'`
 * examples, and touching those would mean this script accepts a class of edit
 * that the vendoring never made — comments do not affect module loading, so a
 * difference in one is a difference somebody should look at.
 */
function rewrite(source, pkg) {
  const rules = [...SPECIFIERS, ...(RENAMES[pkg] || [])];
  return source.split('\n').map((line) => {
    const trimmed = line.trimStart();
    if (!trimmed.startsWith('import') && !trimmed.startsWith('export')) return line;
    let out = line;
    for (const [from, to] of rules) {
      out = out.replaceAll(`'${from}'`, `'${to}'`).replaceAll(`"${from}"`, `"${to}"`);
    }
    return out;
  }).join('\n');
}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const offline = process.argv.includes('--offline');

// Unpacked here, fresh each run, and removed on the way out.
const WORK = mkdtempSync(join(tmpdir(), 'deaddrop-vendor-'));
process.on('exit', () => rmSync(WORK, { recursive: true, force: true }));

const tarballDigest = (file) => 'sha512-' + createHash('sha512').update(readFileSync(file)).digest('base64');

function fetchPackage(name, version) {
  const slug = name.replace('@', '').replace('/', '-');
  const tgz = join(CACHE, `${slug}-${version}.tgz`);
  const pinned = INTEGRITY[name];
  if (!existsSync(tgz) || tarballDigest(tgz) !== pinned) {
    if (offline) {
      console.error(`vendor: --offline but no intact copy of ${name}@${version} is cached at ${tgz}`);
      process.exit(2);
    }
    mkdirSync(CACHE, { recursive: true });
    const short = name.split('/').pop();
    const url = `https://registry.npmjs.org/${name}/-/${short}-${version}.tgz`;
    const part = `${tgz}.part`;
    execFileSync('curl', ['-sSL', '--fail', '-o', part, url], { stdio: 'inherit' });
    const got = tarballDigest(part);
    if (got !== pinned) {
      rmSync(part, { force: true });
      console.error(`vendor: the registry's ${name}@${version} is ${got}, not the pinned ${pinned}`);
      process.exit(2);
    }
    renameSync(part, tgz);
  }
  const dir = join(WORK, slug);
  mkdirSync(dir);
  execFileSync('tar', ['-xzf', tgz, '-C', dir]);
  return join(dir, 'package');
}

console.log('Verifying vendored cryptography against the pinned upstream releases\n');

const roots = {};
for (const [name, version] of Object.entries(PACKAGES)) {
  roots[name] = fetchPackage(name, version);
  console.log(`  fetched ${name}@${version}`);
}
console.log();

/**
 * Reduce the vendored text to what should equal upstream, or explain why it
 * cannot. Returns { body, note } or { error }.
 */
function strip(actual, spec) {
  if (spec.mode === 'specifiers') return { body: actual };
  if (spec.mode === 'suffix') {
    if (!actual.endsWith(spec.suffix)) {
      return { error: 'the declared trailing addition is missing or altered' };
    }
    return { body: actual.slice(0, -spec.suffix.length), note: 'ESM export appended' };
  }
  if (spec.mode === 'prefix') {
    const lines = actual.split('\n');
    let n = 0;
    while (n < lines.length && lines[n].startsWith('//')) n++;
    if (n === 0) return { error: 'the provenance comment is missing' };
    return { body: lines.slice(n).join('\n'), note: `${n} comment line(s) prepended` };
  }
  return { error: `unknown mode ${spec.mode}` };
}

let mismatches = 0;
for (const [vendored, spec] of Object.entries(FILES)) {
  const { pkg, path: original } = spec;
  const upstreamPath = join(roots[pkg], original);
  if (!existsSync(upstreamPath)) {
    console.error(`  ✗ ${vendored}: ${pkg}/${original} is not in the published tarball`);
    mismatches++;
    continue;
  }
  const raw = readFileSync(join(VENDOR, vendored), 'utf8');
  const stripped = strip(raw, spec);
  if (stripped.error) {
    console.error(`  ✗ ${vendored}: ${stripped.error}`);
    mismatches++;
    continue;
  }
  const actual = stripped.body;
  const expected = spec.mode === 'specifiers'
    ? rewrite(readFileSync(upstreamPath, 'utf8'), pkg)
    : readFileSync(upstreamPath, 'utf8');
  if (expected === actual) {
    const note = stripped.note ? `  [${stripped.note}]` : '';
    console.log(`  ✓ ${vendored.padEnd(20)} ${sha256(raw).slice(0, 16)}  (${pkg}/${original})${note}`);
    continue;
  }

  mismatches++;
  console.error(`  ✗ ${vendored}: differs from ${pkg}@${PACKAGES[pkg]}/${original}`);
  const a = expected.split('\n');
  const b = actual.split('\n');
  let shown = 0;
  for (let i = 0; i < Math.max(a.length, b.length) && shown < 6; i++) {
    if (a[i] !== b[i]) {
      console.error(`      line ${i + 1}`);
      console.error(`        upstream: ${JSON.stringify(a[i] ?? '<missing>').slice(0, 120)}`);
      console.error(`        vendored: ${JSON.stringify(b[i] ?? '<missing>').slice(0, 120)}`);
      shown++;
    }
  }
}

if (process.argv.includes('--clean')) rmSync(CACHE, { recursive: true, force: true });

if (mismatches > 0) {
  console.error(`\n${mismatches} vendored file(s) do not match upstream.`);
  console.error('Either the copy was modified, or the pin in README.md is stale.');
  process.exit(1);
}
console.log('\nEvery vendored file matches its pinned upstream release, after the'
  + '\nmodification declared for it and nothing else. ✅');
