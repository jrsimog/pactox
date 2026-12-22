'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const {
  ALLOWED_REDIRECT_HOSTS,
  resolveTarget,
  buildReleaseUrls,
  parseSha256Sums,
  verifySha256,
  validateDownloadUrl,
  getCacheBinaryPath,
} = require('../lib/installer');

const NPM_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(NPM_DIR, '..', '..');
const PKG_VERSION = require('../package.json').version;

test('resolveTarget maps all 5 supported platforms', () => {
  assert.deepEqual(resolveTarget('linux', 'x64'), {
    target: 'x86_64-unknown-linux-gnu',
    ext: 'tar.gz',
    bin: 'pactox',
  });
  assert.deepEqual(resolveTarget('linux', 'arm64'), {
    target: 'aarch64-unknown-linux-gnu',
    ext: 'tar.gz',
    bin: 'pactox',
  });
  assert.deepEqual(resolveTarget('darwin', 'arm64'), {
    target: 'aarch64-apple-darwin',
    ext: 'tar.gz',
    bin: 'pactox',
  });
  assert.deepEqual(resolveTarget('darwin', 'x64'), {
    target: 'x86_64-apple-darwin',
    ext: 'tar.gz',
    bin: 'pactox',
  });
  assert.deepEqual(resolveTarget('win32', 'x64'), {
    target: 'x86_64-pc-windows-msvc',
    ext: 'zip',
    bin: 'pactox.exe',
  });
});

test('resolveTarget rejects unsupported platforms with cargo guidance', () => {
  assert.throws(() => resolveTarget('freebsd', 'x64'), /cargo install pactox/);
  assert.throws(() => resolveTarget('win32', 'arm64'), /cargo install pactox/);
});

test('buildReleaseUrls pins strictly to v-prefixed semver tag', () => {
  const urls = buildReleaseUrls(PKG_VERSION, resolveTarget('linux', 'x64'));
  assert.equal(urls.tag, `v${PKG_VERSION}`);
  assert.equal(
    urls.archiveUrl,
    `https://github.com/jrsimog/pactox/releases/download/v${PKG_VERSION}/pactox-x86_64-unknown-linux-gnu.tar.gz`
  );
  assert.equal(
    urls.checksumsUrl,
    `https://github.com/jrsimog/pactox/releases/download/v${PKG_VERSION}/SHA256SUMS`
  );
  assert.throws(() => buildReleaseUrls('latest', resolveTarget('linux', 'x64')));
});

test('parseSha256Sums handles standard and binary asterisk prefixes', () => {
  const digestA = 'a'.repeat(64);
  const digestB = 'B'.repeat(64);
  const content = [
    `${digestA}  pactox-x86_64-unknown-linux-gnu.tar.gz`,
    `${digestB} *pactox-aarch64-apple-darwin.tar.gz`,
  ].join('\n');

  assert.equal(parseSha256Sums(content, 'pactox-x86_64-unknown-linux-gnu.tar.gz'), digestA);
  assert.equal(parseSha256Sums(content, 'pactox-aarch64-apple-darwin.tar.gz'), 'b'.repeat(64));
  assert.throws(() => parseSha256Sums(content, 'missing.tar.gz'), /Checksum entry not found/);
  assert.throws(() => parseSha256Sums('not-a-hash  pactox-x86_64-unknown-linux-gnu.tar.gz', 'pactox-x86_64-unknown-linux-gnu.tar.gz'));
});

test('verifySha256 accepts matching digest and rejects tampered payload', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pactox-sha-test-'));
  try {
    const filePath = path.join(tmpDir, 'payload.bin');
    const content = Buffer.from('pactox verification payload');
    fs.writeFileSync(filePath, content);
    const expected = crypto.createHash('sha256').update(content).digest('hex');

    assert.equal(verifySha256(filePath, expected), expected);
    assert.throws(() => verifySha256(filePath, '0'.repeat(64)), /SHA-256 verification failed/);
    assert.throws(() => verifySha256(filePath, 'short'), /Malformed expected SHA-256/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('validateDownloadUrl enforces HTTPS and allowed GitHub hosts', () => {
  for (const host of ALLOWED_REDIRECT_HOSTS) {
    const url = validateDownloadUrl(`https://${host}/jrsimog/pactox/releases/download/v${PKG_VERSION}/file`);
    assert.equal(url.hostname, host);
  }
  assert.throws(() => validateDownloadUrl('http://github.com/jrsimog/pactox'), /non-HTTPS/);
  assert.throws(() => validateDownloadUrl('https://evil.example.com/pactox'), /untrusted host/);
});

test('getCacheBinaryPath honors PACTOX_CACHE_DIR precedence', () => {
  const customCache = path.join(os.tmpdir(), 'custom-pactox-cache');
  const resolved = getCacheBinaryPath({
    version: PKG_VERSION,
    targetInfo: resolveTarget('linux', 'x64'),
    env: { PACTOX_CACHE_DIR: customCache },
  });
  assert.equal(
    resolved,
    path.join(customCache, `v${PKG_VERSION}`, 'x86_64-unknown-linux-gnu', 'pactox')
  );
});

test('getCacheBinaryPath versions vendor directory and buildReleaseUrls allows hyphenated prerelease', () => {
  const tmpPkg = fs.mkdtempSync(path.join(os.tmpdir(), 'pactox-pkg-test-'));
  try {
    const resolved = getCacheBinaryPath({
      version: '0.3.0-rc-1',
      targetInfo: resolveTarget('linux', 'x64'),
      env: {},
      packageDir: tmpPkg,
    });
    assert.equal(
      resolved,
      path.join(tmpPkg, 'vendor', 'v0.3.0-rc-1', 'x86_64-unknown-linux-gnu', 'pactox')
    );
    const urls = buildReleaseUrls('0.3.0-rc-1', resolveTarget('linux', 'x64'));
    assert.equal(urls.tag, 'v0.3.0-rc-1');
  } finally {
    fs.rmSync(tmpPkg, { recursive: true, force: true });
  }
});

test('npm package version matches workspace Cargo.toml', () => {
  const cargoToml = fs.readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
  const match = cargoToml.match(/^\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m);
  assert.ok(match, 'workspace version not found in Cargo.toml');
  assert.equal(PKG_VERSION, match[1]);

  const serverJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'server.json'), 'utf8'));
  assert.equal(serverJson.version, match[1]);
});

test('npm LICENSE files match repository root', () => {
  for (const fileName of ['LICENSE-MIT', 'LICENSE-APACHE']) {
    const rootText = fs.readFileSync(path.join(REPO_ROOT, fileName), 'utf8');
    const npmText = fs.readFileSync(path.join(NPM_DIR, fileName), 'utf8');
    assert.equal(npmText, rootText, `${fileName} differs from repository root`);
  }
});

test(
  'live download verifies SHA-256 and executes pactox --version',
  { skip: process.env.PACTOX_TEST_LIVE !== '1' },
  () => {
    const tmpCache = fs.mkdtempSync(path.join(os.tmpdir(), 'pactox-live-cache-'));
    try {
      const binScript = path.join(NPM_DIR, 'bin', 'pactox.js');
      const result = spawnSync(process.execPath, [binScript, '--version'], {
        encoding: 'utf8',
        env: { ...process.env, PACTOX_CACHE_DIR: tmpCache },
      });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout.trim(), `pactox ${PKG_VERSION}`);
      assert.equal(fs.existsSync(path.join(NPM_DIR, 'vendor')), false);
    } finally {
      fs.rmSync(tmpCache, { recursive: true, force: true });
    }
  }
);
