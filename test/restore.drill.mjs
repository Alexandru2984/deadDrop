/**
 * Restore and rollback drill: proves that a backup brings accounts back in a
 * clean environment, and that going back to the previous release and forward
 * again keeps them — including the storage scope each browser derives its
 * local contacts and offline keys from, which a lost seed would silently reset.
 *
 *   DD_NEW=./deaddrop DD_OLD=./deaddrop-previous node test/restore.drill.mjs
 *
 * Everything runs in a temporary directory on DD_PORT (default 18555), with
 * scripts/deaddrop-backup and the restore steps DEPLOY.md gives an operator.
 */

import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, chmodSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { register, ClientLogin } from '../web/js/srp.js';

const NEW = resolve(process.env.DD_NEW || './deaddrop');
const OLD = resolve(process.env.DD_OLD || '');
const PORT = process.env.DD_PORT || '18555';
const BASE = `http://127.0.0.1:${PORT}`;
const ROOT = mkdtempSync(join(tmpdir(), 'dd-drill-'));
const USER = 'zz_drill_' + Math.floor(Math.random() * 1e6);
const PASS = 'restore-drill-passphrase-31';

let failures = 0;
const ok = (c, m) => { if (c) console.log('  ✓', m); else { console.error('  ✗', m); failures++; } };

// Each request presents its own client address, as srp.e2e.mjs does, so the
// drill is about restoring accounts rather than about the login rate limit.
let ipCounter = 0;
async function post(path, body) {
  const res = await fetch(BASE + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': `198.51.100.${ipCounter++ % 250}` },
    body: JSON.stringify(body),
  });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, json };
}

async function login(username, password) {
  const client = new ClientLogin(username, password);
  const ch = await post('/api/srp/challenge', { username, A: client.start().A });
  if (ch.status !== 200) return { status: ch.status };
  const { M1 } = await client.finish(ch.json.salt, ch.json.B, ch.json.kdf);
  // Every challenge carries a second transcript, so that an account with a
  // duress password looks like one without; a browser always answers both.
  let M1d = '';
  if (ch.json.salt2 && ch.json.B2) {
    const decoy = new ClientLogin(username, password, client.a);
    decoy.start();
    M1d = (await decoy.finish(ch.json.salt2, ch.json.B2, ch.json.kdf2)).M1;
  }
  const auth = await post('/api/srp/authenticate', { token: ch.json.token, M1, M1d });
  return { status: auth.status, storage: auth.json?.storage, serverOK: !!auth.json?.M2 && client.verifyServer(auth.json.M2) };
}

const running = new Set();
process.on('exit', () => { for (const child of running) child.kill('SIGKILL'); });

async function start(binary, dir) {
  // Something else answering here would pass every check below by accident.
  if (await fetch(BASE + '/api/config').then(() => true, () => false)) {
    throw new Error(`port ${PORT} is already in use`);
  }
  const child = spawn(binary, [], {
    cwd: dir,
    env: { ...process.env, ALLOW_LOCAL_ORIGINS: '1', PORT, HOST: '127.0.0.1' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  running.add(child);
  child.once('exit', () => running.delete(child));
  let log = '';
  child.stderr.on('data', (d) => { log += d; });
  for (let i = 0; i < 80; i++) {
    try { if ((await fetch(BASE + '/api/config')).ok) return child; } catch {}
    if (child.exitCode !== null) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  child.kill();
  throw new Error(`${binary} did not start:\n${log}`);
}

async function stop(child) {
  if (child.exitCode !== null) return;
  const exited = new Promise((r) => child.once('exit', r));
  child.kill('SIGTERM');
  await exited;
}

const fileHash = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');

try {
  if (!process.env.DD_OLD) throw new Error('set DD_OLD to the previous release binary');
  console.log(`restore and rollback drill in ${ROOT}`);

  // 1. A live service with one account.
  const live = join(ROOT, 'live');
  mkdirSync(live);
  let server = await start(NEW, live);
  const invite = execFileSync(NEW, ['invite'], { cwd: live, encoding: 'utf8' }).trim();
  const reg = await register(USER, PASS);
  const r = await post('/api/srp/register', { username: USER, salt: reg.salt, verifier: reg.verifier, kdf: reg.kdf, invite });
  ok(r.status === 200, 'an account registers on the current build');
  const first = await login(USER, PASS);
  ok(first.status === 200 && first.serverOK, 'and logs in');
  ok(typeof first.storage === 'string' && first.storage.length > 0, 'the login hands the browser a storage scope');

  // 2. The production backup script, while the service runs.
  const backups = join(ROOT, 'backups');
  mkdirSync(backups, { mode: 0o700 });
  execFileSync('bash', ['scripts/deaddrop-backup'], {
    env: { ...process.env, DEADDROP_DATA: join(live, 'data'), DEADDROP_BACKUP_DIR: backups },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  await stop(server);
  const archive = readdirSync(backups).find((f) => f.endsWith('.tar.gz'));
  ok(!!archive, 'the backup script published an archive');

  // 3. Restore into an empty machine, as DEPLOY.md section 7 does.
  const fresh = join(ROOT, 'fresh');
  const data = join(fresh, 'data');
  mkdirSync(data, { recursive: true, mode: 0o700 });
  execFileSync('sha256sum', ['-c', `${archive}.sha256`], { cwd: backups, stdio: 'ignore' });
  ok(true, 'the archive matches its checksum');
  execFileSync('tar', ['-xzf', join(backups, archive), '-C', data, '--no-same-owner']);
  for (const f of readdirSync(data)) chmodSync(join(data, f), 0o600);
  const restoredUsers = fileHash(join(data, 'users.json'));

  server = await start(NEW, fresh);
  const restored = await login(USER, PASS);
  ok(restored.status === 200 && restored.serverOK, 'the account logs in after a restore');
  ok(restored.storage === first.storage, 'with the same storage scope, so its browser keeps its contacts');
  ok((await login(USER, 'not-the-password-at-all')).status !== 200, 'and a wrong password is still refused');
  await stop(server);

  // 4. Back to the previous release on the restored data, then forward again.
  server = await start(OLD, fresh);
  const rolledBack = await login(USER, PASS);
  ok(rolledBack.status === 200 && rolledBack.serverOK, 'the previous release logs the account in');
  await stop(server);
  ok(fileHash(join(data, 'users.json')) === restoredUsers, 'and leaves the account file untouched when nobody changes an account');

  server = await start(NEW, fresh);
  const forward = await login(USER, PASS);
  ok(forward.status === 200 && forward.storage === first.storage, 'rolling forward again keeps the login and the storage scope');
  await stop(server);
} catch (err) {
  console.error('  ✗', err.message);
  failures++;
} finally {
  rmSync(ROOT, { recursive: true, force: true });
}

console.log(failures ? `\n${failures} FAILURE(S) ❌` : '\nALL PASS ✅');
process.exit(failures ? 1 : 0);
