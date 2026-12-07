/**
 * Dead Drop — opt-in long-term identity (protocol v6)
 *
 * By default Dead Drop presents nothing that survives a session: the handshake
 * uses fresh ECDH and ML-KEM keys every time, so two conversations with the same
 * person are not linkable to each other by either side. That is the whole point
 * of the "ephemeral" claim, and it is why every session needs its own
 * out-of-band safety-code comparison.
 *
 * A saved contact trades a piece of that away deliberately. When the user turns
 * it on, this module mints an ECDSA P-256 keypair that lives in IndexedDB and is
 * presented during the handshake. A peer who sees it can tell that two sessions
 * came from the same browser — that is exactly what makes pinning possible, and
 * exactly what costs unlinkability. Nothing is generated or presented until the
 * user opts in, and a panic wipe destroys it.
 *
 * The private key is non-extractable, so page script can ask for signatures but
 * can never read the key itself.
 */

import { concatBytes } from './util.js';

const DB_NAME = 'deaddrop-identity';
// A v2 record has no owner. Keep its keys outside the v3 namespaces so a
// normal login cannot claim them. Opening v3 also stops v2 clients on rollback
// from enumerating records belonging to another account.
const DB_VERSION = 3;
const KEY_STORE = 'identity';
const TRUST_STORE = 'contacts';
const DROP_STORE = 'drops';
const STORES = [KEY_STORE, TRUST_STORE, DROP_STORE];
const WIPE_PENDING = 'dd_identity_wipe_pending';

const enc = new TextEncoder();

function openDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    let blocked = false;
    request.onblocked = () => {
      blocked = true;
      reject(new DOMException('Another tab is using the previous storage version', 'InvalidStateError'));
    };
    request.onupgradeneeded = () => {
      const db = request.result;
      for (const name of STORES) {
        if (!db.objectStoreNames.contains(name)) db.createObjectStore(name);
      }
    };
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => db.close();
      if (blocked) { db.close(); return; }
      resolve(db);
    };
    request.onerror = () => reject(request.error);
  });
}

async function transact(names, mode, run) {
  const db = await openDB();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(names, mode);
      let result;
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(tx.error ?? new DOMException('Storage operation cancelled', 'AbortError'));
      run(tx, (value) => { result = value; });
    });
  } finally {
    db.close();
  }
}

function read(name, method, key) {
  return transact(name, 'readonly', (tx, result) => {
    const request = tx.objectStore(name)[method](key);
    request.onsuccess = () => result(request.result);
  });
}

function prefixed(prefix) {
  return IDBKeyRange.bound(prefix, prefix + '\uffff');
}

export function validStorageScope(scope) {
  return typeof scope === 'string' && /^[0-9a-f]{32}\.[0-9a-f]{32}$/.test(scope);
}

export function normalizeContactLabel(label) {
  return String(label).trim().normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
}

function asIdentity(record) {
  if (!record?.privateKey || !record?.publicKeyRaw || typeof record.generation !== 'string') return null;
  return { privateKey: record.privateKey, publicKeyRaw: new Uint8Array(record.publicKeyRaw), generation: record.generation };
}

export class IdentityVault {
  constructor(scope) {
    if (!validStorageScope(scope)) throw new TypeError('Invalid account storage scope');
    this.scope = scope;
    this.prefix = scope + '.';
  }

  async loadIdentity() {
    return asIdentity(await read(KEY_STORE, 'get', this.prefix + 'self'));
  }

  async ensureIdentity(isCurrent) {
    const existing = await this.loadIdentity();
    if (!isCurrent()) return null;
    if (existing) return existing;

    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'],
    );
    const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const generation = crypto.randomUUID();
    const key = this.prefix + 'self';
    return transact(KEY_STORE, 'readwrite', (tx, result) => {
      const store = tx.objectStore(KEY_STORE);
      const request = store.get(key);
      request.onsuccess = () => {
        if (!isCurrent()) { tx.abort(); return; }
        const identity = asIdentity(request.result);
        if (identity) { result(identity); return; }
        const record = { privateKey: pair.privateKey, publicKeyRaw, generation };
        store.add(record, key);
        result(record);
      };
    });
  }

  /** Delete this slot, or both slots belonging to the authenticated account. */
  clear({ account = false, legacy = false } = {}) {
    const range = prefixed(account ? this.scope.slice(0, 33) : this.prefix);
    return transact(STORES, 'readwrite', (tx) => {
      for (const name of STORES) {
        const store = tx.objectStore(name);
        store.delete(range);
        if (!legacy) continue;
        // A v2 identity used "self" and its contacts/drops used raw hex
        // fingerprints. Scoped keys are longer, with dots.
        const cursor = store.openKeyCursor();
        cursor.onsuccess = () => {
          const entry = cursor.result;
          if (!entry) return;
          if (typeof entry.key === 'string' && !entry.key.includes('.')) store.delete(entry.key);
          entry.continue();
        };
      }
    });
  }

  pinContact(fp, label, generation, isCurrent) {
    return transact([KEY_STORE, TRUST_STORE], 'readwrite', (tx) => {
      const identity = tx.objectStore(KEY_STORE).get(this.prefix + 'self');
      identity.onsuccess = () => {
        if (identity.result?.generation !== generation || !isCurrent()) { tx.abort(); return; }
        tx.objectStore(TRUST_STORE).put(
          { fingerprint: fp, label: String(label || '').slice(0, 40), verifiedAt: Date.now() },
          this.prefix + fp,
        );
      };
    });
  }

  findContact(fp) {
    return read(TRUST_STORE, 'get', this.prefix + fp);
  }

  listContacts() {
    return read(TRUST_STORE, 'getAll', prefixed(this.prefix));
  }

  forgetContact(fp) {
    return transact([TRUST_STORE, DROP_STORE], 'readwrite', (tx) => {
      const key = this.prefix + fp;
      tx.objectStore(TRUST_STORE).delete(key);
      tx.objectStore(DROP_STORE).delete(key);
    });
  }

  async loadDropRecord(fp) {
    return (await read(DROP_STORE, 'get', this.prefix + fp)) ?? { record: null, revision: 0 };
  }

  /** Compare revisions in the same commit, including in browsers without Web Locks. */
  saveDropRecord(fp, record, revision, generation, isCurrent) {
    return transact([KEY_STORE, TRUST_STORE, DROP_STORE], 'readwrite', (tx) => {
      const key = this.prefix + fp;
      const identity = tx.objectStore(KEY_STORE).get(this.prefix + 'self');
      const contact = tx.objectStore(TRUST_STORE).get(key);
      const store = tx.objectStore(DROP_STORE);
      const previous = store.get(key);
      previous.onsuccess = () => {
        if (identity.result?.generation !== generation || !contact.result || !isCurrent()
          || (previous.result?.revision ?? 0) !== revision) {
          tx.abort();
          return;
        }
        store.put({ fp, record, revision: revision + 1 }, key);
      };
    });
  }

  listDropRecords() {
    return read(DROP_STORE, 'getAll', prefixed(this.prefix));
  }

  withDropRecords(fn) {
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request('deaddrop-drops:' + this.scope, fn);
    }
    const run = (this.dropQueue ?? Promise.resolve()).then(fn);
    this.dropQueue = run.catch(() => {});
    return run;
  }
}

/** Panic wipes every account and any unassigned legacy records on this origin. */
export async function clearIdentities() {
  try { localStorage.setItem(WIPE_PENDING, '1'); } catch { /* storage may be blocked */ }
  await transact(STORES, 'readwrite', (tx) => {
    for (const name of STORES) tx.objectStore(name).clear();
  });
  try { localStorage.removeItem(WIPE_PENDING); } catch { /* storage may be blocked */ }
}

/** Reattempt an interrupted Panic before any saved identity can be restored. */
export async function finishPendingIdentityWipe() {
  let owed;
  try { owed = localStorage.getItem(WIPE_PENDING) === '1'; } catch { /* storage may be blocked */ }
  if (!owed) return true;
  try {
    await clearIdentities();
    return true;
  } catch {
    return false;
  }
}

/* ── Signing ── */

// Domain separation keeps an identity signature from ever being replayable as
// anything else the app might one day sign.
const SIG_CONTEXT = 'deaddrop/v6/identity\0';

/** Sign a handshake transcript hash, proving possession of the identity key. */
export async function signTranscript(privateKey, transcriptHash) {
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    concatBytes(enc.encode(SIG_CONTEXT), transcriptHash),
  );
  return new Uint8Array(signature);
}

/**
 * Verify a peer's proof of possession.
 *
 * Presenting a public key is not evidence of holding it. Without this check an
 * attacker could replay a pinned contact's public key, match the pin, and be
 * trusted without the user ever comparing a safety code again.
 */
export async function verifyTranscript(publicKeyRaw, transcriptHash, signature) {
  if (!(publicKeyRaw instanceof Uint8Array) || publicKeyRaw.length !== 65
      || publicKeyRaw[0] !== 4) {
    return false;
  }
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey(
      'raw', publicKeyRaw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
    );
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      signature,
      concatBytes(enc.encode(SIG_CONTEXT), transcriptHash),
    );
  } catch {
    return false;
  }
}

/** Short, stable, human-comparable name for an identity key. */
export async function fingerprint(publicKeyRaw) {
  const digest = await crypto.subtle.digest('SHA-256', publicKeyRaw);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (const b of bytes) hex += b.toString(16).padStart(2, '0');
  return hex;
}
