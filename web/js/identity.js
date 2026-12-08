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

import { b64ToBuf, bufToB64, concatBytes } from './util.js';

const DB_NAME = 'deaddrop-identity';
// A v2 record has no owner. Keep its keys outside the v3 namespaces so a
// normal login cannot claim them. Opening v3 also stops v2 clients on rollback
// from enumerating records belonging to another account.
const DB_VERSION = 4;
const KEY_STORE = 'identity';
const TRUST_STORE = 'contacts';
const DROP_STORE = 'drops';
const RECEIPT_STORE = 'drop-receipts';
const STORES = [KEY_STORE, TRUST_STORE, DROP_STORE, RECEIPT_STORE];
// The server allows five minutes from the claim. Leave a minute for the
// request to reach it, and treat its clock as authoritative.
const DROP_RECEIPT_TTL = 6 * 60 * 1000;
const WIPE_PENDING = 'dd_identity_wipe_pending';
export const MAX_CONTACT_BACKUP_BYTES = 192 * 1024;
const MAX_BACKUP_CONTACTS = 256;
const enc = new TextEncoder();
const BACKUP_CONTEXT = enc.encode('deaddrop/contact-backup/v1');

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

  importContacts(records, generation, isCurrent) {
    return transact([KEY_STORE, TRUST_STORE], 'readwrite', (tx, result) => {
      const owner = tx.objectStore(KEY_STORE).get(this.prefix + 'self');
      owner.onsuccess = () => {
        if (owner.result?.generation !== generation || !isCurrent()) { tx.abort(); return; }
        let imported = 0;
        const store = tx.objectStore(TRUST_STORE);
        for (const contact of records) {
          const key = this.prefix + contact.fingerprint;
          const existing = store.get(key);
          existing.onsuccess = () => {
            if (!isCurrent()) { tx.abort(); return; }
            if (existing.result) return;
            store.add({ ...contact, verifiedAt: Date.now() }, key);
            result(++imported);
          };
        }
        result(0);
      };
    });
  }

  forgetContact(fp) {
    return transact([TRUST_STORE, DROP_STORE, RECEIPT_STORE], 'readwrite', (tx) => {
      const key = this.prefix + fp;
      tx.objectStore(TRUST_STORE).delete(key);
      tx.objectStore(DROP_STORE).delete(key);
      tx.objectStore(RECEIPT_STORE).delete(prefixed(key + '.'));
    });
  }

  getDropReceipt(fp, id, generation, isCurrent) {
    return transact([KEY_STORE, TRUST_STORE, RECEIPT_STORE], 'readwrite', (tx, result) => {
      const owner = tx.objectStore(KEY_STORE).get(this.prefix + 'self');
      const contact = tx.objectStore(TRUST_STORE).get(this.prefix + fp);
      const store = tx.objectStore(RECEIPT_STORE);
      const key = this.prefix + fp + '.' + id;
      const previous = store.get(key);
      previous.onsuccess = () => {
        if (owner.result?.generation !== generation || !contact.result || !isCurrent()) { tx.abort(); return; }
        const now = Date.now();
        if (previous.result?.expires > now) { result(previous.result.receipt); return; }
        const receipt = crypto.randomUUID().replaceAll('-', '');
        store.put({ receipt, expires: now + DROP_RECEIPT_TTL }, key);
        result(receipt);
      };
    });
  }

  forgetDropReceipt(fp, id, receipt) {
    return transact(RECEIPT_STORE, 'readwrite', (tx) => {
      const store = tx.objectStore(RECEIPT_STORE);
      const key = this.prefix + fp + '.' + id;
      const previous = store.get(key);
      previous.onsuccess = () => {
        if (previous.result?.receipt === receipt) store.delete(key);
      };
    });
  }

  pruneDropReceipts() {
    return transact(RECEIPT_STORE, 'readwrite', (tx) => {
      const now = Date.now();
      const cursor = tx.objectStore(RECEIPT_STORE).openCursor(prefixed(this.prefix));
      cursor.onsuccess = () => {
        const item = cursor.result;
        if (!item) return;
        if (item.value.expires <= now) item.delete();
        item.continue();
      };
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

function contactPins(records) {
  if (!Array.isArray(records) || records.length > MAX_BACKUP_CONTACTS) throw new Error('Invalid contact backup size');
  const seen = new Set();
  return records.map((contact) => {
    const fingerprint = contact?.fingerprint;
    const label = contact?.label;
    if (typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint)
      || typeof label !== 'string' || label.length > 40 || seen.has(fingerprint)) throw new Error('Invalid contact in backup');
    seen.add(fingerprint);
    return { fingerprint, label };
  });
}

async function backupKey(password, salt, action) {
  if (typeof password !== 'string' || password.length < 12 || password.length > 512) throw new Error('Invalid backup passphrase');
  const source = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000, salt },
    source, { name: 'AES-GCM', length: 256 }, false, [action],
  );
}

function backupBytes(value, length = null) {
  if (typeof value !== 'string') throw new Error('Invalid backup encoding');
  const bytes = new Uint8Array(b64ToBuf(value));
  if ((length !== null && bytes.length !== length) || bufToB64(bytes) !== value) {
    throw new Error('Invalid backup encoding');
  }
  return bytes;
}

/** Export authenticated contact pins. Private keys and offline ratchets stay in IndexedDB. */
export async function sealContactBackup(records, password) {
  const plain = enc.encode(JSON.stringify(contactPins(records)));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const key = await backupKey(password, salt, 'encrypt');
    const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: BACKUP_CONTEXT }, key, plain);
    return JSON.stringify({ version: 1, salt: bufToB64(salt), iv: bufToB64(iv), data: bufToB64(data) });
  } finally {
    plain.fill(0);
  }
}

export async function openContactBackup(text, password) {
  if (typeof text !== 'string' || text.length > MAX_CONTACT_BACKUP_BYTES) throw new Error('Invalid contact backup size');
  const body = JSON.parse(text);
  if (body?.version !== 1) throw new Error('Unknown contact backup version');
  const salt = backupBytes(body.salt, 16);
  const iv = backupBytes(body.iv, 12);
  const data = backupBytes(body.data);
  const key = await backupKey(password, salt, 'decrypt');
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: BACKUP_CONTEXT }, key, data));
  try {
    return contactPins(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain)));
  } finally {
    plain.fill(0);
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
