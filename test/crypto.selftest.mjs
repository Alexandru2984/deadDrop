/**
 * Two-party self-test for the Dead Drop crypto + handshake.
 *
 * Runs the REAL crypto.js / handshake.js through a simulated data channel so the
 * handshake, key derivation, SAS agreement, message AEAD and the rekey ratchet can
 * be verified without a browser:
 *
 *     node web/js/crypto.selftest.mjs
 *
 * Exits non-zero on any failure.
 */

import { CryptoLayer, PROTOCOL_VERSION } from '../web/js/crypto.js';
import { Handshake, sasTranscript } from '../web/js/handshake.js';
import { PeerConnection } from '../web/js/peer.js';
import { signTranscript, verifyTranscript } from '../web/js/identity.js';

let failures = 0;
function ok(cond, msg) {
  if (cond) { console.log('  ✓', msg); } else { console.error('  ✗', msg); failures++; }
}

// Deliver every message A sends to B.handle (and vice versa), in order, until
// quiet. `mangle` (optional) can tamper messages in flight, like a MitM relay.
async function pump(outA, outB, hsA, hsB, mangle = (m) => m) {
  for (let guard = 0; guard < 50 && (outA.length || outB.length); guard++) {
    while (outA.length) await hsB.handle(mangle(outA.shift()));
    while (outB.length) await hsA.handle(mangle(outB.shift()));
  }
}

async function honestHandshake() {
  console.log('honest handshake');
  const a = new CryptoLayer(), b = new CryptoLayer();
  const outA = [], outB = [];
  let sasA = null, sasB = null, errA = null, errB = null;
  const hsA = new Handshake(a, m => outA.push(m), { onEstablished: s => sasA = s, onError: e => errA = e });
  const hsB = new Handshake(b, m => outB.push(m), { onEstablished: s => sasB = s, onError: e => errB = e });
  await hsA.start();
  await hsB.start();
  await pump(outA, outB, hsA, hsB);

  ok(!errA && !errB, 'no handshake errors');
  ok(sasA && sasA === sasB, `both peers agree on SAS (${sasA})`);
  const graphemes = [...new Intl.Segmenter().segment(sasA)].length;
  ok(graphemes === 6, `SAS is 6 symbols (got ${graphemes})`);
  ok(a.established && b.established, 'both sessions established');
  // Hybrid PQ: both sides must hold the same 32-byte post-quantum root secret.
  ok(a._rootSecret?.length === 32 && b._rootSecret?.length === 32
     && a._rootSecret.every((v, i) => v === b._rootSecret[i]),
     'both peers derived the same 32-byte PQ root secret');
  // QR verification token: full 128-bit value, identical on both sides.
  ok(/^[0-9a-f]{32}$/.test(a.computeSASToken()) && a.computeSASToken() === b.computeSASToken(),
     'both peers derive the same 128-bit QR verification token');
  return { a, b };
}

async function messaging(a, b) {
  console.log('messaging');
  const m1 = await a.encrypt('hello from A 🌍');
  ok(m1.epoch === 0, 'message carries epoch 0');
  ok(await b.decrypt(m1.ciphertext, m1.iv, m1.epoch) === 'hello from A 🌍', 'B decrypts A');

  const m2 = await b.encrypt('reply from B');
  ok(await a.decrypt(m2.ciphertext, m2.iv, m2.epoch) === 'reply from B', 'A decrypts B');

  // Replay must be rejected.
  let replayed = false;
  try { await b.decrypt(m1.ciphertext, m1.iv, m1.epoch); } catch { replayed = true; }
  ok(replayed, 'replay of the same ciphertext is rejected');

  // Tamper must fail the GCM tag.
  const bad = m2.ciphertext.slice(0, -4) + (m2.ciphertext.slice(-4) === 'AAAA' ? 'BBBB' : 'AAAA');
  let tampered = false;
  try { await a.decrypt(bad, m2.iv, m2.epoch); } catch { tampered = true; }
  ok(tampered, 'tampered ciphertext is rejected');

  // Direction-specific keys prevent reflecting A's ciphertext back to A.
  const reflected = await a.encrypt('must not reflect');
  let reflectionRejected = false;
  try { await a.decrypt(reflected.ciphertext, reflected.iv, reflected.epoch); } catch {
    reflectionRejected = true;
  }
  ok(reflectionRejected, 'directional keys reject reflected ciphertext');
  ok(await b.decrypt(reflected.ciphertext, reflected.iv, reflected.epoch) === 'must not reflect',
     'reflection attempt does not poison the legitimate receive path');

  // Context-separated keys/AAD prevent moving a text ciphertext into the
  // sealed-control-message parser.
  const wrongContext = await a.encrypt('wrong context');
  let contextRejected = false;
  try { await b.open(wrongContext.ciphertext, wrongContext.iv, wrongContext.epoch); } catch {
    contextRejected = true;
  }
  ok(contextRejected, 'cross-context ciphertext is rejected');
  ok(await b.decrypt(wrongContext.ciphertext, wrongContext.iv, wrongContext.epoch) === 'wrong context',
     'failed cross-context attempt does not consume the authenticated IV');

  // An unauthenticated packet with a copied IV must not reserve that IV in the
  // replay cache and suppress the subsequent genuine packet.
  const poison = await a.encrypt('genuine after forgery');
  const forged = poison.ciphertext.slice(0, -4) + 'AAAA';
  try { await b.decrypt(forged, poison.iv, poison.epoch); } catch { /* expected */ }
  ok(await b.decrypt(poison.ciphertext, poison.iv, poison.epoch) === 'genuine after forgery',
     'unauthenticated ciphertext cannot poison replay tracking');
}

async function sealing(a, b) {
  console.log('sealed envelopes + length padding');
  const ctBytes = (env) => Buffer.from(env.ciphertext, 'base64').length;

  // Roundtrip of an arbitrary control message.
  const env = await a.seal({ type: 'typing' });
  const inner = await b.open(env.ciphertext, env.iv, env.epoch);
  ok(inner?.type === 'typing', 'sealed envelope round-trips a control message');

  // Replay of a sealed envelope must be rejected.
  let replayed = false;
  try { await b.open(env.ciphertext, env.iv, env.epoch); } catch { replayed = true; }
  ok(replayed, 'replayed sealed envelope is rejected');

  const recovery = await a.sealIceRecovery({ kind: 'request', call: 'example' });
  await assertRejectsRecovery(() => b.open(recovery.ciphertext, recovery.iv, recovery.epoch),
    'ICE recovery frames cannot be opened as data channel envelopes');
  await assertRejectsRecovery(() => b.openIceRecovery(env),
    'the signaling channel refuses a data channel envelope');
  ok((await b.openIceRecovery(recovery)).call === 'example', 'ICE recovery decrypts in its own context');
  await assertRejectsRecovery(() => b.openIceRecovery(recovery), 'ICE recovery rejects a previously received frame');

  // Padding: wildly different payloads inside one bucket → identical ciphertext
  // length, and every length sits exactly on bucket + 16 (the GCM tag).
  const short = await a.seal({ type: 'chat', text: 'hi' });
  const longer = await a.seal({ type: 'chat', text: 'x'.repeat(120) });
  ok(ctBytes(short) === ctBytes(longer),
     `short and longer messages are the same size on the wire (${ctBytes(short)}B)`);
  ok(ctBytes(short) === 256 + 16, 'small envelopes land exactly on the 256B bucket');
  ok(ctBytes(env) === ctBytes(short), 'typing notices are indistinguishable from short chats');

  // Non-ASCII content is measured in bytes, not chars — still exactly on-bucket.
  const emoji = await a.seal({ type: 'chat', text: '💀🔥'.repeat(30) });
  const okBucket = [256, 512, 1024].some((bkt) => ctBytes(emoji) === bkt + 16);
  ok(okBucket, 'multi-byte content still lands exactly on a bucket');

  // A bigger payload steps up to the next bucket.
  const big = await a.seal({ type: 'chat', text: 'y'.repeat(600) });
  ok(ctBytes(big) === 1024 + 16, 'larger messages move up a bucket (1024B)');
  await b.open(big.ciphertext, big.iv, big.epoch); // keep nonce sets coherent

  // Cover traffic: a decoy packet must be wire-indistinguishable from a real
  // control message (same bucket) and open back to exactly {type:'cover'}.
  const cover = await a.seal({ type: 'cover' });
  ok(ctBytes(cover) === ctBytes(short), 'cover packets are the same size as real messages');
  const coverInner = await b.open(cover.ciphertext, cover.iv, cover.epoch);
  ok(coverInner?.type === 'cover', 'cover packet opens to {type:"cover"} (peer will drop it)');
}

async function assertRejectsRecovery(fn, message) {
  let rejected = false;
  try { await fn(); } catch { rejected = true; }
  ok(rejected, message);
}

async function binary(a, b) {
  console.log('binary / files');
  const data = crypto.getRandomValues(new Uint8Array(5000)).buffer;
  const { ciphertext, iv, epoch } = await a.encryptBinary(data);
  const out = await b.decryptBinary(ciphertext, iv, epoch);
  const same = new Uint8Array(out).length === 5000 &&
    new Uint8Array(out).every((v, i) => v === new Uint8Array(data)[i]);
  ok(same, 'binary round-trips intact');

  // File parts: each one's place is part of what is authenticated.
  const fileId = crypto.randomUUID();
  const other = crypto.randomUUID();
  const part = crypto.getRandomValues(new Uint8Array(1000));
  const sealed = await a.encryptPart(part, fileId, 1, 3);
  const opened = await b.decryptPart(sealed.ciphertext, sealed.iv, sealed.epoch, fileId, 1, 3);
  ok(opened.length === 1000 && opened.every((v, i) => v === part[i]), 'a file part round-trips intact');
  const refusedAs = async (label, ...where) => {
    const again = await a.encryptPart(part, fileId, 1, 3);
    try { await b.decryptPart(again.ciphertext, again.iv, again.epoch, ...where); ok(false, label); }
    catch { ok(true, label); }
  };
  await refusedAs('a part does not open as part of another file', other, 1, 3);
  await refusedAs('nor at another position in the same file', fileId, 0, 3);
  await refusedAs('nor in a file of another length — a file cannot be cut short and still check out', fileId, 1, 2);
  const whole = await a.encryptBinary(part);
  try { await b.decryptPart(whole.ciphertext, whole.iv, whole.epoch, fileId, 0, 1); ok(false, 'a whole-file ciphertext does not pass as a part'); }
  catch { ok(true, 'a whole-file ciphertext does not pass as a part'); }
  let badPlace = false;
  try { await a.encryptPart(part, fileId, 3, 3); } catch { badPlace = true; }
  ok(badPlace, 'a part cannot be sealed for a position past the end');
}

async function rekeying(a, b) {
  console.log('periodic rekey and old-epoch retirement');
  // A is the rekey initiator.
  const offer = await a.beginRekey();
  ok(a._pendingRekey?.keyPair?.privateKey?.extractable === false,
     'ratchet ECDH private key is non-extractable');
  const answer = await b.acceptRekey(offer.publicKey, offer.epoch);
  await a.completeRekey(answer.publicKey, answer.epoch);
  ok(a.sendEpoch === 1 && b.sendEpoch === 1, 'both advanced to epoch 1');

  const m = await a.encrypt('after rekey');
  ok(m.epoch === 1, 'new messages use epoch 1');
  ok(await b.decrypt(m.ciphertext, m.iv, m.epoch) === 'after rekey', 'peer decrypts epoch-1 message');
  const reverse = await b.encrypt('reverse after rekey');
  ok(await a.decrypt(reverse.ciphertext, reverse.iv, reverse.epoch) === 'reverse after rekey',
     'directional epoch-1 keys work in reverse');

  let skipped = false;
  try { await b.acceptRekey(offer.publicKey, 3); } catch { skipped = true; }
  ok(skipped, 'rekey accepts exactly the next epoch');

  // An in-flight epoch-0 message must still decrypt (retention window).
  const old = await a.encrypt('straggler'); // a is at epoch 1 now → this is epoch 1
  ok(old.epoch === 1, 'sender always uses current epoch');

  // Drive enough rekeys to push epoch 1 out of the application's retention map.
  // This tests protocol state only; JavaScript cannot prove physical key erasure
  // by the browser/OS or make a general post-compromise security guarantee.
  const stale = await a.encrypt('will be undecryptable old-epoch'); // epoch 1 ciphertext
  for (let i = 0; i < 3; i++) {
    const o = await a.beginRekey();
    const ans = await b.acceptRekey(o.publicKey, o.epoch);
    await a.completeRekey(ans.publicKey, ans.epoch);
  }
  ok(a.sendEpoch === 4, 'advanced to epoch 4 after 3 more rekeys');
  let dropped = false;
  try { await b.decrypt(stale.ciphertext, stale.iv, 1); } catch { dropped = true; }
  ok(dropped, 'epoch-1 key is unavailable through the app after its retention window');
}

async function commitmentRejection() {
  console.log('commitment binding');
  const a = new CryptoLayer(), b = new CryptoLayer();
  const outA = [], outB = [];
  let errB = null;
  const hsA = new Handshake(a, m => outA.push(m), { onEstablished: () => {}, onError: () => {} });
  const hsB = new Handshake(b, m => outB.push(m), { onEstablished: () => {}, onError: e => errB = e });
  await hsA.start();
  await hsB.start();
  // Feed B a forged commit, then a reveal whose keys do not match the commit.
  outB.length = 0; // discard B's outgoing for this targeted test
  await hsB.handle(outA.shift());          // legit commit from A → B reveals
  const forgedReveal = {
    type: 'kex-reveal',
    v: PROTOCOL_VERSION,
    publicKey: bufToB64Fake(65),
    kemPublicKey: bufToB64Fake(1184),
    identityKey: toB64(new Uint8Array(65)), // ephemeral-only slot
    nonce: bufToB64Fake(16),
  };
  await hsB.handle(forgedReveal);
  ok(errB === 'commitment mismatch — possible MitM', 'reveal not matching commitment is rejected as MitM');
}

async function kemCtTampering() {
  console.log('KEM ciphertext tampering');
  const a = new CryptoLayer(), b = new CryptoLayer();
  const outA = [], outB = [];
  let sasA = null, sasB = null, errA = null, errB = null;
  const hsA = new Handshake(a, m => outA.push(m), { onEstablished: s => sasA = s, onError: e => errA = e });
  const hsB = new Handshake(b, m => outB.push(m), { onEstablished: s => sasB = s, onError: e => errB = e });
  await hsA.start();
  await hsB.start();
  // Flip one bit of the KEM ciphertext in flight. ML-KEM's implicit rejection
  // yields a silently different secret — the confirmation step must catch it.
  await pump(outA, outB, hsA, hsB, (m) => {
    if (m.type !== 'kex-encaps') return m;
    const ct = new Uint8Array(Buffer.from(m.ct, 'base64'));
    ct[7] ^= 0x01;
    return { ...m, ct: Buffer.from(ct).toString('base64') };
  });
  ok(!sasA && !sasB, 'no SAS is shown on a tampered KEM ciphertext');
  ok([errA, errB].includes('key confirmation failed — possible MitM'),
     'tampered KEM ciphertext is rejected at key confirmation');
}

async function malformedNonceRejection() {
  console.log('strict handshake field lengths');
  const victim = new CryptoLayer();
  const outgoing = [];
  let error = null;
  const hs = new Handshake(victim, (m) => outgoing.push(m), {
    onEstablished: () => {},
    onError: (reason) => { error = reason; },
  });
  await hs.start();

  const ecdh = new Uint8Array(65); ecdh[0] = 4;
  const kem = new Uint8Array(1184);
  const identity = new Uint8Array(65);
  const nonce = new Uint8Array(15);
  const commitInput = concatForTest(
    new TextEncoder().encode('deaddrop/v6/commit\0'), ecdh, kem, identity, nonce,
  );
  const commit = new Uint8Array(await crypto.subtle.digest('SHA-256', commitInput));
  await hs.handle({ type: 'kex-commit', v: PROTOCOL_VERSION, commit: toB64(commit) });
  await hs.handle({
    type: 'kex-reveal',
    v: PROTOCOL_VERSION,
    publicKey: toB64(ecdh),
    kemPublicKey: toB64(kem),
    identityKey: toB64(identity),
    nonce: toB64(nonce),
  });
  ok(error === 'invalid nonce length', 'non-canonical commitment nonce is rejected');
}

async function authenticatedRekeyTransport(a, b) {
  console.log('authenticated rekey transport');
  const wireA = [], wireB = [];
  const receivedA = [], receivedB = [];
  const noop = () => {};
  const pa = new PeerConnection({ send: noop }, a, (m) => receivedA.push(m), noop);
  const pb = new PeerConnection({ send: noop }, b, (m) => receivedB.push(m), noop);
  pa.dc = { readyState: 'open', send: (raw) => wireA.push(JSON.parse(raw)) };
  pb.dc = { readyState: 'open', send: (raw) => wireB.push(JSON.parse(raw)) };

  await pa._doRekey();
  const outerOffer = wireA.shift();
  ok(outerOffer?.type === 'enc' && outerOffer.v === PROTOCOL_VERSION
     && !('publicKey' in outerOffer),
     'rekey offer exposes only a protocol-v4 sealed envelope');
  const offer = await b.open(outerOffer.c, outerOffer.iv, outerOffer.e);
  ok(offer?.type === 'rekey-offer', 'peer authenticates rekey offer under old epoch');

  await pb._onRekeyOffer(offer);
  const outerAnswer = wireB.shift();
  ok(outerAnswer?.type === 'enc' && outerAnswer.e === offer.epoch - 1,
     'rekey answer is sealed under the old epoch');
  const answer = await a.open(outerAnswer.c, outerAnswer.iv, outerAnswer.e);
  await pa._onRekeyAnswer(answer);
  ok(a.sendEpoch === b.sendEpoch, 'authenticated rekey advances both peers together');

  const post = await b.encrypt('authenticated ratchet complete');
  ok(await a.decrypt(post.ciphertext, post.iv, post.epoch) === 'authenticated ratchet complete',
     'traffic works after authenticated rekey');

  let preVerificationBlocked = false;
  try { pa.send({ type: 'chat', text: 'too early' }); } catch { preVerificationBlocked = true; }
  ok(preVerificationBlocked, 'application traffic is blocked before SAS verification');

  await pa.markVerified();
  const readyFromA = wireA.shift();
  await pb._handleInner(await b.open(readyFromA.c, readyFromA.iv, readyFromA.e));
  ok(!pa.userVerified && !pb.userVerified,
     'one-sided verification does not unlock either application');
  await pb.markVerified();
  const readyFromB = wireB.shift();
  await pa._handleInner(await a.open(readyFromB.c, readyFromB.iv, readyFromB.e));
  ok(pa.userVerified && pb.userVerified, 'both SAS confirmations unlock the session');

  await pa.send({ type: 'chat', text: 'after mutual verification' });
  const appEnvelope = wireA.shift();
  await pb._handleInner(await b.open(appEnvelope.c, appEnvelope.iv, appEnvelope.e));
  ok(receivedB.at(-1)?.text === 'after mutual verification',
     'verified application traffic reaches the peer');

  let mediaBlocked = false;
  try { pa._requireVerifiedMedia(); } catch { mediaBlocked = true; }
  ok(mediaBlocked, 'media remains blocked until its DTLS fingerprint is bound');
  pa._clearRekey();
  pb._clearRekey();
}

function concatForTest(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

function toB64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function bufToB64Fake(len = 65) {
  // A syntactically valid but wrong public key / nonce.
  const u8 = new Uint8Array(len);
  u8[0] = 4; // uncompressed point prefix, but bogus coordinates
  let bin = '';
  for (const x of u8) bin += String.fromCharCode(x);
  return btoa(bin);
}


/**
 * Opt-in identity: the key is bound into the transcript, so the safety code
 * authenticates it, and possession must be proved before it can ever be pinned.
 */
async function identityBinding() {
  console.log('opt-in identity binding');

  const mint = async () => {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'],
    );
    return {
      privateKey: pair.privateKey,
      publicKeyRaw: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)),
    };
  };

  const run = async (idA, idB) => {
    const a = new CryptoLayer(), b = new CryptoLayer();
    const outA = [], outB = [];
    let sasA = null, sasB = null, err = null;
    const hsA = new Handshake(a, (m) => outA.push(m), {
      identityPub: idA?.publicKeyRaw ?? null,
      onEstablished: (s) => { sasA = s; }, onError: (e) => { err = e; },
    });
    const hsB = new Handshake(b, (m) => outB.push(m), {
      identityPub: idB?.publicKeyRaw ?? null,
      onEstablished: (s) => { sasB = s; }, onError: (e) => { err = e; },
    });
    await hsA.start();
    await hsB.start();
    await pump(outA, outB, hsA, hsB);
    return { a, b, hsA, hsB, sasA, sasB, err };
  };

  // Nobody opted in: the slot is present but empty, and nothing is pinnable.
  const plain = await run(null, null);
  ok(plain.err === null && plain.sasA && plain.sasA === plain.sasB,
    'an ephemeral-only session still completes');
  ok(plain.hsA.peerIdentityPub === null && plain.hsB.peerIdentityPub === null,
    'no identity is exposed when neither side opted in');

  // Both opted in: each side sees the other's key and the SAS still agrees.
  const idA = await mint(), idB = await mint();
  const saved = await run(idA, idB);
  ok(saved.err === null && saved.sasA === saved.sasB,
    'a session with identities completes and both derive the same SAS');
  ok(saved.hsB.peerIdentityPub
     && saved.hsB.peerIdentityPub.every((x, i) => x === idA.publicKeyRaw[i]),
    "each side receives the other's identity key");

  // The identity is inside the transcript, so swapping it changes the code both
  // users compare. That is what makes an out-of-band check authenticate it.
  const other = await run(idA, await mint());
  ok(other.sasA !== saved.sasA,
    'substituting an identity changes the safety code');

  // Possession must be proved: holding someone's public key is not enough.
  const sig = await signTranscript(idA.privateKey, saved.a.transcriptHash);
  ok(await verifyTranscript(idA.publicKeyRaw, saved.a.transcriptHash, sig),
    'a genuine identity proof verifies');
  ok(!await verifyTranscript(idB.publicKeyRaw, saved.a.transcriptHash, sig),
    'a proof does not verify against a different identity');

  // A signature lifted from another session must not be reusable here — this is
  // what stops an attacker replaying a saved contact's key to match a pin.
  const elsewhere = await signTranscript(idA.privateKey, other.a.transcriptHash);
  ok(!await verifyTranscript(idA.publicKeyRaw, saved.a.transcriptHash, elsewhere),
    'a proof from another session is rejected');
}

/**
 * The safety code may only depend on what both sides committed to before either
 * revealed. The KEM ciphertext is picked afterwards by the encapsulator; if it
 * fed the code, a man in the middle could re-encapsulate until the six emoji on
 * both of its sessions matched — 2^36 tries, which is hardware, not luck.
 */
async function sasIsGrindProof() {
  console.log('safety code is fixed by the commitments');
  const a = new CryptoLayer(), b = new CryptoLayer();
  const outA = [], outB = [];
  const reveals = new Map();
  let ct = null;
  const hsA = new Handshake(a, (m) => outA.push(m), { onEstablished: () => {}, onError: () => {} });
  const hsB = new Handshake(b, (m) => outB.push(m), { onEstablished: () => {}, onError: () => {} });
  await hsA.start();
  await hsB.start();
  const record = (m) => ({
    ecdh: new Uint8Array(Buffer.from(m.publicKey, 'base64')),
    kem: new Uint8Array(Buffer.from(m.kemPublicKey, 'base64')),
    identity: new Uint8Array(Buffer.from(m.identityKey, 'base64')),
    nonce: new Uint8Array(Buffer.from(m.nonce, 'base64')),
  });
  for (let guard = 0; guard < 50 && (outA.length || outB.length); guard++) {
    while (outA.length) {
      const m = outA.shift();
      if (m.type === 'kex-reveal') reveals.set('a', record(m));
      if (m.type === 'kex-encaps') ct = m.ct;
      await hsB.handle(m);
    }
    while (outB.length) {
      const m = outB.shift();
      if (m.type === 'kex-reveal') reveals.set('b', record(m));
      if (m.type === 'kex-encaps') ct = m.ct;
      await hsA.handle(m);
    }
  }
  const ra = reveals.get('a'), rb = reveals.get('b');
  const aEncaps = hsA._isEncapsulator;
  const expected = new Uint8Array(await crypto.subtle.digest(
    'SHA-256', sasTranscript(aEncaps ? ra : rb, aEncaps ? rb : ra),
  )).slice(0, 16);
  ok(ct !== null && a.computeSASToken() === Buffer.from(expected).toString('hex'),
    'the safety code is a hash of the committed reveals alone — the KEM ciphertext cannot steer it');
}

/**
 * Every envelope is authentic on its own, so AEAD cannot notice one going
 * missing. Whoever terminates DTLS could silently delete a message, or swap two;
 * the sealed stream position has to make that loud.
 */
/**
 * What the other side learns from an envelope beyond the message: nothing
 * about this device's clock. A millisecond timestamp in every envelope let a
 * peer measure clock skew and recognise the same device across rooms, which
 * unlinkable sessions are supposed to prevent.
 */
async function noSenderClock(a, b) {
  console.log('no sender clock on the wire');
  const sealed = await a.seal({ type: 'chat', text: 'hi' }, a.sendEpoch, 7);
  const sealedBody = JSON.parse(new TextDecoder().decode(
    await b._decryptBytes(sealed.ciphertext, sealed.iv, sealed.epoch, 'sealed')));
  ok(JSON.stringify(Object.keys(sealedBody).sort()) === '["msg","pad","seq"]',
    `a sealed envelope carries only the message, its position and padding (${Object.keys(sealedBody).join(', ')})`);
  const text = await a.encrypt('hello');
  const textBody = JSON.parse(new TextDecoder().decode(
    await b._decryptBytes(text.ciphertext, text.iv, text.epoch, 'text')));
  ok(JSON.stringify(Object.keys(textBody)) === '["text"]',
    `a text body carries only the text (${Object.keys(textBody).join(', ')})`);
}

async function sealedStreamOrder() {
  console.log('sealed stream ordering');
  const setup = async () => {
    const a = new CryptoLayer(), b = new CryptoLayer();
    const outA = [], outB = [];
    const hsA = new Handshake(a, (m) => outA.push(m), { onEstablished: () => {}, onError: () => {} });
    const hsB = new Handshake(b, (m) => outB.push(m), { onEstablished: () => {}, onError: () => {} });
    await hsA.start();
    await hsB.start();
    await pump(outA, outB, hsA, hsB);
    const wire = [];
    const states = [];
    const received = [];
    const noop = () => {};
    const pa = new PeerConnection({ send: noop }, a, noop, noop);
    const pb = new PeerConnection({ send: noop }, b, (m) => received.push(m), (s, r) => states.push([s, r]));
    pa.dc = { readyState: 'open', send: (raw) => wire.push(JSON.parse(raw)) };
    pa.userVerified = true;
    pb.userVerified = true;
    for (const text of ['one', 'two', 'three']) await pa.send({ type: 'chat', text });
    return { pa, pb, wire, states, received };
  };

  const honest = await setup();
  for (const m of honest.wire) await honest.pb._openInOrder(m);
  ok(honest.received.map((m) => m.text).join() === 'one,two,three' && honest.states.length === 0,
    'an intact stream is delivered in order');

  const dropped = await setup();
  await dropped.pb._openInOrder(dropped.wire[0]);
  await dropped.pb._openInOrder(dropped.wire[2]);
  ok(dropped.states.some(([s]) => s === 'insecure') && dropped.received.length === 1,
    'a silently removed message ends the session instead of going unnoticed');

  const swapped = await setup();
  await swapped.pb._openInOrder(swapped.wire[1]);
  ok(swapped.states.some(([s]) => s === 'insecure') && swapped.received.length === 0,
    'reordered messages end the session');
  for (const p of [honest, dropped, swapped]) { p.pa._clearRekey(); p.pb._clearRekey(); }
}

(async () => {
  try {
    const { a, b } = await honestHandshake();
    await messaging(a, b);
    await sealing(a, b);
    await noSenderClock(a, b);
    await binary(a, b);
    await rekeying(a, b);
    await authenticatedRekeyTransport(a, b);
    await commitmentRejection();
    await kemCtTampering();
    await malformedNonceRejection();
    await identityBinding();
    await sasIsGrindProof();
    await sealedStreamOrder();
  } catch (e) {
    console.error('FATAL', e);
    failures++;
  }
  console.log(failures === 0 ? '\nALL PASS ✅' : `\n${failures} FAILURE(S) ❌`);
  process.exit(failures === 0 ? 0 : 1);
})();
