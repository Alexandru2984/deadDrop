/**
 * Dead Drop — what this browser must be able to do.
 *
 * Everything protecting a conversation runs in the browser, so a missing
 * primitive is not a cosmetic problem: it is the difference between an
 * encrypted session and a broken one. Until now the app assumed every
 * capability it uses and simply failed wherever the assumption did not hold —
 * on a browser without WebCrypto that means a page that looks alive, takes a
 * password, and cannot protect anything.
 *
 * So the requirements are checked before the app starts, and a browser that
 * cannot meet them is told plainly rather than handed a form.
 *
 * The probes actually run the algorithms. Feature detection by `typeof` finds
 * the names, and the names have been present on engines where the operation
 * throws — the useful question is whether a key can be generated, not whether
 * the method exists. Iteration counts here are deliberately trivial: this asks
 * whether an algorithm is implemented, not how fast it is.
 */

/** Required: without any of these there is no secure session to offer. */
const REQUIRED = [
  {
    id: 'secure-context',
    label: 'a secure origin (HTTPS, .onion or localhost)',
    probe: () => (globalThis.isSecureContext === true ? true : 'this page was not loaded over HTTPS'),
  },
  {
    id: 'webcrypto',
    label: 'the Web Crypto API',
    probe: () => (globalThis.crypto?.subtle ? true : 'crypto.subtle is unavailable'),
  },
  {
    id: 'ecdh',
    label: 'ECDH on P-256 (handshake key agreement)',
    probe: async () => {
      const pair = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
      await crypto.subtle.deriveBits(
        { name: 'ECDH', public: pair.publicKey }, pair.privateKey, 256);
      return true;
    },
  },
  {
    id: 'ecdsa',
    label: 'ECDSA on P-256 (identity signatures)',
    probe: async () => {
      const pair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new Uint8Array(8));
      return true;
    },
  },
  {
    id: 'aes-gcm',
    label: 'AES-256-GCM (message encryption)',
    probe: async () => {
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: new Uint8Array(12) }, key, new Uint8Array(4));
      return true;
    },
  },
  {
    id: 'hkdf',
    label: 'HKDF (key derivation)',
    probe: async () => {
      const key = await crypto.subtle.importKey('raw', new Uint8Array(32), 'HKDF', false, ['deriveBits']);
      await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new Uint8Array(0) }, key, 256);
      return true;
    },
  },
  {
    id: 'pbkdf2',
    label: 'PBKDF2 (password stretching)',
    probe: async () => {
      const key = await crypto.subtle.importKey('raw', new Uint8Array(8), 'PBKDF2', false, ['deriveBits']);
      await crypto.subtle.deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(8), iterations: 1 }, key, 256);
      return true;
    },
  },
  {
    id: 'webrtc',
    label: 'WebRTC data channels (the peer-to-peer transport)',
    probe: () => {
      if (typeof RTCPeerConnection !== 'function') return 'RTCPeerConnection is unavailable';
      const pc = new RTCPeerConnection();
      try {
        if (typeof pc.createDataChannel !== 'function') return 'data channels are unsupported';
        pc.createDataChannel('probe');
        return true;
      } finally {
        pc.close();
      }
    },
  },
  {
    id: 'websocket',
    label: 'WebSocket (signaling)',
    probe: () => (typeof WebSocket === 'function' ? true : 'WebSocket is unavailable'),
  },
];

/**
 * Optional: the session is still fully protected without these, so refusing to
 * run would cost the user security rather than buy it. Reported, not enforced.
 */
const OPTIONAL = [
  {
    id: 'indexeddb',
    label: 'saved contacts',
    why: 'this browser has no usable IndexedDB, so contacts cannot be remembered between sessions',
    probe: () => typeof indexedDB === 'object' && indexedDB !== null,
  },
  {
    id: 'media',
    label: 'audio and video calls',
    why: 'this browser exposes no camera or microphone API',
    probe: () => typeof navigator.mediaDevices?.getUserMedia === 'function',
  },
  {
    id: 'trusted-types',
    label: 'Trusted Types hardening',
    why: 'this browser does not enforce Trusted Types, so one class of scripting bug is caught by review alone',
    probe: () => typeof globalThis.trustedTypes === 'object',
  },
];

async function run(check) {
  try {
    const result = await check.probe();
    return result === true ? null : (typeof result === 'string' ? result : 'unsupported');
  } catch (err) {
    return err?.message ? String(err.message) : 'threw';
  }
}

/**
 * @returns {Promise<{ok: boolean, missing: Array, degraded: Array}>}
 *   `missing` is fatal; `degraded` is worth telling the user about and no more.
 */
export async function checkSupport() {
  // Each probe stands alone, so they run together: the first page waits for
  // the slowest, not for the sum.
  const [required, optional] = await Promise.all([
    Promise.all(REQUIRED.map(run)),
    Promise.all(OPTIONAL.map(run)),
  ]);
  const missing = REQUIRED
    .map((check, i) => required[i] && { id: check.id, label: check.label, reason: required[i] })
    .filter(Boolean);
  const degraded = OPTIONAL
    .filter((check, i) => optional[i])
    .map((check) => ({ id: check.id, label: check.label, why: check.why }));
  return { ok: missing.length === 0, missing, degraded };
}

export async function probeSignaling(signal, validID) {
  if (signal.aborted) return false;
  const url = new URL('/ws', location.origin);
  url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const socket = new WebSocket(url);
  let stop;
  try {
    return await new Promise((resolve) => {
      stop = () => resolve(false);
      signal.addEventListener('abort', stop, { once: true });
      socket.onerror = stop;
      socket.onclose = stop;
      socket.onmessage = ({ data }) => {
        if (typeof data !== 'string' || data.length > 1024) { stop(); return; }
        try {
          const message = JSON.parse(data);
          resolve(message?.type === 'welcome' && validID(message.peerId));
        } catch { stop(); }
      };
    });
  } finally {
    signal.removeEventListener('abort', stop);
    socket.close();
  }
}

export async function probeRelay(signal, iceServers) {
  if (signal.aborted) return false;
  const pc = new RTCPeerConnection({ iceServers, iceTransportPolicy: 'relay' });
  let stop;
  try {
    return await new Promise((resolve) => {
      stop = () => resolve(false);
      signal.addEventListener('abort', stop, { once: true });
      pc.onicecandidate = ({ candidate }) => {
        if (!candidate) stop();
        else if (candidate.type === 'relay' || /\btyp relay\b/.test(candidate.candidate)) resolve(true);
      };
      pc.createDataChannel('relay-check');
      pc.createOffer().then((offer) => pc.setLocalDescription(offer)).catch(stop);
    });
  } finally {
    signal.removeEventListener('abort', stop);
    pc.close();
  }
}
