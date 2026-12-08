/**
 * Dead Drop — P2P Connection Layer
 *
 * Manages a single WebRTC peer connection with a data channel.
 * The signaling object must expose a `send(msg)` method.
 * Key exchange happens over the data channel (not the signaling API), so the
 * intended protocol does not transmit application encryption keys to the server.
 */

import { bufToB64, b64ToBuf } from './util.js';
import { Handshake } from './handshake.js';
import { PROTOCOL_VERSION } from './crypto.js';
import { signTranscript, verifyTranscript, fingerprint } from './identity.js';

export const MAX_DATA_CHANNEL_MESSAGE = 256 * 1024;
const REKEY_INTERVAL_MS = 10 * 60 * 1000; // periodic DH key evolution
const REKEY_TIMEOUT_MS = 30 * 1000;
const HANDSHAKE_TIMEOUT_MS = 30 * 1000;   // fail an unfinished handshake instead of hanging forever
// The exchange is four messages; holding a couple covers the open-event race
// without letting a peer make us buffer on its behalf.
const MAX_EARLY_KEX = 4;
// What a peer may send in ten seconds before the connection is ended as
// abusive. A file sender paces itself well below this (filetransfer.js), so an
// honest transfer never comes near it, however fast the link.
export const TRAFFIC_WINDOW_MS = 10 * 1000;
export const MAX_MESSAGES_PER_WINDOW = 3000;
export const MAX_BYTES_PER_WINDOW = 256 * 1024 * 1024;

export class PeerConnection {
  /**
   * @param {Object}      signaling    – { send(msg) }
   * @param {CryptoLayer} cryptoLayer  – shared crypto instance
   * @param {Function}    onMessage    – called with each decrypted peer message
   * @param {Function}    onStateChange – called with 'connected' | 'interrupted' | 'encrypted' | 'disconnected'
   */
  constructor(signaling, cryptoLayer, onMessage, onStateChange, iceConfig = {}, identity = null) {
    this.signaling = signaling;
    this.crypto = cryptoLayer;
    this.onMessage = onMessage;
    this.onStateChange = onStateChange;
    this.iceServers = Array.isArray(iceConfig.iceServers) ? iceConfig.iceServers : [];
    // relayOnly exposes TURN relay candidates to the peer instead of endpoint
    // addresses. The TURN/VPS operator still sees both endpoints and timing.
    this.relayOnly = !!iceConfig.relayOnly;
    this.pc = null;
    this.dc = null;            // data channel
    // How long an established path may sit in ICE "disconnected" before the
    // session is given up. A network change passes through that state and
    // usually recovers within seconds. A call may have authenticated ICE
    // recovery available over signaling even after ICE reports "failed".
    this.iceGraceMs = 10000;
    this._iceGraceTimer = null;
    this.remotePeerId = null;
    this.connected = false;
    this.localVerified = false;
    this.remoteVerified = false;
    this.userVerified = false; // true only after both users confirm SAS/QR
    this.onRemoteTrack = null; // callback for incoming remote media
    this.localStream = null;
    this.isInitiator = false;  // the data-channel creator drives rekeys
    this.handshake = null;
    this._rekeyTimer = null;
    this._rekeyTimeout = null;
    this._sendQ = Promise.resolve(); // keeps sealed sends in order
    this._recvQ = Promise.resolve(); // keeps opened messages in order
    // Position of each sealed envelope in its direction's stream. The channel is
    // reliable and ordered, so a gap or a repeat is never the network: it is
    // whoever terminates DTLS removing or shuffling messages. AEAD alone cannot
    // see that — every surviving envelope is still authentic.
    this._sendSeq = 0;
    this._recvSeq = 0;
    // Media path authenticity: call audio/video is protected by DTLS-SRTP, whose
    // certificate is authenticated only by the fingerprint in the SDP — which is
    // relayed by the (untrusted) signaling server. We bind that fingerprint to
    // the encrypted session, then separately require both users to compare and
    // confirm the SAS before any call or application traffic is allowed.
    this.mediaVerified = false;
    // The exact certificate the peer attested. Every later renegotiation has to
    // still be that certificate, or the media path is no longer the one bound.
    this.boundFingerprints = null;
    // Opt-in saved contacts. `identity` is this browser's long-term keypair when
    // the user enabled the feature; peerIdentityFp is set only once the peer has
    // proved possession of the key it presented.
    this.identity = identity;
    this.peerIdentityFp = null;
    this._fpTimer = null;
    this._handshakeTimer = null;
    this._closed = false;
    this._trafficWindowAt = Date.now();
    this._trafficMessages = 0;
    this._trafficBytes = 0;
  }

  /* ── Initiator (caller) ── */

  async createOffer(remotePeerId) {
    if (this.pc || this._closed) throw new Error('Peer connection already initialized');
    this.remotePeerId = remotePeerId;
    this.isInitiator = true;
    this.pc = this._newRTCPeerConnection();

    // The initiator creates the data channel before the offer
    this.dc = this.pc.createDataChannel('deaddrop', { ordered: true });
    this._wireDataChannel(this.dc);

    const offer = await this.pc.createOffer();
    await this.pc.setLocalDescription(offer);

    this.signaling.send({
      type: 'offer',
      to: remotePeerId,
      payload: JSON.stringify(offer),
    });
  }

  /* ── Callee ── */

  async handleOffer(from, offer) {
    if (this.pc || this._closed) throw new Error('Duplicate or late WebRTC offer');
    this.remotePeerId = from;
    this.isInitiator = false;
    this.pc = this._newRTCPeerConnection();

    // The callee waits for the data channel from the initiator
    this.pc.ondatachannel = (e) => {
      this.dc = e.channel;
      this._wireDataChannel(this.dc);
    };

    await this.pc.setRemoteDescription(new RTCSessionDescription(offer));
    const answer = await this.pc.createAnswer();
    await this.pc.setLocalDescription(answer);

    this.signaling.send({
      type: 'answer',
      to: from,
      payload: JSON.stringify(answer),
    });
  }

  async handleAnswer(answer) {
    // The WebSocket may answer our first offer only. All later offers are
    // answered by the verified peer over an authenticated channel.
    if (this.isInitiator && this.pc && !this.pc.remoteDescription) {
      await this.pc.setRemoteDescription(new RTCSessionDescription(answer));
    }
  }

  async handleIceCandidate(candidate) {
    if (this.pc && !this._authenticatedIce) {
      await this.pc.addIceCandidate(new RTCIceCandidate(candidate));
    }
  }

  /**
   * Send an app-level JS object over the data channel. EVERY message is sealed
   * into an encrypted, replay-protected, length-padded envelope — typing
   * notices, read receipts, deletes and call signaling included. Padding hides
   * exact length within a bucket, but not timing, counts, or bucket changes.
   * Sends are queued to preserve ordering across async encryption.
   */
  send(obj) {
    if (!this.dc || this.dc.readyState !== 'open') {
      throw new Error('Data channel not open');
    }
    if (!this.userVerified) {
      throw new Error('Peer identity has not been verified');
    }
    return this._queueSealed(obj);
  }

  /** Unlock app traffic only after the user confirms the out-of-band SAS. */
  markVerified() {
    if (!this.crypto.established) throw new Error('Encryption is not established');
    this.localVerified = true;
    const sent = this._queueSealed({ type: 'verify-ready', v: PROTOCOL_VERSION });
    this._updateVerificationState();
    return sent;
  }

  /** A mismatching QR/SAS is a terminal authentication failure. */
  rejectVerification(reason = 'safety code mismatch') {
    this.userVerified = false;
    this.localVerified = false;
    this.remoteVerified = false;
    this._terminateInsecure(reason);
  }

  /* ── Media (audio / video calls) ── */

  /**
   * Add local media and create a renegotiation offer.
   * Called by the call initiator after the remote peer accepts.
   */
  async startMedia(stream) {
    this._requireVerifiedMedia();
    this.localStream = stream;
    this._videoSender = null;
    for (const track of stream.getTracks()) {
      const sender = this.pc.addTrack(track, stream);
      if (track.kind === 'video') this._videoSender = sender;
    }
    // A picture channel even when no camera is sent. A screen can then be
    // shown later by putting a track on it, with nothing negotiated again
    // mid-call — the one thing the call state machine never allows. With no
    // track on it, it sends nothing.
    if (!this._videoSender) {
      this._videoSender = this.pc.addTransceiver('video', {
        direction: 'sendrecv', streams: [stream],
      }).sender;
    }
    const offer = await this.pc.createOffer();
    await this.pc.setLocalDescription(offer);
    return this.pc.localDescription;
  }

  /**
   * Handle a renegotiation offer from the remote peer.
   * Adds local tracks (if provided) and returns an SDP answer.
   */
  async acceptMedia(offer, localStream) {
    this._requireVerifiedMedia();
    this._requireBoundCertificate(offer);
    await this.pc.setRemoteDescription(new RTCSessionDescription(offer));
    this._videoSender = null;
    if (localStream) {
      this.localStream = localStream;
      for (const track of localStream.getTracks()) {
        const sender = this.pc.addTrack(track, localStream);
        if (track.kind === 'video') this._videoSender = sender;
      }
    }
    if (!this._videoSender) {
      // Answering without a camera: open the offered picture channel in this
      // direction too, still empty, so this side can show a screen later.
      const offered = this.pc.getTransceivers().find((t) => t.receiver?.track?.kind === 'video'
        && t.direction !== 'stopped' && t.currentDirection === null && !t.sender.track);
      if (offered) {
        offered.direction = 'sendrecv';
        if (localStream) { try { offered.sender.setStreams?.(localStream); } catch { /* optional */ } }
        this._videoSender = offered.sender;
      }
    }
    const answer = await this.pc.createAnswer();
    await this.pc.setLocalDescription(answer);
    return this.pc.localDescription;
  }

  /** Handle the renegotiation answer. */
  async completeMedia(answer) {
    this._requireVerifiedMedia();
    this._requireBoundCertificate(answer);
    await this.pc.setRemoteDescription(new RTCSessionDescription(answer));
  }

  _checkIceRestart(description, previous, type) {
    if (description?.type !== type || typeof description.sdp !== 'string' || previous?.type !== type) {
      throw new Error('Invalid ICE restart description');
    }
    const parts = (sdp) => sdp.split(/\r?\n/);
    const credentials = (sdp) => parts(sdp).filter((line) => /^a=ice-(ufrag|pwd):/.test(line)).join('\n');
    const media = (sdp) => parts(sdp).flatMap((line) => {
      // The endpoint/port is ICE's to change, including the default to discard.
      // Rejected media (port zero), codecs, mids and directions must stay put.
      if (line.startsWith('m=')) return [line.replace(/^(m=\S+ )([1-9]\d*)(?= )/, '$1active')];
      return /^(a=mid:|a=group:BUNDLE |a=rtpmap:|a=(sendrecv|sendonly|recvonly|inactive)$)/.test(line) ? [line] : [];
    }).join('\n');
    if (!credentials(description.sdp) || credentials(description.sdp) === credentials(previous.sdp)
      || media(description.sdp) !== media(previous.sdp)) {
      throw new Error('ICE restart must change credentials and preserve the media');
    }
  }

  async startIceRestart(offer, iceServers, current) {
    this._requireVerifiedMedia();
    const pc = this.pc;
    if (!current() || pc?.signalingState !== 'stable') throw new Error('ICE restart requires a stable call');
    if (offer) {
      this._checkIceRestart(offer, pc.currentRemoteDescription, 'offer');
      this._requireBoundCertificate(offer);
    }
    this._authenticatedIce = true;
    pc.setConfiguration({ ...pc.getConfiguration(), iceServers });
    if (offer) await pc.setRemoteDescription(offer);
    const description = offer ? await pc.createAnswer() : await pc.createOffer({ iceRestart: true });
    this._checkIceRestart(description, pc.currentLocalDescription, offer ? 'answer' : 'offer');
    if (!current()) throw new Error('Call ended during ICE restart');
    await pc.setLocalDescription(description);
    // Put candidates inside the authenticated SDP. If gathering takes longer,
    // use the candidates already available within the call recovery window.
    if (pc.iceGatheringState !== 'complete') {
      await new Promise((resolve) => {
        const done = () => {
          clearTimeout(timer);
          pc.removeEventListener('icegatheringstatechange', check);
          resolve();
        };
        const check = () => { if (pc.iceGatheringState === 'complete') done(); };
        const timer = setTimeout(done, 4000);
        pc.addEventListener('icegatheringstatechange', check);
      });
    }
    if (!current()) throw new Error('Call ended during ICE gathering');
    return pc.localDescription.toJSON();
  }

  async finishIceRestart(answer) {
    this._requireVerifiedMedia();
    this._checkIceRestart(answer, this.pc.currentRemoteDescription, 'answer');
    this._requireBoundCertificate(answer);
    await this.pc.setRemoteDescription(answer);
  }

  /** Whether this call negotiated a picture channel in our direction. A peer
   *  on an older client offers none for a voice call. */
  canSendVideo() {
    const sender = this._videoSender;
    if (!sender || !this.pc) return false;
    const transceiver = this.pc.getTransceivers().find((t) => t.sender === sender);
    return !!transceiver && (transceiver.currentDirection === 'sendrecv'
      || transceiver.currentDirection === 'sendonly');
  }

  /** Send another picture in place of the current one — the other camera, a
   *  screen, or nothing (null) — without renegotiating: the far side sees the
   *  switch and nothing else. */
  async replaceVideoTrack(track) {
    if (!this.canSendVideo()) throw new Error('no picture channel in this call');
    await this._videoSender.replaceTrack(track);
  }

  /** Stop local media and retire the call's channels. */
  stopMedia() {
    if (this.localStream) {
      for (const track of this.localStream.getTracks()) track.stop();
      this.localStream = null;
    }
    this._videoSender = null;
    if (this.pc) {
      // Stopped, not merely emptied. Emptied channels stayed in every later
      // offer: each call added two, the offer grew by some seven kilobytes a
      // call, and the ninth video call in one conversation crossed the size a
      // peer accepts — it was dropped unanswered and the call never connected.
      // A stopped channel is rejected in the next offer and its slot reused
      // after that, so the offer stops growing.
      // This runs inside close(), and nothing here may keep the rest of the
      // teardown from happening: a connection without transceivers — an old
      // engine, a closed one — has nothing to retire.
      let transceivers = [];
      try { transceivers = this.pc.getTransceivers?.() ?? []; } catch (_) { /* closed */ }
      for (const transceiver of transceivers) {
        if (transceiver.direction === 'stopped') continue;
        try { transceiver.stop(); } catch (_) { /* already gone */ }
      }
    }
  }

  /**
   * Which way this connection's packets actually go, from the selected ICE
   * candidate pair: 'relay' when our side sends through TURN — the other
   * person then sees the relay's address, not ours — 'direct' when they see an
   * address of ours, or null before a pair is chosen. Read from the browser's
   * own statistics rather than inferred from settings, because a setting is a
   * request and this is what happened.
   */
  async routeKind() {
    if (!this.pc || this._closed) return null;
    const stats = await this.pc.getStats();
    let pair = null;
    stats.forEach((report) => {
      if (report.type === 'transport' && report.selectedCandidatePairId) {
        pair = stats.get(report.selectedCandidatePairId) || pair;
      }
    });
    if (!pair) {
      // Gecko marks the pair itself instead of naming it from the transport.
      stats.forEach((report) => {
        if (!pair && report.type === 'candidate-pair' && report.selected) pair = report;
      });
    }
    if (!pair) {
      stats.forEach((report) => {
        if (!pair && report.type === 'candidate-pair' && report.nominated
            && report.state === 'succeeded') pair = report;
      });
    }
    const local = pair && stats.get(pair.localCandidateId);
    if (!local || !local.candidateType) return null;
    return local.candidateType === 'relay' ? 'relay' : 'direct';
  }

  close(notify = true) {
    if (this._closed) return;
    this._closed = true;
    this._clearRekey();
    clearTimeout(this._fpTimer);
    clearTimeout(this._handshakeTimer);
    clearTimeout(this._iceGraceTimer);
    this.handshake = null;
    this.stopMedia();
    if (this.dc) this.dc.close();
    if (this.pc) this.pc.close();
    this.connected = false;
    this.localVerified = false;
    this.remoteVerified = false;
    this.userVerified = false;
    this.peerIdentityFp = null;
    if (notify) this.onStateChange('disconnected');
  }

  /* ── Private ── */

  _newRTCPeerConnection() {
    // ICE servers come from the bounded /api/turn response. The documented
    // deployment uses self-hosted coturn rather than a public STUN provider.
    const pc = new RTCPeerConnection({
      iceServers: this.iceServers,
      iceTransportPolicy: this.relayOnly ? 'relay' : 'all',
    });

    pc.onicecandidate = (e) => {
      if (e.candidate && !this._authenticatedIce) {
        this.signaling.send({
          type: 'ice-candidate',
          to: this.remotePeerId,
          payload: JSON.stringify(e.candidate),
        });
      }
    };

    // Incoming remote media tracks (audio/video calls)
    pc.ontrack = (e) => {
      if (this.onRemoteTrack) this.onRemoteTrack(e.track);
    };

    pc.onconnectionstatechange = () => {
      if (this._closed) return;
      const s = pc.connectionState;
      if (s === 'connected') {
        clearTimeout(this._iceGraceTimer);
        this._iceGraceTimer = null;
        this.connected = true;
        this.onStateChange('connected');
      } else if (this.connected && (s === 'disconnected' || (s === 'failed' && this.canRecoverIce?.()))) {
        // Interrupted, not over: give ICE its chance to recover before ending
        // a verified session that would need a new safety code to replace.
        if (this._iceGraceTimer !== null) return;
        this._iceGraceTimer = setTimeout(() => {
          if (this._closed || pc.connectionState === 'connected') return;
          this.connected = false;
          this.onStateChange('disconnected');
        }, this.canRecoverIce?.() ? 20000 : this.iceGraceMs);
        this.onStateChange('interrupted');
      } else if (s === 'disconnected' || s === 'failed' || s === 'closed') {
        clearTimeout(this._iceGraceTimer);
        this.connected = false;
        this.onStateChange('disconnected');
      }
    };

    return pc;
  }

  _wireDataChannel(ch) {
    // The peer's first key-exchange message can arrive before this side's open
    // handler has run. Browsers disagree about that ordering — Chromium happens
    // to deliver the open event first, Gecko delivers the peer's commit first —
    // and a dropped commit does not merely delay the exchange: our reveal then
    // reaches a peer that never saw the commit it is supposed to open, and the
    // whole session is torn down as malformed. So hold anything that arrives
    // early and replay it in order once we are ready for it.
    this._earlyKex = [];

    ch.onopen = async () => {
      // Authenticated key exchange (commit-reveal) over the data channel.
      const handshake = new Handshake(this.crypto, (m) => this._dcSend(m), {
        identityPub: this.identity?.publicKeyRaw ?? null,
        onEstablished: (sas) => this._onEstablished(sas),
        onError: (reason) => {
          console.warn('[peer] handshake failed:', reason);
          this._terminateInsecure(reason);
        },
      });
      // Don't let a peer (or relay) that opens the channel but stalls the key
      // exchange leave us stuck "exchanging keys" forever — fail it after a bound.
      this._handshakeTimer = setTimeout(() => {
        if (!this.crypto.established) {
          console.warn('[peer] handshake did not complete in time — closing');
          this._terminateInsecure('handshake timed out');
        }
      }, HANDSHAKE_TIMEOUT_MS);
      try {
        // Publish it only once our own commit is out, so nothing the peer sent
        // is processed against a half-initialised state machine.
        await handshake.start();
        this.handshake = handshake;
        const early = this._earlyKex || [];
        this._earlyKex = null;
        for (const msg of early) await handshake.handle(msg);
      } catch (err) {
        console.warn('[peer] handshake start failed:', err);
        this._terminateInsecure('handshake start failed');
      }
    };

    ch.onmessage = async (e) => {
      if (typeof e.data !== 'string' || e.data.length > MAX_DATA_CHANNEL_MESSAGE) {
        console.warn('[peer] Received invalid message size — ignoring');
        return;
      }
      if (!this._consumeTrafficBudget(e.data.length)) {
        this._terminateInsecure('peer traffic limit exceeded');
        return;
      }
      let msg;
      try {
        msg = JSON.parse(e.data);
      } catch {
        console.warn('[peer] Received malformed message — ignoring');
        return;
      }
      if (!msg || typeof msg.type !== 'string') return;

      // The commit/reveal exchange is the only post-open plaintext protocol.
      if (msg.type.startsWith('kex-')) {
        if (this.handshake) {
          try { await this.handshake.handle(msg); } catch (err) { console.warn('[peer] kex error', err); }
        } else if (this._earlyKex && this._earlyKex.length < MAX_EARLY_KEX) {
          // Bounded: the exchange is four messages, so anything beyond a couple
          // is a peer trying to make us buffer on its behalf.
          this._earlyKex.push(msg);
        }
        return;
      }

      // Rekeys and app traffic arrive only in sealed envelopes of this protocol.
      if (msg.type !== 'enc' || msg.v !== PROTOCOL_VERSION) {
        console.warn('[peer] dropping unsealed app message');
        return;
      }
      if (!this.crypto.established) {
        console.warn('[peer] dropping pre-handshake app message');
        return;
      }
      this._recvQ = this._recvQ
        .then(() => this._openInOrder(msg))
        .catch((err) => console.warn('[peer] failed to open sealed message', err));
      await this._recvQ;
    };

    ch.onclose = () => {
      if (!this._closed) this.close();
    };
  }

  async _openInOrder(msg) {
    if (this._closed) return;
    const envelope = await this.crypto.openEnvelope(msg.c, msg.iv, msg.e);
    if (envelope.seq !== this._recvSeq) {
      // Authentic, but not the next one. Something between us dropped, held
      // back or reordered traffic; nothing after this point can be trusted to
      // be the whole conversation.
      this._terminateInsecure('message stream tampered — a message was removed or reordered');
      return;
    }
    this._recvSeq++;
    await this._handleInner(envelope.msg);
  }

  _dcSend(obj) {
    if (this.dc && this.dc.readyState === 'open') this.dc.send(JSON.stringify(obj));
  }

  async _handleInner(inner) {
    if (!inner || typeof inner.type !== 'string') return;
    if (inner.type === 'rekey-offer') { await this._onRekeyOffer(inner); return; }
    if (inner.type === 'rekey-answer') { await this._onRekeyAnswer(inner); return; }
    if (inner.type === 'rekey-request' && inner.v === PROTOCOL_VERSION) {
      if (this.isInitiator && !this.crypto._pendingRekey) await this._doRekey();
      return;
    }
    if (inner.type === 'dtls-fp') { this._onPeerFingerprint(inner); return; }
    if (inner.type === 'identity-proof' && inner.v === PROTOCOL_VERSION) {
      await this._onIdentityProof(inner);
      return;
    }
    if (inner.type === 'verify-ready' && inner.v === PROTOCOL_VERSION) {
      this.remoteVerified = true;
      // Informational only: it tells this side the other person is waiting.
      // Nothing unlocks until this side confirms too.
      if (!this.localVerified) this.onStateChange('peer-confirmed');
      this._updateVerificationState();
      return;
    }
    if (!this.userVerified) {
      console.warn('[peer] dropping app traffic before identity verification');
      return;
    }
    await this.onMessage(inner);
  }

  _queueSealed(obj, epoch) {
    const operation = this._sendQ.then(() => this._sendSealedNow(obj, epoch));
    // Keep the queue usable after one failed operation while returning the real
    // failure to the caller that initiated it.
    this._sendQ = operation.catch((err) => {
      console.warn('[peer] sealed send failed', err);
    });
    return operation;
  }

  /** Resolves with the size of what went on the wire, which is what the
   *  other side counts against this connection's traffic limit. */
  async _sendSealedNow(obj, epoch = this.crypto.sendEpoch) {
    if (!this.dc || this.dc.readyState !== 'open') throw new Error('Data channel not open');
    const seq = this._sendSeq++;
    const { ciphertext, iv, epoch: usedEpoch } = await this.crypto.seal(obj, epoch, seq);
    if (!this.dc || this.dc.readyState !== 'open') throw new Error('Data channel closed');
    const wire = JSON.stringify({
      type: 'enc',
      v: PROTOCOL_VERSION,
      c: ciphertext,
      iv,
      e: usedEpoch,
    });
    this.dc.send(wire);
    return wire.length;
  }

  _onEstablished(sas) {
    clearTimeout(this._handshakeTimer);
    this.onStateChange('encrypted', sas);
    if (this.isInitiator) this._scheduleRekey();
    // Bind the DTLS/media path to this cryptographic session. Human SAS
    // comparison is still required before the application may trust the peer.
    // Send our real local fingerprint over the encrypted channel so the peer
    // can check it against the fingerprint signaling handed them. This binds
    // transport to the session; user verification is still a separate gate.
    this._verifyMediaPath();
    this._proveIdentity();
  }

  /**
   * Prove possession of the identity key presented in the handshake.
   *
   * Showing a public key is not evidence of holding it. Without this an attacker
   * could replay a saved contact's public key, match the pin, and be trusted
   * without the user ever comparing a safety code again. The signature covers
   * this session's transcript, so it cannot be lifted from another one.
   */
  _proveIdentity() {
    if (!this.identity || !this.crypto.transcriptHash) return;
    signTranscript(this.identity.privateKey, this.crypto.transcriptHash)
      .then((signature) => this._queueSealed({
        type: 'identity-proof',
        v: PROTOCOL_VERSION,
        sig: bufToB64(signature),
      }))
      .catch((err) => console.warn('[peer] identity proof failed', err));
  }

  async _onIdentityProof(msg) {
    const peerKey = this.handshake?.peerIdentityPub;
    if (!peerKey || this.peerIdentityFp) return;   // none offered, or already proved
    if (typeof msg.sig !== 'string' || !this.crypto.transcriptHash) return;
    let signature;
    try {
      signature = new Uint8Array(b64ToBuf(msg.sig));
    } catch {
      return;
    }
    const valid = await verifyTranscript(peerKey, this.crypto.transcriptHash, signature);
    if (!valid) {
      // A key was offered and the proof does not hold. That is not a benign
      // mismatch — abort rather than fall back to an unpinnable session.
      this._terminateInsecure('identity proof failed');
      return;
    }
    this.peerIdentityFp = await fingerprint(peerKey);
    this.onStateChange('identity-proved', this.peerIdentityFp);
  }

  /* ── Media-path (DTLS) authentication over the SAS-verified channel ── */

  _verifyMediaPath() {
    let mine;
    try {
      mine = extractFingerprints(this.pc?.localDescription?.sdp || '');
    } catch {
      mine = [];
    }
    if (mine.length === 0) return; // nothing to attest; calls stay disabled
    this._queueSealed({ type: 'dtls-fp', v: PROTOCOL_VERSION, fp: mine }).catch(() => {});
    // If the peer never confirms (old client, or a MitM dropping the message),
    // leave mediaVerified false — calls stay disabled.
    clearTimeout(this._fpTimer);
    this._fpTimer = setTimeout(() => {
      if (!this.mediaVerified) console.warn('[peer] media path unverified — calls disabled');
    }, 10000);
  }

  _onPeerFingerprint(msg) {
    clearTimeout(this._fpTimer);
    const theirs = Array.isArray(msg.fp)
      ? [...new Set(msg.fp.map((f) => String(f).toLowerCase()))]
      : [];
    let expected = [];
    try {
      expected = extractFingerprints(this.pc?.remoteDescription?.sdp || '');
    } catch { /* leave empty */ }
    if (expected.length === 0 || theirs.length === 0) {
      // Can't compare (unexpected) — don't tear down, but don't trust media either.
      console.warn('[peer] could not compare DTLS fingerprints — calls disabled');
      return;
    }
    if (fingerprintsMatch(expected, theirs)) {
      // The cert the peer actually holds matches what signaling delivered: no
      // DTLS man-in-the-middle. Media (calls) is now bound to the verified SAS.
      this.mediaVerified = true;
      this.boundFingerprints = theirs;
      this.onStateChange('media-verified');
    } else {
      // The peer's real DTLS cert differs from the SDP signaling relayed — a
      // man-in-the-middle is terminating the transport and could intercept a
      // call. Messages stayed confidential, but abort loudly.
      console.warn('[peer] DTLS fingerprint mismatch — media-path MITM');
      this._terminateInsecure('DTLS fingerprint mismatch — media path may be intercepted');
    }
  }

  /* ── Periodic DH key evolution — only the initiator drives the schedule ── */

  _scheduleRekey() {
    clearTimeout(this._rekeyTimer);
    this._rekeyTimer = setTimeout(() => this._doRekey(), REKEY_INTERVAL_MS);
  }

  _clearRekey() {
    if (this._rekeyTimer) { clearTimeout(this._rekeyTimer); this._rekeyTimer = null; }
    if (this._rekeyTimeout) { clearTimeout(this._rekeyTimeout); this._rekeyTimeout = null; }
  }

  /** Rotate session keys on demand. Either peer may ask; the initiator drives the ratchet. */
  async rekeyNow() {
    if (!this.crypto.established || !this.dc || this.dc.readyState !== 'open') return;
    if (this.isInitiator) {
      if (!this.crypto._pendingRekey) await this._doRekey();
    } else {
      await this._queueSealed({ type: 'rekey-request', v: PROTOCOL_VERSION });
    }
  }

  async _doRekey() {
    if (!this.crypto.established || !this.dc || this.dc.readyState !== 'open') return;
    const operation = this._sendQ.then(async () => {
      const oldEpoch = this.crypto.sendEpoch;
      const offer = await this.crypto.beginRekey();
      await this._sendSealedNow({
        type: 'rekey-offer',
        v: PROTOCOL_VERSION,
        epoch: offer.epoch,
        publicKey: offer.publicKey,
      }, oldEpoch);
      clearTimeout(this._rekeyTimeout);
      this._rekeyTimeout = setTimeout(() => {
        console.warn('[peer] authenticated rekey timed out');
        this._terminateInsecure('rekey timed out');
      }, REKEY_TIMEOUT_MS);
    });
    this._sendQ = operation.catch((err) => {
      console.warn('[peer] rekey offer failed', err);
      this._terminateInsecure('rekey failed');
    });
    await operation.catch(() => {});
  }

  _onRekeyOffer(msg) {
    if (!this.crypto.established
        || msg.v !== PROTOCOL_VERSION
        || typeof msg.publicKey !== 'string'
        || !Number.isSafeInteger(msg.epoch)) {
      return Promise.reject(new Error('Malformed authenticated rekey offer'));
    }
    const operation = this._sendQ.then(async () => {
      const oldEpoch = this.crypto.sendEpoch;
      const answer = await this.crypto.acceptRekey(msg.publicKey, msg.epoch);
      // The answer must be authenticated under the old epoch. The initiator has
      // not installed the new receiving keys until this answer verifies.
      await this._sendSealedNow({
        type: 'rekey-answer',
        v: PROTOCOL_VERSION,
        epoch: answer.epoch,
        publicKey: answer.publicKey,
      }, oldEpoch);
      this.onStateChange('rekeyed', answer.epoch);
    });
    this._sendQ = operation.catch((err) => {
      console.warn('[peer] rekey accept failed — tearing down to avoid key divergence', err);
      this._terminateInsecure('rekey failed');
    });
    return operation;
  }

  _onRekeyAnswer(msg) {
    if (msg.v !== PROTOCOL_VERSION
        || typeof msg.publicKey !== 'string'
        || !Number.isSafeInteger(msg.epoch)) {
      return Promise.reject(new Error('Malformed authenticated rekey answer'));
    }
    const operation = this._sendQ.then(async () => {
      await this.crypto.completeRekey(msg.publicKey, msg.epoch);
      clearTimeout(this._rekeyTimeout);
      this._rekeyTimeout = null;
      this._scheduleRekey(); // line up the next ratchet
      this.onStateChange('rekeyed', this.crypto.sendEpoch);
    });
    this._sendQ = operation.catch((err) => {
      console.warn('[peer] rekey complete failed — tearing down to avoid key divergence', err);
      this._terminateInsecure('rekey failed');
    });
    return operation;
  }

  _requireVerifiedMedia() {
    if (!this.userVerified || !this.mediaVerified) {
      throw new Error('Peer identity or media path is not verified');
    }
  }

  /**
   * A renegotiation must keep using the certificate that was attested.
   *
   * The fingerprint comparison happens once, when the session is established.
   * Every SDP after that arrives over the encrypted channel, so it cannot be
   * rewritten in flight — but it can carry a different certificate, and
   * accepting one would silently move the media to a DTLS session nobody ever
   * vouched for. Re-checking costs nothing and makes the binding an invariant
   * rather than a one-time check.
   */
  _requireBoundCertificate(description) {
    if (!this.boundFingerprints) throw new Error('Media path is not bound');
    let offered = [];
    try {
      offered = extractFingerprints(description?.sdp || '');
    } catch { /* leave empty — the check below rejects it */ }
    if (!fingerprintsMatch(this.boundFingerprints, offered)) {
      throw new Error('Renegotiated media uses a different certificate');
    }
  }

  _updateVerificationState() {
    if (this.userVerified || !this.localVerified || !this.remoteVerified) return;
    this.userVerified = true;
    this.onStateChange('verified-ready');
  }

  _consumeTrafficBudget(bytes) {
    const now = Date.now();
    if (now - this._trafficWindowAt >= TRAFFIC_WINDOW_MS) {
      this._trafficWindowAt = now;
      this._trafficMessages = 0;
      this._trafficBytes = 0;
    }
    this._trafficMessages++;
    this._trafficBytes += bytes;
    return this._trafficMessages <= MAX_MESSAGES_PER_WINDOW
      && this._trafficBytes <= MAX_BYTES_PER_WINDOW;
  }

  _terminateInsecure(reason) {
    if (this._closed) return;
    this.close(false);
    this.onStateChange('insecure', reason);
  }
}

/**
 * Pull the DTLS certificate fingerprint(s) out of an SDP blob. Every WebRTC SDP
 * carries `a=fingerprint:<alg> <hex:hex:…>` for the DTLS handshake that secures
 * both the data channel and any media. Returns a normalized, de-duplicated list.
 */
export function extractFingerprints(sdp) {
  const out = [];
  const lengths = new Map([['sha-256', 32], ['sha-384', 48], ['sha-512', 64]]);
  const re = /^a=fingerprint:(\S+)\s+(\S+)\s*$/gim;
  let m;
  while ((m = re.exec(sdp)) !== null) {
    const algorithm = m[1].toLowerCase();
    const octets = m[2].toLowerCase().split(':');
    if (octets.length !== lengths.get(algorithm)
        || !octets.every((octet) => /^[0-9a-f]{2}$/.test(octet))) continue;
    out.push(`${algorithm} ${octets.join(':')}`);
  }
  return [...new Set(out)];
}

/** Exact set comparison: an attacker cannot smuggle one genuine fingerprint
 * beside an attacker-controlled certificate and pass an overlap-only check. */
export function fingerprintsMatch(expected, asserted) {
  if (!Array.isArray(expected) || !Array.isArray(asserted)
      || expected.length === 0 || asserted.length === 0) return false;
  const a = [...new Set(expected.map((f) => String(f).toLowerCase()))].sort();
  const b = [...new Set(asserted.map((f) => String(f).toLowerCase()))].sort();
  return a.length === b.length && a.every((value, i) => value === b[i]);
}
