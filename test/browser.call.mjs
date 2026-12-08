/**
 * Call test: two browsers, one real audio/video call.
 *
 *   DD_URL=… DD_INVITE=… DD_INVITE2=… node test/browser.call.mjs
 *
 * Calls are the one flow nothing covered, and the one with the most ways to be
 * quietly wrong. Messages ride the data channel, which the handshake already
 * authenticates. Media does not: audio and video are protected by DTLS-SRTP,
 * whose certificate is authenticated only by the fingerprint in the SDP — and
 * the SDP is relayed by the signaling server, which the threat model treats as
 * hostile. So the client attests its real DTLS fingerprint over the already
 * encrypted channel and refuses to place a call until that matches.
 *
 * A call that "works" proves nothing about that. This test therefore checks the
 * binding itself: that the attested fingerprint is the one really in the SDP,
 * that the call button stays hidden until it is bound, and only then that media
 * actually flows in both directions.
 */

import { chooseDirectTransport, Peer, launchBrowser, waitFor, sleep } from './lib/browser.mjs';

const BASE = process.env.DD_URL || 'http://127.0.0.1:8100';
const INVITES = [process.env.DD_INVITE || '', process.env.DD_INVITE2 || ''];
const PASS = 'call-test-passphrase-5530';

let failures = 0;
const ok = (c, m) => { if (c) console.log('  ✓', m); else { console.error('  ✗', m); failures++; } };

if (!INVITES[0] || !INVITES[1]) {
  console.error('call test: set DD_INVITE and DD_INVITE2 (one account each)');
  process.exit(1);
}

const suffix = Math.floor(Math.random() * 1e6);
const USERS = [`zz_ca_${suffix}`, `zz_cb_${suffix}`];
console.log(`Call run against ${BASE} as ${USERS[0]} + ${USERS[1]}`);

const { cdp, cleanup } = await launchBrowser('call');

const alice = await Peer.open(cdp, 'alice');
const bob = await Peer.open(cdp, 'bob');
await alice.instrumentPeerConnections();
await bob.instrumentPeerConnections();
// A handle on what A captures of its screen, so the test can see it released.
await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: `
  window.__ddDisplayTracks = [];
  const nativeDisplay = navigator.mediaDevices.getDisplayMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getDisplayMedia = async (...args) => {
    const stream = await nativeDisplay(...args);
    window.__ddDisplayTracks.push(...stream.getTracks());
    return stream;
  };
` }, alice.sessionId);

await alice.goto(BASE + '/');
await bob.goto(BASE + '/');
ok(await alice.register(USERS[0], INVITES[0], PASS), 'peer A registers');
ok(await bob.register(USERS[1], INVITES[1], PASS), 'peer B registers');

await alice.eval(`(() => {
  const capture = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  window.__ddCaptures = [];
  navigator.mediaDevices.getUserMedia = async (options) => {
    const stream = await capture(options);
    window.__ddCaptures.push({ options, stream });
    return stream;
  };
  document.querySelector('#call-devices').open = true;
  return true;
})()`);
ok(await alice.eval(`window.__ddCaptures.length === 0`), 'opening device settings alone does not capture');
await alice.eval(`document.querySelector('#preview-mic').click(); true`);
ok(await waitFor(() => alice.eval(`window.__ddCaptures[0]?.stream.getAudioTracks()[0]?.readyState === 'live'`)),
  'microphone test opens a local audio stream');
ok(await waitFor(() => alice.eval(`document.querySelector('#call-microphone').options.length > 1`)),
  'browser exposes the microphone selection after permission');
await alice.eval(`document.querySelector('#call-microphone').selectedIndex = 1;
  document.querySelector('#call-microphone').dispatchEvent(new Event('change'));
  document.querySelector('#preview-camera').click(); true`);
ok(await waitFor(() => alice.eval(`!!document.querySelector('#device-video').srcObject`)),
  'camera test shows a local preview');
ok(await alice.eval(`window.__ddCaptures[0].stream.getAudioTracks()[0].readyState === 'ended'
  && window.__ddCaptures[1].stream.getAudioTracks().length === 0`),
  'changing devices stops the microphone and the camera preview captures no audio');
await alice.eval(`window.dispatchEvent(new Event('blur')); true`);
ok(await alice.eval(`!document.querySelector('#device-video').srcObject
  && window.__ddCaptures[1].stream.getVideoTracks()[0].readyState === 'ended'`),
  'leaving the preview releases its camera');

await chooseDirectTransport(alice);
await chooseDirectTransport(bob);
await alice.eval(`document.querySelector('#create-room').click(); true`);
const room = await waitFor(async () => {
  const code = await alice.eval(`document.querySelector('#room-code').textContent`);
  return code && code.length === 24 ? code : false;
});
ok(room, 'peer A creates a room');

await bob.eval(`
  document.querySelector('#room-code-input').value = ${JSON.stringify(room)};
  document.querySelector('#join-room').click(); true
`);
ok(await waitFor(() => bob.inChat()), 'peer B joins');
ok(await waitFor(() => alice.sas(), { timeout: 30000 }), 'the session is encrypted');

// ── The call button is gated on human verification, not just on a connection ──
ok(await alice.callable() === false,
  'no call is offered before the safety code is confirmed');

await alice.clickVerify();
await bob.clickVerify();
ok(await waitFor(() => alice.verified()) && await waitFor(() => bob.verified()),
  'both peers confirm the safety code');

ok(await waitFor(() => alice.callable(), { timeout: 20000 })
   && await waitFor(() => bob.callable(), { timeout: 20000 }),
  'the call button appears once the media path is bound to the verified session');

// ── The binding is real: what was attested is what the SDP actually carries ──
// If the client trusted a self-declared flag instead of comparing certificates,
// everything above would still pass and a DTLS man-in-the-middle would go
// unnoticed. So read the fingerprints straight out of both descriptions.
// Not [0]: the browser-support gate opens a throwaway RTCPeerConnection at boot
// to check WebRTC works at all, and the instrumentation records that one too.
// Take the connection that actually negotiated something.
const fingerprintsOf = (peer, which) => peer.eval(`
  (() => {
    const pc = (window.__ddPeerConnections || []).find((c) => c.${which});
    const sdp = pc && pc.${which} ? pc.${which}.sdp : '';
    return [...sdp.matchAll(/^a=fingerprint:(\\S+) (\\S+)\\s*$/gim)]
      .map((m) => (m[1] + ' ' + m[2]).toLowerCase()).sort();
  })()
`);

const aLocal = await fingerprintsOf(alice, 'localDescription');
const aRemote = await fingerprintsOf(alice, 'remoteDescription');
const bLocal = await fingerprintsOf(bob, 'localDescription');
const bRemote = await fingerprintsOf(bob, 'remoteDescription');

ok(aLocal.length > 0 && bLocal.length > 0, 'both ends present a DTLS certificate');
ok(JSON.stringify(aLocal) === JSON.stringify(bRemote),
  "A's real certificate is exactly what B was told to expect");
ok(JSON.stringify(bLocal) === JSON.stringify(aRemote),
  "B's real certificate is exactly what A was told to expect");
ok(JSON.stringify(aLocal) !== JSON.stringify(bLocal),
  'the two ends hold different certificates (nothing is being reused)');

// The screen is kept on through a call: a phone that locks suspends the tab.
// A stand-in records what the page asks for, as a headless browser has no
// screen to keep on.
const WAKE_STUB = `(() => {
  window.__wake = { held: 0, asked: 0 };
  Object.defineProperty(navigator, 'wakeLock', { configurable: true, value: {
    request: async () => {
      window.__wake.asked++; window.__wake.held++;
      const lock = new EventTarget();
      let released = false;
      lock.release = async () => {
        if (released) return;
        released = true; window.__wake.held--;
        lock.dispatchEvent(new Event('release'));
      };
      return lock;
    },
  } });
  return true;
})()`;
await alice.eval(WAKE_STUB);
await bob.eval(WAKE_STUB);
// A call rings and vibrates; recorded here, as headless has no speaker.
await bob.eval(`(() => {
  window.__ring = { buzz: [], tones: 0, open: 0 };
  navigator.vibrate = (p) => { window.__ring.buzz.push(JSON.stringify(p)); return true; };
  const Real = window.AudioContext;
  window.AudioContext = class extends Real {
    constructor(...a) { super(...a); window.__ring.tones++; window.__ring.open++; }
    close() { window.__ring.open--; return super.close(); }
  };
  return true;
})()`);
ok(await alice.eval(`window.__wake.asked === 0`), 'the screen is left alone before a call');

// ── Ring, accept, connect ──
// B has left the tab: the privacy screen is up when the call comes in.
await bob.eval(`window.dispatchEvent(new Event('blur')); true`);
await alice.startCall();
ok(await waitFor(() => bob.ringing(), { timeout: 20000 }), 'peer B rings');
const ringing = await bob.eval(`({ ...window.__ring })`);
ok(ringing.tones === 1 && ringing.open === 1 && ringing.buzz.includes('[400,200,400]'),
  `the ring is heard and felt, not only shown (${JSON.stringify(ringing)})`);
// The ring used to sit under the privacy screen, out of sight.
const behindScreen = await bob.eval(`(() => {
  const screen = document.querySelector('#privacy-screen');
  const note = document.querySelector('#privacy-ringing');
  return {
    screen: !screen.classList.contains('hidden'),
    note: !note.classList.contains('hidden') && screen.contains(note) ? note.textContent : '',
    title: document.title,
  };
})()`);
ok(behindScreen.screen && /calling/i.test(behindScreen.note),
  `the privacy screen says someone is calling (${behindScreen.note || 'nothing'})`);
ok(!behindScreen.note.includes(await bob.eval(`document.querySelector('.verify-row .peer-tag').textContent`)),
  'without saying who');
ok(behindScreen.title.startsWith('● '), `and the tab title is marked (${behindScreen.title})`);
await bob.eval(`document.querySelector('#privacy-screen').click(); true`);
ok(!(await bob.eval(`document.title`)).startsWith('●'), 'the mark goes once the screen is lifted');
const ringText = await bob.eval(`document.querySelector('#incoming-call-text').textContent`);
const callerLabel = await bob.eval(`document.querySelector('.verify-row .peer-tag').textContent`);
ok(ringText.includes(callerLabel), `the ring names who is calling (${ringText})`);
ok(await bob.mediaState().then((s) => s.remote === null),
  'nothing is playing at B while the call is still only ringing');

await bob.acceptCall();
const answered = await bob.eval(`({ ...window.__ring, last: window.__ring.buzz.at(-1) })`);
ok(answered.open === 0 && answered.last === '0',
  `answering stops the tone and the vibration (${JSON.stringify(answered)})`);

// The picture is put on screen once frames are arriving, a moment after the
// sound: every call has a picture channel now, and an empty one shows nothing.
const bobMedia = await waitFor(async () => {
  const s = await bob.mediaState();
  return s.remote && s.remote.audio === 1 && s.remote.video === 1 ? s : false;
}, { timeout: 45000 });
ok(bobMedia, 'peer B receives live remote tracks');

const aliceMedia = await waitFor(async () => {
  const s = await alice.mediaState();
  return s.remote && s.remote.audio === 1 && s.remote.video === 1 ? s : false;
}, { timeout: 45000 });
ok(aliceMedia, 'peer A receives live remote tracks');
// The call screen is modal: nothing behind it can take focus or a click
// while it is up, and everything comes back when it closes.
const modal = await alice.eval(`(() => {
  const overlay = document.querySelector('#call-overlay');
  const behind = ['#msg-input', '#panic-btn', '#send-btn'].map((s) => document.querySelector(s));
  const field = document.querySelector('#msg-input');
  field.focus();
  return {
    behindInert: behind.every((el) => el.closest('[inert]')),
    overlayLive: !overlay.closest('[inert]'),
    focusRefused: document.activeElement !== field,
  };
})()`);
ok(modal.behindInert && modal.overlayLive && modal.focusRefused,
  `the page behind a call cannot be reached (${JSON.stringify(modal)})`);

const clock = await waitFor(async () => {
  const text = await alice.eval(`document.querySelector('#call-status-bar').textContent`);
  return /🔒 .+ · \d\d:\d\d/.test(text) ? text : false;
}, { timeout: 5000 });
ok(clock, `a live call shows who it is with and for how long (${clock || 'nothing'})`);

ok(bobMedia && bobMedia.remote.audio === 1 && bobMedia.remote.video === 1,
  `B gets one audio and one video track (${bobMedia?.remote.audio}a/${bobMedia?.remote.video}v)`);
ok(bobMedia && bobMedia.local && bobMedia.local.live > 0,
  'B is also sending: the call is two-way, not a one-way push');
ok(await waitFor(() => bob.ringing().then((r) => !r)),
  'the incoming-call prompt closes once the call is up');
ok(await bob.eval(`document.querySelector('#privacy-ringing').classList.contains('hidden')`),
  'and so does the note on the privacy screen');

// ontrack fires when the track is negotiated; bytes prove SRTP actually flowed.
const flowed = await waitFor(async () => {
  const [a, b] = [await alice.inboundMedia(), await bob.inboundMedia()];
  return a > 0 && b > 0 ? [a, b] : false;
}, { timeout: 45000 });
ok(flowed, `encrypted media flows both ways (${flowed?.[0]} / ${flowed?.[1]} bytes)`);
ok(await alice.eval(`!!window.__ddCaptures.at(-1)?.options.audio.deviceId?.exact`),
  'the call uses the explicitly selected microphone');

// Exercise the real ICE restart without cutting the test runner's network.
// Only the state notification is simulated. Both browsers negotiate fresh
// credentials and exchange media again on their original connection.
const transport = (peer) => peer.eval(`(() => {
  const pc = window.__ddPeerConnections.find((c) => c.currentRemoteDescription);
  return {
    local: pc.currentLocalDescription.sdp.match(/^a=ice-ufrag:(.+)$/m)?.[1],
    remote: pc.currentRemoteDescription.sdp.match(/^a=ice-ufrag:(.+)$/m)?.[1],
    cert: pc.currentRemoteDescription.sdp.match(/^a=fingerprint:(.+)$/m)?.[1],
    capture: window.__ddCaptures?.length,
  };
})()`);
const oldTransport = await transport(alice);
await bob.eval(`(() => {
  const pc = window.__ddPeerConnections.find((c) => c.currentRemoteDescription);
  Object.defineProperty(pc, 'connectionState', { configurable: true, value: 'disconnected' });
  pc.dispatchEvent(new Event('connectionstatechange'));
  return true;
})()`);
ok(await waitFor(() => bob.eval(`document.querySelector('#call-status-bar').textContent.includes('interrupted')`)),
  'an interrupted active call reports recovery in progress');
const newTransport = await waitFor(async () => {
  const a = await transport(alice);
  const b = await transport(bob);
  return a.local !== oldTransport.local && a.remote !== oldTransport.remote
    && a.local === b.remote && a.remote === b.local && a;
}, { timeout: 17000 });
ok(newTransport && newTransport.cert === oldTransport.cert && newTransport.capture === oldTransport.capture,
  'authenticated recovery replaces ICE credentials and keeps the original certificate and media capture');
await bob.eval(`(() => {
  const pc = window.__ddPeerConnections.find((c) => c.currentRemoteDescription);
  delete pc.connectionState;
  pc.dispatchEvent(new Event('connectionstatechange'));
  return true;
})()`);
ok(await waitFor(async () => await alice.verified() && await bob.verified()
  && (await alice.mediaState()).overlay && (await bob.mediaState()).overlay),
  'both browsers stay in the same verified call');

const wakeInCall = [await alice.eval(`window.__wake.held`), await bob.eval(`window.__wake.held`)];
ok(wakeInCall[0] === 1 && wakeInCall[1] === 1,
  `both sides keep the screen on during the call (${wakeInCall.join('/')})`);

// The idle lock is for someone who walked away; nobody touches the screen
// through a call, and it used to wipe the tab half an hour into one.
await bob.eval(`(() => {
  const idle = document.querySelector('#idle-select');
  idle.value = '5'; idle.dispatchEvent(new Event('change'));
  window.__idleMark = 1;
  const real = Date.now;
  Date.now = () => real() + 6 * 60_000;
  try { window.dispatchEvent(new Event('focus')); } finally { Date.now = real; }
  return true;
})()`);
await sleep(500);
ok(await bob.eval(`window.__idleMark === 1 && !document.querySelector('#call-overlay').classList.contains('hidden')`),
  'the idle lock does not wipe the tab in the middle of a call');

// Back on the call screen returns to the conversation; the call goes on.
await alice.eval(`history.back(); true`);
ok(await waitFor(() => alice.mediaState().then((m) => !m.overlay)), 'back from the call screen shows the conversation');
ok(await alice.inChat(), 'without leaving the room');
const stillOn = await alice.mediaState();
ok(stillOn.local && stillOn.remote, 'and the call is still on');
await alice.eval(`document.querySelector('#call-btn').click(); true`);
ok(await waitFor(() => alice.mediaState().then((m) => m.overlay)), 'the call button brings the call screen back');

// Switching camera replaces the picture without renegotiating the call.
const camBefore = await alice.eval(`(() => {
  const v = document.querySelector('#local-video').srcObject.getVideoTracks();
  return { id: v[0]?.id, n: v.length, offered: !document.querySelector('#flip-cam').classList.contains('hidden') };
})()`);
await alice.eval(`document.querySelector('#flip-cam').click(); true`);
const camAfter = await waitFor(() => alice.eval(`(() => {
  const v = document.querySelector('#local-video').srcObject.getVideoTracks();
  return v.length === 1 && v[0].id !== ${JSON.stringify(camBefore.id)} && v[0].readyState === 'live'
    ? { n: v.length } : false;
})()`), { timeout: 10000 });
ok(camBefore.n === 1 && camAfter, `switching camera swaps in a new live picture (${JSON.stringify({ camBefore, camAfter })})`);
const flowedAfter = await bob.inboundMedia();
await sleep(1500);
ok((await bob.inboundMedia()) > flowedAfter, 'and B keeps receiving after the switch');

// ── Mute is signaled over the encrypted channel, not inferred from silence ──
await alice.eval(`document.querySelector('#toggle-cam').click(); true`);
ok(await waitFor(() => bob.eval(
  `!document.querySelector('#remote-placeholder').classList.contains('hidden')`)),
  "A turning off the camera is reflected on B's screen");

// ── Hang up ──
await alice.endCall();
const ended = await waitFor(async () => {
  const s = await bob.mediaState();
  return s.remote === null && s.local === null ? s : false;
}, { timeout: 30000 });
ok(ended, 'hanging up clears both media elements on the far side');
ok(ended && ended.overlay === false, 'the call overlay closes on the far side');
const wakeAfter = [await alice.eval(`window.__wake.held`), await bob.eval(`window.__wake.held`)];
ok(wakeAfter[0] === 0 && wakeAfter[1] === 0,
  `and both let the screen sleep again (${wakeAfter.join('/')})`);
await bob.eval(`(() => {
  const idle = document.querySelector('#idle-select');
  idle.value = '0'; idle.dispatchEvent(new Event('change'));
  return true;
})()`);

ok(await waitFor(async () => {
  const s = await alice.mediaState();
  return s.local === null && s.remote === null;
}), 'the caller releases its own camera and microphone');
ok(await alice.eval(`!document.querySelector('[inert]')`) && await bob.eval(`!document.querySelector('[inert]')`),
  'once the call is over nothing is left inert on either side');

// The session itself must survive the call ending.
const after = 'still here ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(after)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(after)),
  'the encrypted session keeps working after the call');

// ── A declined call must leave no negotiated media behind ──
// Ringing switched off: the call shows, and makes no sound or vibration.
await bob.eval(`(() => {
  const ring = document.querySelector('#ring-toggle');
  ring.checked = false; ring.dispatchEvent(new Event('change'));
  window.__ring = { buzz: [], tones: 0, open: 0 };
  return true;
})()`);
await alice.startCall();
ok(await waitFor(() => bob.ringing(), { timeout: 20000 }), 'peer B rings for a second call');
const silent = await bob.eval(`({ ...window.__ring })`);
ok(silent.tones === 0 && !silent.buzz.some((p) => p !== '0'),
  `with ringing off, the call only shows on screen (${JSON.stringify(silent)})`);
await bob.rejectCall();
ok(await waitFor(() => alice.mediaState().then((s) => !s.overlay), { timeout: 20000 }),
  'the caller is told the call was declined');
await sleep(1500);
const afterReject = await bob.mediaState();
ok(afterReject.remote === null && afterReject.local === null,
  'declining leaves no media attached at the callee');
ok(await waitFor(() => alice.mediaState().then((s) => s.local === null)),
  'declining releases the caller devices too');

// ── The caller hangs up while the callee's permission prompt is still open ──
// The camera and microphone granted after that belong to no call. They used
// to be adopted anyway, live, with the call already gone on both sides.
await alice.startCall();
ok(await waitFor(() => bob.ringing(), { timeout: 20000 }), 'peer B rings for a third call');
await bob.eval(`(() => {
  const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  window.__lateCall = null;
  navigator.mediaDevices.getUserMedia = (c) => new Promise((resolve) => setTimeout(async () => {
    window.__lateCall = await real(c);
    resolve(window.__lateCall);
  }, 2000));
  window.__restoreGum = () => { navigator.mediaDevices.getUserMedia = real; };
  return true;
})()`);
await bob.acceptCall();
await sleep(300);
await alice.endCall();
const lateCall = await waitFor(() => bob.eval(`window.__lateCall && {
  live: window.__lateCall.getTracks().some((tr) => tr.readyState === 'live'),
  overlay: !document.querySelector('#call-overlay').classList.contains('hidden'),
}`), { timeout: 15000 });
await bob.eval(`window.__restoreGum(); true`);
await sleep(500);
const lateState = await bob.mediaState();
ok(lateCall && !lateCall.live && lateState.local === null && !lateState.overlay,
  `media granted after the call ended is stopped, not adopted (${JSON.stringify({ ...lateCall, local: lateState.local })})`);

// ── Nobody answers ──
// A call used to ring for as long as both tabs stayed open.
await sleep(1000);
await alice.startCall();
ok(await waitFor(() => bob.ringing(), { timeout: 20000 }), 'peer B rings for a call nobody answers');
const gaveUp = await waitFor(async () => {
  const [a, b] = [(await alice.notices()).join('\n'), (await bob.notices()).join('\n')];
  return /No answer/.test(a) && /Missed call from/.test(b) ? true : false;
}, { timeout: 70000 });
ok(gaveUp, 'an unanswered call stops: the caller hears no answer, the other side a missed call');
ok(!(await bob.ringing()) && !(await alice.mediaState()).overlay,
  'and neither side is left ringing or on the call screen');

// ── Answering without the camera ──
// Accept on a video call switched the callee's camera on; now there is a
// voice-only answer beside it.
await sleep(1000);
await alice.startCall();
ok(await waitFor(() => bob.ringing(), { timeout: 20000 }), 'peer B rings for a video call');
ok(await bob.eval(`!document.querySelector('#accept-audio').classList.contains('hidden')`),
  'a video call can be answered with voice only');
await bob.eval(`document.querySelector('#accept-audio').click(); true`);
const voiceOnly = await waitFor(async () => {
  const [a, b] = [await alice.mediaState(), await bob.mediaState()];
  return a.remote?.live > 0 && b.remote?.live > 0 ? { a, b } : false;
}, { timeout: 45000 });
ok(voiceOnly && voiceOnly.b.local.video === 0 && voiceOnly.a.remote.video === 0,
  `answered with voice only, B's camera stays off and A gets no picture (${JSON.stringify(voiceOnly && { bLocal: voiceOnly.b.local, aRemote: voiceOnly.a.remote })})`);
const bSees = () => bob.eval(`({
  camDisabled: document.querySelector('#toggle-cam').disabled,
  placeholder: !document.querySelector('#remote-placeholder').classList.contains('hidden'),
})`);
await waitFor(() => bSees().then((v) => !v.placeholder), { timeout: 10000 });
const bView = await bSees();
ok(bView.camDisabled && !bView.placeholder, `B has no camera to switch, and sees A (${JSON.stringify(bView)})`);
// "Waiting for video…" for the first moments, while a picture could still be
// on its way; then the reason there is none.
const aView = await waitFor(() => alice.eval(`(() => {
  const text = document.querySelector('#placeholder-text').textContent;
  return !document.querySelector('#remote-placeholder').classList.contains('hidden')
    && /voice only/i.test(text) && text;
})()`), { timeout: 8000 });
ok(/voice only/i.test(aView || ''), `A sees the placeholder, not a black frame, and why (${aView})`);
ok((await alice.mediaState()).remote.video === 0, 'and still no picture track once the call has settled');
await alice.endCall();
ok(await waitFor(() => bob.mediaState().then((m) => m.local === null && !m.overlay), { timeout: 20000 }),
  'the voice-only call ends cleanly');

// ── A voice call never asks for a camera ──
await sleep(1000);
await alice.startCall({ video: false });
ok(await waitFor(() => bob.ringing(), { timeout: 20000 }), 'peer B rings for a voice call');
const voiceRing = await bob.eval(`({
  audioOnlyButton: !document.querySelector('#accept-audio').classList.contains('hidden'),
  text: document.querySelector('#incoming-call-text').textContent,
})`);
ok(!voiceRing.audioOnlyButton && !/video/i.test(voiceRing.text),
  `it rings as a voice call (${voiceRing.text})`);
await bob.acceptCall();
const voiceCall = await waitFor(async () => {
  const [a, b] = [await alice.mediaState(), await bob.mediaState()];
  return a.remote?.live > 0 && b.remote?.live > 0 ? { a, b } : false;
}, { timeout: 45000 });
ok(voiceCall && voiceCall.a.local.video === 0 && voiceCall.b.local.video === 0,
  `neither side's camera is on (${JSON.stringify(voiceCall && [voiceCall.a.local, voiceCall.b.local])})`);
const voiceScreen = await Promise.all([alice, bob].map((p) => p.eval(`({
  text: document.querySelector('#placeholder-text').textContent,
  preview: !document.querySelector('#local-video').classList.contains('hidden'),
})`)));
ok(voiceScreen.every((v) => /voice call/i.test(v.text) && !v.preview),
  `both screens say it is a voice call, with no empty camera preview (${JSON.stringify(voiceScreen)})`);

// ── Showing a screen ──
// It rides the call's own picture channel, the one bound to the safety code,
// by putting a track on it: nothing is negotiated mid-call, and nothing the
// other side sends can start a capture — only the button, then the browser.
const localSdp = (p) => p.eval(`window.__ddPeerConnections.at(-1).localDescription.sdp`);
const shareButton = (p) => p.eval(`(() => {
  const b = document.querySelector('#share-screen');
  return { offered: !b.classList.contains('hidden'), pressed: b.getAttribute('aria-pressed') };
})()`);
const screenNote = (p) => p.eval(`(() => {
  const n = document.querySelector('#screen-note');
  return { text: n.classList.contains('hidden') ? '' : n.textContent, mine: n.classList.contains('mine') };
})()`);
const displayTracks = () => alice.eval(`window.__ddDisplayTracks.map((t) => t.readyState)`);
ok(await waitFor(async () => (await shareButton(alice)).offered && (await shareButton(bob)).offered, { timeout: 10000 }),
  'a voice call offers screen sharing on both sides, with no camera in it');
const sdpBeforeShare = await localSdp(alice);
await alice.gesture(`document.querySelector('#share-screen').click(); true`);
const shown = await waitFor(async () => {
  const [media, note, size] = [await bob.mediaState(), await screenNote(bob), await bob.eval(`(() => {
    const v = document.querySelector('#remote-video');
    return v.videoWidth > 0 && v.classList.contains('screen') ? v.videoWidth + 'x' + v.videoHeight : '';
  })()`)];
  return media.remote.video === 1 && size && /sharing their screen/i.test(note.text) ? { note: note.text, size } : false;
}, { timeout: 30000 });
ok(shown, `B sees A's screen, with real frames, and is told whose it is (${shown ? shown.size + ' · ' + shown.note : 'nothing'})`);
const sharing = { button: await shareButton(alice), note: await screenNote(alice) };
ok(sharing.button.pressed === 'true' && sharing.note.mine && /sharing your screen/i.test(sharing.note.text),
  `A is told, as a warning, that its screen is going out (${sharing.note.text})`);
ok(await localSdp(alice) === sdpBeforeShare, 'nothing was renegotiated to do it');
await alice.gesture(`document.querySelector('#share-screen').click(); true`);
const unshown = await waitFor(async () => {
  const media = await bob.mediaState();
  const view = await bob.eval(`({
    placeholder: !document.querySelector('#remote-placeholder').classList.contains('hidden'),
    text: document.querySelector('#placeholder-text').textContent,
  })`);
  return media.remote.video === 0 && view.placeholder && !(await screenNote(bob)).text ? view : false;
}, { timeout: 15000 });
ok(unshown && /voice call/i.test(unshown.text), `when A stops, B is back in a voice call (${unshown ? unshown.text : 'still showing'})`);
ok((await displayTracks()).every((state) => state === 'ended') && (await shareButton(alice)).pressed === 'false',
  `and A's capture is released (${(await displayTracks()).join(', ')})`);
await alice.endCall();
await waitFor(() => bob.mediaState().then((m) => m.local === null), { timeout: 20000 });

// With a camera in the call: the screen takes the camera's place, the camera
// is switched off rather than left running unseen, and it comes back after.
await sleep(1000);
await alice.startCall();
ok(await waitFor(() => bob.ringing(), { timeout: 20000 }), 'peer B rings for one more video call');
await bob.acceptCall();
ok(await waitFor(async () => {
  const [a, b] = [await alice.mediaState(), await bob.mediaState()];
  return a.remote?.video === 1 && b.remote?.video === 1 && (await shareButton(alice)).offered;
}, { timeout: 45000 }), 'the video call connects');
await alice.gesture(`document.querySelector('#share-screen').click(); true`);
const swapped = await waitFor(async () => {
  const a = await alice.mediaState();
  const seen = await bob.eval(`document.querySelector('#remote-video').classList.contains('screen')`);
  return a.local.video === 0 && seen ? a : false;
}, { timeout: 30000 });
ok(swapped && await alice.eval(`document.querySelector('#toggle-cam').disabled
  && document.querySelector('#local-video').classList.contains('hidden')`),
  `while A shows its screen its camera is off, not running unseen (${JSON.stringify(swapped && swapped.local)})`);
await alice.gesture(`document.querySelector('#share-screen').click(); true`);
const camBack = await waitFor(async () => {
  const a = await alice.mediaState();
  const view = await bob.eval(`({
    screen: document.querySelector('#remote-video').classList.contains('screen'),
    placeholder: !document.querySelector('#remote-placeholder').classList.contains('hidden'),
  })`);
  return a.local.video === 1 && a.local.live === 2 && !view.screen && !view.placeholder ? a : false;
}, { timeout: 30000 });
ok(camBack && await alice.eval(`!document.querySelector('#toggle-cam').disabled`),
  'after it stops, the camera comes back and B sees A again');

// Hanging up while showing a screen must not leave the capture running.
await alice.gesture(`document.querySelector('#share-screen').click(); true`);
ok(await waitFor(async () => (await shareButton(alice)).pressed === 'true', { timeout: 20000 }), 'A shows its screen once more');
await bob.endCall();
ok(await waitFor(async () => (await alice.mediaState()).local === null
  && (await displayTracks()).every((state) => state === 'ended'), { timeout: 20000 }),
  'the other side hanging up ends the capture too');

// Each call used to leave its two channels in every later offer. The offer
// grew by seven kilobytes a call until, on the ninth video call of a
// conversation, it passed the size a peer accepts and the call never
// connected. Seven calls in, this is where the growth would show.
const channels = await alice.eval(`(window.__ddPeerConnections.at(-1).localDescription.sdp.match(/^m=/gm) || []).length`);
ok(channels <= 5, `after all these calls the offer still holds only the current call's channels (${channels} sections)`);

const errors = [...alice.errors, ...bob.errors];
ok(errors.length === 0, `no uncaught exceptions${errors.length ? ': ' + errors[0] : ''}`);

cdp.close();
cleanup();
console.log(failures === 0 ? '\nALL PASS ✅' : `\n${failures} FAILURE(S) ❌`);
process.exit(failures === 0 ? 0 : 1);
