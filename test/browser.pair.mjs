/**
 * Two-peer end-to-end test: two isolated browser contexts, one real WebRTC
 * session between them.
 *
 *   DD_URL=… DD_INVITE=… DD_INVITE2=… node test/browser.pair.mjs
 *
 * Everything else in the suite exercises one side at a time. The Go tests never
 * run the client, the crypto self-test drives both handshake halves in one
 * process with no transport, and the single-page smoke test never has a peer to
 * talk to. So nothing covered the path that actually matters: two browsers, the
 * signaling server between them, a data channel, a safety code both humans
 * compare, and — since protocol v5 — a saved contact recognised on a later
 * session without comparing anything again.
 */

import { chooseDirectTransport, Peer, launchBrowser, waitFor, sleep } from './lib/browser.mjs';
import { zip } from './lib/zip.mjs';
import { scrubFile } from '../web/js/scrub.js';
import { readFileSync } from 'node:fs';

const BASE = process.env.DD_URL || 'http://127.0.0.1:8100';
const INVITES = [process.env.DD_INVITE || '', process.env.DD_INVITE2 || ''];
const PASS = 'pair-test-passphrase-9182';

let failures = 0;
const ok = (c, m) => { if (c) console.log('  ✓', m); else { console.error('  ✗', m); failures++; } };

if (!INVITES[0] || !INVITES[1]) {
  console.error('pair test: set DD_INVITE and DD_INVITE2 (one account each)');
  process.exit(1);
}

const suffix = Math.floor(Math.random() * 1e6);
const USERS = [`zz_pa_${suffix}`, `zz_pb_${suffix}`];
console.log(`Two-peer run against ${BASE} as ${USERS[0]} + ${USERS[1]}`);

const { cdp, cleanup } = await launchBrowser('pair');

// ── First session: strangers must compare a safety code ──
const alice = await Peer.open(cdp, 'alice');
const bob = await Peer.open(cdp, 'bob');

// A handle on A's sockets, so a dropped connection can be simulated.
await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: `
  window.__sockets = [];
  const Native = WebSocket;
  window.WebSocket = class extends Native {
    constructor(...args) { super(...args); window.__sockets.push(this); }
  };
` }, alice.sessionId);
await alice.goto(BASE + '/');
await bob.goto(BASE + '/');
ok(await alice.register(USERS[0], INVITES[0], PASS), 'peer A registers');
ok(await bob.register(USERS[1], INVITES[1], PASS), 'peer B registers');

// Both opt into saved contacts before connecting, so the identity is present in
// the very first handshake and can be pinned when they verify.
await alice.enableSavedContacts();
await bob.enableSavedContacts();
for (const tab of [alice, bob]) {
  await tab.eval(`
    const option = document.querySelector('#reactions-toggle');
    option.checked = true;
    option.dispatchEvent(new Event('change'));
    true
  `);
}

await chooseDirectTransport(alice);
await chooseDirectTransport(bob);
await alice.eval(`document.querySelector('#create-room').click(); true`);
const room = await waitFor(async () => {
  const code = await alice.eval(`document.querySelector('#room-code').textContent`);
  return code && code.length === 24 ? code : false;
});
ok(room, 'peer A creates a room');

// Someone arriving through the invitation, not logged in, is told why they
// are looking at a sign-in page and that the room will be waiting.
const visitor = await Peer.open(cdp, 'visitor');
await visitor.goto(`${BASE}/#join=${room}`);
const invitedNote = await waitFor(() => visitor.eval(`(() => {
  const note = document.querySelector('#auth-invited');
  return !document.querySelector('#auth').classList.contains('hidden') && !note.classList.contains('hidden')
    ? note.textContent : false;
})()`), { timeout: 10000 });
ok(invitedNote && /invited/i.test(invitedNote), `an invited visitor is told the room will be ready after signing in (${invitedNote || 'nothing'})`);
ok(await visitor.eval(`location.hash === ''`), 'and the room code is taken out of the address bar');
await cdp.send('Target.closeTarget', { targetId: visitor.targetId });

await bob.eval(`
  document.querySelector('#room-code-input').value = ${JSON.stringify(room)};
  document.querySelector('#join-room').click(); true
`);
ok(await waitFor(() => bob.inChat()), 'peer B joins the room');

const sasA = await waitFor(() => alice.sas(), { timeout: 30000 });
const sasB = await waitFor(() => bob.sas(), { timeout: 30000 });
ok(sasA && sasB, 'both peers complete the hybrid handshake and show a safety code');
ok(sasA === sasB, `both peers derive the same safety code (${sasA} / ${sasB})`);

ok(await alice.verified() === false && await bob.verified() === false,
  'traffic stays locked before anyone confirms');

ok(await alice.clickVerify(), 'peer A confirms the safety code');
// B is told A is waiting — and told to compare anyway, not just to click.
const told = await waitFor(() => bob.eval(
  `document.querySelector('.verify-peer-confirmed')?.textContent || ''`), { timeout: 10000 });
ok(/compare/i.test(told || ''), `the other side learns its peer has confirmed (${told || 'nothing shown'})`);
ok(await bob.clickVerify(), 'peer B confirms the safety code');
ok(await waitFor(() => alice.verified()) && await waitFor(() => bob.verified()),
  'mutual confirmation unlocks both sides');

const reactionMessage = 'a message with an optional reaction';
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(reactionMessage)};
  document.querySelector('#send-btn').click(); true
`);
const reactionAction = `[...document.querySelectorAll('.msg.theirs')].find((row) =>
  row.querySelector('.msg-text')?.textContent === ${JSON.stringify(reactionMessage)})?.querySelector('.msg-react:not(.hidden)')`;
ok(await waitFor(() => bob.eval(`!!(${reactionAction})`)), 'both peers opt in before a reaction action is offered');
const react = () => bob.eval(`
  (${reactionAction}).click();
  document.querySelector('.msg-reaction-picker button').click();
  true
`);
await react();
ok(await waitFor(() => alice.eval(`document.querySelector('.msg-reactions')?.textContent === '👍'`)),
  'the message author sees the reaction');
await react();
ok(await waitFor(() => alice.eval(`!document.querySelector('.msg-reactions')`)), 'reacting again withdraws it');

// The QR dialog is modal in fact, not just in its ARIA: the conversation and
// the panic button behind it cannot take focus, and Escape gives them back.
await bob.eval(`document.querySelector('#verify-rows .verify-actions .btn').click(); true`);
const qrModal = await waitFor(() => bob.eval(`(() => {
  if (document.querySelector('#qr-verify').classList.contains('hidden')) return false;
  return ['#msg-input', '#panic-btn'].every((s) => document.querySelector(s).closest('[inert]'))
    && !document.querySelector('#qr-verify').closest('[inert]');
})()`), { timeout: 10000 });
ok(qrModal, 'with the QR dialog open, the page behind it is inert');
await bob.eval(`window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })); true`);
ok(await waitFor(() => bob.eval(`document.querySelector('#qr-verify').classList.contains('hidden')
  && !document.querySelector('[inert]')`)), 'Escape closes it and nothing stays inert');

// The camera permission prompt can outlast the dialog. A camera granted after
// the dialog was closed used to start scanning, unseen, until the tab closed.
await bob.eval(`(() => {
  const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  window.__lateCam = null;
  navigator.mediaDevices.getUserMedia = (c) => new Promise((resolve) => setTimeout(async () => {
    window.__lateCam = await real(c);
    resolve(window.__lateCam);
  }, 1200));
  window.__restoreGum = () => { navigator.mediaDevices.getUserMedia = real; };
  document.querySelector('#verify-rows .verify-actions .btn').click();
  return true;
})()`);
await waitFor(() => bob.eval(`!document.querySelector('#qr-verify').classList.contains('hidden')`), { timeout: 10000 });
await bob.eval(`document.querySelector('#qr-verify-close').click(); true`);
const lateCam = await waitFor(() => bob.eval(`window.__lateCam
  && { live: window.__lateCam.getTracks().some((tr) => tr.readyState === 'live') }`), { timeout: 10000 });
await bob.eval(`window.__restoreGum(); true`);
ok(lateCam && !lateCam.live, `a camera granted after the QR dialog closed is stopped at once (${JSON.stringify(lateCam)})`);
// Six emoji are 36 bits; the row has to say so, and point at the QR.
// Verified, the bar folds to a single line so the conversation keeps the
// screen; the sentences are still there for screen readers and one tap away.
const folded = await waitFor(() => alice.eval(`(() => {
  const bar = document.querySelector('#verify-bar');
  const row = bar.querySelector('.verify-row');
  return bar.classList.contains('verified') && !bar.classList.contains('expanded')
    && row.getBoundingClientRect().height < 60
    && getComputedStyle(row.querySelector('.verify-actions')).display === 'none';
})()`), { timeout: 10000 });
ok(folded, 'once verified the safety-code bar folds to one line');
const unfolded = await alice.eval(`(() => {
  document.querySelector('.verify-more').click();
  const bar = document.querySelector('#verify-bar');
  return bar.classList.contains('expanded')
    && getComputedStyle(bar.querySelector('.verify-actions')).display !== 'none'
    && document.querySelector('.verify-more').getAttribute('aria-expanded') === 'true';
})()`);
ok(unfolded, 'one tap unfolds it, QR upgrade included');
await alice.eval(`document.querySelector('.verify-more').click(); true`);
const method = await alice.eval(`document.querySelector('.verify-method')?.className || ''`);
ok(/verify-method-emoji/.test(method),
  'an emoji-only confirmation is labelled as the weaker check');

// No relay is configured for this run, so the connection is direct, and the
// row has to admit that the other side can see this one's address.
const route = await waitFor(async () => (await alice.eval(
  `document.querySelector('.verify-route')?.className || ''`)) || false, { timeout: 20000 });
ok(/verify-route-direct/.test(route || ''),
  `the route line reports what ICE actually chose (${route || 'nothing shown'})`);

const secret = 'ciphertext round trip ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(secret)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(secret)),
  'a message sent by A is decrypted by B');

// The whole bubble, not just its text node. A null child handed to the DOM's
// append() is printed as "null"; for six weeks every message in a two-person
// room carried that word above it, and checking .msg-text alone never saw it.
const bubbles = async (p) => p.eval(`[...document.querySelectorAll('.msg:not(.system)')]
  .flatMap((n) => [...n.childNodes])
  .filter((c) => c.nodeType === Node.TEXT_NODE && /^(null|undefined|false)$/.test(c.data.trim()))
  .map((c) => c.data)`);
const stray = [...await bubbles(alice), ...await bubbles(bob)];
ok(stray.length === 0, `no bubble renders a stray null or undefined (${stray[0] || 'none'})`);

// ── Burn after reading ──
// The one message class that is meant to vanish from both sides. It works by the
// reader telling the sender it was read, so if that stops working the message
// quietly stops burning — and nothing would have noticed.
const burning = 'burn this ' + suffix;
await alice.sendBurning(burning);
// The badge is the only sign the sender gets that it will vanish; it is
// translated like every other word on screen, not left in English.
ok(await waitFor(() => alice.eval(`[...document.querySelectorAll('.burn-badge')]
  .some((b) => b.dataset.i18n === 'msg.burnBadge' && b.textContent.includes('🔥'))`), { timeout: 3000 }),
  'the burn badge is labelled through the translation table');
ok(await waitFor(async () => (await bob.transcript()).includes(burning)),
  'a burn-after-reading message reaches B');
ok(await waitFor(async () => !(await bob.transcript()).includes(burning), { timeout: 15000 }),
  'and burns on the reader side');
ok(await waitFor(async () => !(await alice.transcript()).includes(burning), { timeout: 15000 }),
  "and the reader's receipt burns the sender's copy too");

// It burns once read, not once it arrives. A message that comes in behind
// the privacy screen — the tab was left, the phone locked — used to burn two
// seconds later in front of nobody.
const unseen = 'burn unseen ' + suffix;
await bob.eval(`window.dispatchEvent(new Event('blur')); true`);
await alice.sendBurning(unseen);
ok(await waitFor(async () => (await bob.transcript()).includes(unseen)),
  'a burn-after-reading message reaches B behind the privacy screen');
await sleep(5000);
ok((await bob.transcript()).includes(unseen) && (await alice.transcript()).includes(unseen),
  'and is still there, on both sides, while nobody can see it');
ok((await bob.eval(`document.title`)).startsWith('● '),
  'and the tab title is marked, so B knows something came in');
await bob.eval(`document.querySelector('#privacy-screen').click(); true`);
ok(await waitFor(async () => !(await bob.transcript()).includes(unseen), { timeout: 15000 }),
  'and burns once the screen is lifted and it has been read');
ok(!(await bob.eval(`document.title`)).startsWith('●'), 'the mark goes once the screen is lifted');
ok(await waitFor(async () => !(await alice.transcript()).includes(unseen), { timeout: 15000 }),
  "and only then does the receipt burn the sender's copy");

// An ordinary message must survive all of that: only what was sent to burn burns.
const keeper = 'keep this ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(keeper)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(keeper)),
  'an ordinary message still arrives');
await sleep(4000);
ok((await alice.transcript()).includes(keeper),
  'and is still on the sender side after the burn window');

// ── Delete for everyone ──
// The protocol could always withdraw a message; nothing let a person do it.
const regret = 'take this back ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(regret)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(regret)), 'a message to take back arrives');
const bubbleOf = `[...document.querySelectorAll('.msg')].find((n) => n.textContent.includes(${JSON.stringify(regret)}))`;
ok(await bob.eval(`!${bubbleOf}.querySelector('.msg-del')`), "only the sender's copy offers deleting it");
const shut = await alice.eval(`getComputedStyle(${bubbleOf}.querySelector('.msg-del')).pointerEvents`);
ok(shut === 'none', `until the bubble is tapped the button cannot be hit (${shut})`);
await alice.eval(`${bubbleOf}.querySelector('.msg-text').click(); true`);
const open = await alice.eval(`(() => {
  const btn = ${bubbleOf}.querySelector('.msg-del');
  return { events: getComputedStyle(btn).pointerEvents, label: btn.getAttribute('aria-label') };
})()`);
ok(open.events === 'auto' && /delete/i.test(open.label), `a tap shows it, named for what it does (${open.label})`);
await alice.eval(`${bubbleOf}.querySelector('.msg-del').click(); true`);
ok(await waitFor(async () => !(await bob.transcript()).includes(regret), { timeout: 10000 }),
  "deleting it takes it off the reader's screen");
ok(await waitFor(async () => !(await alice.transcript()).includes(regret), { timeout: 5000 }),
  "and off the sender's");

// ── Several files at once ──
// Picked together, they go one after another, in order; past the limit the
// rest are left behind with a word, not dropped silently.
await alice.eval(`(() => {
  const input = document.querySelector('#file-input');
  const dt = new DataTransfer();
  for (let i = 1; i <= 11; i++) dt.items.add(new File(['part ' + i], 'batch-' + i + '.txt', { type: 'text/plain' }));
  input.files = dt.files;
  input.dispatchEvent(new Event('change', { bubbles: true }));
  return true;
})()`);
const batchNames = () => bob.eval(`[...document.querySelectorAll('.file-name')]
  .map((n) => n.textContent).filter((n) => n.startsWith('batch-'))`);
ok(await waitFor(async () => (await batchNames()).length === 10, { timeout: 20000 }),
  'ten files picked together all arrive');
await sleep(1500);
const batch = await batchNames();
ok(batch.length === 10 && batch.every((n, i) => n === `batch-${i + 1}.txt`),
  `in the order they were picked, and no more (${batch.join(', ')})`);
ok((await alice.notices()).some((n) => /first 10 files/.test(n)), 'the eleventh is held back with a word');

// ── Calling off a file on its way ──
await alice.eval(`(() => {
  const input = document.querySelector('#file-input');
  const dt = new DataTransfer();
  dt.items.add(new File([new Uint8Array(20 * 1024 * 1024)], 'oops.bin', { type: 'application/octet-stream' }));
  input.files = dt.files;
  input.dispatchEvent(new Event('change', { bubbles: true }));
  return true;
})()`);
ok(await waitFor(() => alice.eval(`!!document.querySelector('.file-cancel')`), { timeout: 10000 }),
  'a file being sent can be stopped');
const sawProgress = await waitFor(() => bob.eval(`!!document.querySelector('.progress-fill')`), { timeout: 10000 }).catch(() => false);
await alice.eval(`document.querySelector('.file-cancel').click(); true`);
ok(await waitFor(() => alice.eval(`![...document.querySelectorAll('.file-name')].some((n) => n.textContent === 'oops.bin')`), { timeout: 5000 }),
  "stopping it takes it off the sender's screen");
await sleep(3000);
const afterCancel = await bob.eval(`({
  file: [...document.querySelectorAll('.file-name')].some((n) => n.textContent === 'oops.bin'),
  progress: !!document.querySelector('.progress-fill'),
})`);
ok(!afterCancel.file && !afterCancel.progress,
  `and the receiver drops what had arrived (${JSON.stringify(afterCancel)})`);
ok(sawProgress && (await bob.notices()).some((l) => /stopped sending a file/.test(l)),
  'and is told the sender stopped it');

// ── Copy ──
// What is copied leaves the clipboard a minute later, as a room link does.
const copyMe = 'copy me ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(copyMe)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(copyMe)), 'a message to copy arrives');
const copied = await bob.eval(`(async () => {
  const writes = [];
  const real = navigator.clipboard.writeText;
  navigator.clipboard.writeText = (v) => { writes.push(v); return Promise.resolve(); };
  const now = Date.now;
  try {
    const bubble = [...document.querySelectorAll('.msg.theirs')].find((n) => n.querySelector('.msg-text')?.textContent === ${JSON.stringify(copyMe)});
    bubble.querySelector('.msg-copy').click();
    await new Promise((r) => setTimeout(r, 200));
    Date.now = () => now() + 61_000;
    window.dispatchEvent(new Event('focus'));
    await new Promise((r) => setTimeout(r, 200));
  } finally {
    Date.now = now;
    navigator.clipboard.writeText = real;
  }
  return writes;
})()`);
ok(JSON.stringify(copied) === JSON.stringify([copyMe, '']),
  `copying a message puts its text on the clipboard, and takes it back off later (${JSON.stringify(copied)})`);
ok((await bob.notices()).some((l) => /clipboard in a minute/.test(l)), 'saying so');
ok(await bob.eval(`![...document.querySelectorAll('.file-msg')].some((n) => n.querySelector('.msg-copy'))`),
  'files offer no copy');

// ── Refusing a file on its way in ──
await alice.eval(`(() => {
  const input = document.querySelector('#file-input');
  const dt = new DataTransfer();
  dt.items.add(new File([new Uint8Array(20 * 1024 * 1024)], 'unwanted.bin', { type: 'application/octet-stream' }));
  input.files = dt.files;
  input.dispatchEvent(new Event('change', { bubbles: true }));
  return true;
})()`);
ok(await waitFor(() => bob.eval(`!!document.querySelector('.file-receiving .file-cancel')`), { timeout: 10000 }),
  'a file on its way in can be refused');
await bob.eval(`document.querySelector('.file-receiving .file-cancel').click(); true`);
ok(await waitFor(async () => (await alice.notices()).some((l) => /refused the file/.test(l)), { timeout: 10000 }),
  'the sender is told, and stops sending');
ok(await waitFor(() => alice.eval(`!document.querySelector('.file-sending')`), { timeout: 10000 }),
  "the sender's progress ends");
await sleep(2000);
ok(await bob.eval(`![...document.querySelectorAll('.file-name')].some((n) => n.textContent === 'unwanted.bin') && !document.querySelector('.file-receiving')`),
  'and nothing of it is left at the receiver');

// ── Delivered ──
const ticked = 'did it arrive ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(ticked)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(ticked)), 'a message to confirm arrives');
const tick = await waitFor(() => alice.eval(`(() => {
  const bubble = [...document.querySelectorAll('.msg.mine')].find((n) => n.querySelector('.msg-text')?.textContent === ${JSON.stringify(ticked)});
  return bubble?.querySelector('.msg-tick')?.getAttribute('aria-label') || false;
})()`), { timeout: 10000 });
ok(tick === 'Delivered', `the sender sees it was delivered (${tick || 'no tick'})`);
ok(await bob.eval(`!document.querySelector('.msg.theirs .msg-tick')`), 'and only on their own messages');

// ── Replies ──
// A reply names the message it answers; each side quotes its own copy, and
// the quote goes with the original, so quoting never outlives a deletion.
const quoted = 'quote me ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(quoted)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(quoted)), 'a message to answer arrives');
const quotedOf = `[...document.querySelectorAll('.msg')].find((n) => n.querySelector('.msg-text')?.textContent.includes(${JSON.stringify(quoted)}))`;
const bar = await bob.eval(`(() => {
  ${quotedOf}.querySelector('.msg-text').click();
  ${quotedOf}.querySelector('.msg-reply').click();
  const bar = document.querySelector('#reply-bar');
  return { shown: !bar.classList.contains('hidden'), text: bar.textContent, focus: document.activeElement?.id };
})()`);
ok(bar.shown && bar.text.includes(quoted) && bar.focus === 'msg-input',
  `replying shows what is being answered above the composer (${JSON.stringify(bar)})`);
const answer = 'my answer ' + suffix;
await bob.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(answer)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await alice.transcript()).includes(answer)), 'the reply arrives');
const answerOf = `[...document.querySelectorAll('.msg')].find((n) => n.querySelector('.msg-text')?.textContent.includes(${JSON.stringify(answer)}))`;
const quoteAt = async (peer) => peer.eval(`(() => {
  const q = ${answerOf}?.querySelector('.msg-quote');
  return q ? { text: q.textContent, gone: q.classList.contains('gone') } : null;
})()`);
const [qa, qb] = [await quoteAt(alice), await quoteAt(bob)];
ok(qa && qa.text.includes(quoted) && qa.text.includes('You') && !qa.gone,
  `the reader sees which of their messages was answered (${JSON.stringify(qa)})`);
ok(qb && qb.text.includes(quoted) && !qb.gone, `and so does the one who replied (${JSON.stringify(qb)})`);
ok(await bob.eval(`document.querySelector('#reply-bar').classList.contains('hidden')`),
  'the reply bar closes once the reply is sent');
await alice.eval(`(() => {
  ${quotedOf}.querySelector('.msg-text').click();
  ${quotedOf}.querySelector('.msg-del').click();
  return true;
})()`);
ok(await waitFor(async () => {
  const [a, b] = [await quoteAt(alice), await quoteAt(bob)];
  return a?.gone && b?.gone && !a.text.includes(quoted) && !b.text.includes(quoted);
}, { timeout: 10000 }), 'deleting the original wipes its quote in the reply, on both sides');
// On a touch screen, swiping a message to the right answers it.
const swipeText = 'swipe me ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(swipeText)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(swipeText)), 'a message to swipe arrives');
const box = await bob.eval(`(() => {
  const r = [...document.querySelectorAll('.msg.theirs')].find((n) => n.querySelector('.msg-text')?.textContent === ${JSON.stringify(swipeText)}).getBoundingClientRect();
  return { x: r.left + 30, y: r.top + r.height / 2 };
})()`);
const touch = (type, x) => bob.cdp.send('Input.dispatchTouchEvent', {
  type, touchPoints: type === 'touchEnd' ? [] : [{ x, y: box.y }],
}, bob.sessionId);
await touch('touchStart', box.x);
for (let step = 1; step <= 8; step++) await touch('touchMove', box.x + step * 10);
await touch('touchEnd', box.x + 80);
const swiped = await waitFor(() => bob.eval(`(() => {
  const bar = document.querySelector('#reply-bar');
  return !bar.classList.contains('hidden') && bar.textContent.includes(${JSON.stringify(swipeText)});
})()`), { timeout: 5000 });
ok(swiped, 'swiping a message to the right starts a reply to it');
await bob.eval(`document.querySelector('#reply-cancel').click(); true`);

// A reply being written to a message that then goes is called off.
const doomed = 'doomed ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(doomed)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(doomed)), 'another message arrives');
const doomedOf = `[...document.querySelectorAll('.msg')].find((n) => n.querySelector('.msg-text')?.textContent.includes(${JSON.stringify(doomed)}))`;
await bob.eval(`${doomedOf}.querySelector('.msg-reply').click(); true`);
await alice.eval(`${doomedOf}.querySelector('.msg-del').click(); true`);
ok(await waitFor(() => bob.eval(`document.querySelector('#reply-bar').classList.contains('hidden')`), { timeout: 10000 }),
  'a reply in progress is called off when its message is deleted');

// ── Timed messages ──
// A timer is meant to take the message from both screens. Timers stop while a
// phone sleeps, so a page coming back has to drop what ran out meanwhile at
// once — not ten seconds of paused timer later, in front of whoever woke it.
const timedText = 'timed ' + suffix;
await alice.eval(`(() => {
  const ttl = document.querySelector('#ttl-select');
  ttl.value = '10'; ttl.dispatchEvent(new Event('change'));
  document.querySelector('#msg-input').value = ${JSON.stringify(timedText)};
  document.querySelector('#send-btn').click();
  return true;
})()`);
ok(await waitFor(async () => (await bob.transcript()).includes(timedText)),
  'a message with a timer arrives');
await alice.eval(`(() => {
  const ttl = document.querySelector('#ttl-select');
  ttl.value = '0'; ttl.dispatchEvent(new Event('change'));
  return true;
})()`);
const timedBubble = `[...document.querySelectorAll('.msg')].find((n) => n.textContent.includes(${JSON.stringify(timedText)}))`;
const countdown = await bob.eval(`${timedBubble}?.querySelector('.countdown')?.textContent || ''`);
ok(/^([1-9]|10)s$/.test(countdown), `and shows the time it has left (${countdown || 'nothing'})`);
const arrived = await bob.eval(`(() => {
  const time = ${timedBubble}?.querySelector('.msg-time');
  return time && { text: time.textContent, age: Date.now() - Date.parse(time.dateTime) };
})()`);
ok(arrived && /\d{1,2}[:.]\d{2}/.test(arrived.text) && arrived.age >= 0 && arrived.age < 60_000,
  `and when it reached this screen, by this device's clock (${arrived?.text || 'nothing'})`);
const afterSleep = (p) => p.eval(`(() => {
  const real = Date.now;
  Date.now = () => real() + 11_000;
  try {
    document.dispatchEvent(new Event('visibilitychange'));
    const node = ${timedBubble};
    return !node || node.classList.contains('burning');
  } finally { Date.now = real; }
})()`);
ok(await afterSleep(bob), 'a page back from sleep drops an expired message at once');

// The reader's timer starts when the message can be seen. A thirty-second
// default used to run out in a background tab before anyone read it.
const awayText = 'timed while away ' + suffix;
await bob.eval(`window.dispatchEvent(new Event('blur')); true`);
await alice.eval(`(() => {
  const ttl = document.querySelector('#ttl-select');
  ttl.value = '10'; ttl.dispatchEvent(new Event('change'));
  document.querySelector('#msg-input').value = ${JSON.stringify(awayText)};
  document.querySelector('#send-btn').click();
  ttl.value = '0'; ttl.dispatchEvent(new Event('change'));
  return true;
})()`);
ok(await waitFor(async () => (await bob.transcript()).includes(awayText)), 'a timed message arrives behind the privacy screen');
await sleep(11_000);
ok((await bob.transcript()).includes(awayText), "and is still there for the reader after its ten seconds unseen");
await bob.eval(`document.querySelector('#privacy-screen').click(); true`);
ok(await waitFor(async () => !(await bob.transcript()).includes(awayText), { timeout: 15000 }),
  'and goes ten seconds after it can be seen');

// ── Files ──
// filetransfer.js chunks, reassembles and re-checks the declared size against
// both the ciphertext and the plaintext. None of that had ever run against a
// real peer.
const fileBody = 'dead drop file payload ' + suffix + '\n' + 'x'.repeat(120 * 1024);
// Record every progress label the receiver shows while the file comes in.
await bob.eval(`(() => {
  window.__progress = [];
  new MutationObserver(() => {
    for (const n of document.querySelectorAll('.progress-text')) window.__progress.push(n.textContent);
  }).observe(document.querySelector('#messages'), { subtree: true, childList: true, characterData: true });
  return true;
})()`);
await alice.eval(`(() => {
  window.__sending = [];
  new MutationObserver(() => {
    for (const n of document.querySelectorAll('.file-sending')) window.__sending.push(n.textContent);
  }).observe(document.querySelector('#messages'), { subtree: true, childList: true, characterData: true });
  return true;
})()`);
ok(await alice.sendFile('notes.txt', fileBody), 'peer A attaches a file');

const received = await waitFor(async () => {
  const files = await bob.receivedFiles();
  const match = files.find((f) => f.name === 'notes.txt');
  return match || false;
}, { timeout: 40000 });
ok(received, 'peer B receives the file and renders it');
const sentProgress = await alice.eval(`window.__sending`);
ok(sentProgress.some((p) => /\d+%/.test(p)),
  `the sender sees how far the file has gone (${[...new Set(sentProgress)].slice(-2).join(', ') || 'none seen'})`);
ok(await waitFor(() => alice.eval(`!document.querySelector('.file-sending')`), { timeout: 10000 }),
  'and the note goes once it has left');
const progress = await bob.eval(`window.__progress`);
ok(progress.length > 0 && progress.every((p) => /^\d{1,3}%$/.test(p)),
  `the receiver's progress reads as a percentage (${[...new Set(progress)].slice(0, 4).join(', ') || 'none seen'})`);

// Both ends format the size from the same declared length, so a mismatch means
// the metadata and the payload disagreed somewhere in between.
const sentFile = (await alice.receivedFiles()).find((f) => f.name === 'notes.txt');
ok(received && sentFile && received.size === sentFile.size,
  `the received size matches what the sender showed (${received?.size} / ${sentFile?.size})`);
ok(received && received.href && received.href.startsWith('blob:'),
  'the download link points at a locally created blob, not the network');

await alice.sendFile('consent-example.cmd', 'A plain-text fixture for the file consent test.');
ok(await waitFor(() => bob.eval(`!!document.querySelector('.file-offer [data-i18n="file.activeOffer"]')`)),
  'an executable-looking attachment asks for consent even if it is small');
ok(!(await bob.receivedFiles()).some((file) => file.name === 'consent-example.cmd' && file.href),
  'no download is created before consent');
await bob.eval(`document.querySelector('.file-decline').click(); true`);
ok(await waitFor(() => alice.eval(`!document.querySelector('.file-sending')`)),
  'declining the offer stops the sender');

// An image that decodes to its original dimensions could not have survived a
// corrupted chunk, a short read, or a mis-sliced reassembly.
const pngBytes = await alice.sendGeneratedImage(64, 48);
ok(pngBytes > 0, 'peer A sends a generated PNG');
ok(await waitFor(async () => (await bob.decodedImageSize()) === '64x48', { timeout: 40000 }),
  'the received image decodes at its original dimensions');

// A picture opens full screen at a tap, and closes with Escape — or by
// itself when its message goes, or when the privacy screen comes up.
const viewerOpen = () => bob.eval(`!document.querySelector('#image-viewer').classList.contains('hidden')`);
await bob.eval(`document.querySelector('.msg.theirs .file-preview-img').click(); true`);
const viewing = await bob.eval(`({
  open: !document.querySelector('#image-viewer').classList.contains('hidden'),
  same: document.querySelector('#image-viewer-img').src === document.querySelector('.msg.theirs .file-preview-img').src,
  behindInert: !!document.querySelector('#msg-input').closest('[inert]'),
})`);
ok(viewing.open && viewing.same && viewing.behindInert,
  `a tap on a picture shows it full screen (${JSON.stringify(viewing)})`);
await bob.eval(`window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })); true`);
ok(await waitFor(async () => !(await viewerOpen())), 'Escape closes it');
await bob.eval(`document.querySelector('.msg.theirs .file-preview-img').click(); true`);
await bob.eval(`window.dispatchEvent(new Event('blur')); true`);
ok(await waitFor(async () => !(await viewerOpen())), 'the privacy screen closes it');
await bob.eval(`document.querySelector('#privacy-screen').click(); true`);
await bob.eval(`document.querySelector('.msg.theirs .file-preview-img').click(); true`);
await alice.eval(`(() => {
  const bubble = [...document.querySelectorAll('.msg.mine.file-msg')].find((n) => n.querySelector('.file-preview-img'));
  bubble.querySelector('.file-details').click();
  bubble.querySelector('.msg-del').click();
  return true;
})()`);
ok(await waitFor(async () => !(await viewerOpen()), { timeout: 10000 }),
  'and it closes when the sender deletes the picture');
ok(await bob.eval(`!document.querySelector('#image-viewer-img').getAttribute('src') && !document.querySelector('[inert]')`),
  'leaving nothing of it behind, and nothing inert');

// ── A file past the old 25 MB limit ──
// Offered first, and nothing of it moves until the receiver accepts. Then it
// streams in sealed parts, read from disk and handed to the browser as it
// goes, and has to arrive byte for byte.
const BIG = 26 * 1024 * 1024 + 4321;
await bob.eval(`(() => {
  window.__blobs = [];
  const create = URL.createObjectURL;
  URL.createObjectURL = (blob) => { window.__blobs.push(blob); return create.call(URL, blob); };
  return true;
})()`);
const offerBig = (name) => alice.eval(`(async () => {
  const bytes = new Uint8Array(${BIG});
  for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 2654435761) >>> 24;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const input = document.querySelector('#file-input');
  const dt = new DataTransfer();
  dt.items.add(new File([bytes], ${JSON.stringify(name)}, { type: 'application/octet-stream' }));
  input.files = dt.files;
  input.dispatchEvent(new Event('change', { bubbles: true }));
  return [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
})()`);
const sentDigest = await offerBig('archive.bin');
const card = await waitFor(() => bob.eval(`(() => {
  const el = document.querySelector('.file-offer');
  return el ? {
    name: el.querySelector('.file-name')?.textContent, size: el.querySelector('.file-size')?.textContent,
    accept: !!el.querySelector('.file-accept'), refuse: !!el.querySelector('.file-decline'),
    note: el.querySelector('.file-offer-note')?.textContent || '',
  } : false;
})()`), { timeout: 20000 });
ok(card && card.name === 'archive.bin' && /26\.0 MB/.test(card.size) && card.accept && card.refuse,
  `a file over 25 MB is offered with its name and size, to accept or refuse (${JSON.stringify(card)})`);
ok(/accept/i.test(card?.note || ''), 'and the offer says nothing is sent until it is accepted');
ok(await waitFor(() => alice.eval(`/accepted/i.test(document.querySelector('.file-sending')?.textContent || '')`), { timeout: 10000 }),
  'the sender is told it waits to be accepted');
await sleep(1500);
ok(await bob.eval(`!document.querySelector('.progress-bar') && window.__blobs.length === 0`),
  'and nothing of it arrives while nobody has said yes');
await bob.eval(`document.querySelector('.file-offer .file-accept').click(); true`);
const bigArrived = await waitFor(() => bob.eval(`(async () => {
  const blob = window.__blobs.find((b) => b.size === ${BIG});
  if (!blob) return false;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', await blob.arrayBuffer()));
  return [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
})()`), { timeout: 120000, interval: 500 });
ok(bigArrived === sentDigest, `once accepted, it arrives byte for byte (${String(bigArrived).slice(0, 12)}… / ${sentDigest.slice(0, 12)}…)`);
ok(await waitFor(() => bob.eval(`!document.querySelector('.file-offer') && [...document.querySelectorAll('.file-msg')]
  .some((el) => el.querySelector('.file-name')?.textContent === 'archive.bin' && el.querySelector('.file-download'))`), { timeout: 10000 }),
  'the offer turns into the file, ready to save');
ok(await waitFor(() => alice.eval(`!document.querySelector('.file-sending')`), { timeout: 10000 }),
  'and the sender\'s note goes once it has all left');

await offerBig('unwanted.bin');
await waitFor(() => bob.eval(`!!document.querySelector('.file-offer .file-decline')`), { timeout: 20000 });
await bob.eval(`document.querySelector('.file-offer .file-decline').click(); true`);
ok(await waitFor(async () => (await alice.notices()).some((n) => /refused/i.test(n)), { timeout: 10000 }),
  'refusing an offer tells the sender');
ok(await waitFor(() => alice.eval(`!document.querySelector('.file-sending')`), { timeout: 10000 }),
  'which stops waiting');
ok(await bob.eval(`!document.querySelector('.file-offer') && !window.__blobs.some((b) => b.size === ${BIG} && b !== window.__blobs.find((x) => x.size === ${BIG}))`),
  'and nothing of the refused file arrives');

// A phone photo carries its GPS position in an EXIF block. Build a JPEG with
// one, run it through the same scrubber the composer uses, and look for it.
const scrubbed = await alice.eval(`
  (async () => {
    const { scrubImage } = await import('/js/scrub.js');
    const canvas = document.createElement('canvas');
    canvas.width = 40; canvas.height = 30;
    canvas.getContext('2d').fillRect(0, 0, 20, 15);
    const plain = new Uint8Array(await (await new Promise((r) => canvas.toBlob(r, 'image/jpeg'))).arrayBuffer());
    const marker = new TextEncoder().encode('Exif\\0\\0GPS-DEADDROP-MARKER');
    const app1 = new Uint8Array(4 + marker.length);
    app1.set([0xff, 0xe1, (marker.length + 2) >> 8, (marker.length + 2) & 255]);
    app1.set(marker, 4);
    const tagged = new Uint8Array(plain.length + app1.length);
    tagged.set(plain.subarray(0, 2)); tagged.set(app1, 2); tagged.set(plain.subarray(2), 2 + app1.length);
    const text = (bytes) => new TextDecoder('latin1').decode(bytes);
    const out = await scrubImage(new File([tagged], 'cat.jpg', { type: 'image/jpeg' }));
    const bytes = new Uint8Array(await out.arrayBuffer());
    return { before: text(tagged).includes('GPS-DEADDROP-MARKER'),
             after: text(bytes).includes('GPS-DEADDROP-MARKER') || text(bytes).includes('Exif'),
             type: out.type, name: out.name };
  })()
`);
ok(scrubbed?.before && scrubbed.after === false && scrubbed.type === 'image/jpeg' && scrubbed.name === 'cat.jpg',
  'a photo leaves without its EXIF block, still a JPEG under its own name');

// A movie is scrubbed in place, and must still play afterwards. Recorded here
// as MP4 where the browser can; a build without an MP4 encoder skips this.
const movieCheck = await alice.eval(`(async () => {
  const type = ['video/mp4;codecs=avc1', 'video/mp4'].find((t) => window.MediaRecorder?.isTypeSupported(t));
  if (!type) return { skipped: true };
  const canvas = document.createElement('canvas');
  canvas.width = 64; canvas.height = 48;
  const ctx = canvas.getContext('2d');
  const stream = canvas.captureStream(15);
  const rec = new MediaRecorder(stream, { mimeType: type });
  const chunks = [];
  rec.ondataavailable = (e) => chunks.push(e.data);
  let frame = 0;
  const draw = setInterval(() => { ctx.fillStyle = frame++ % 2 ? '#0f0' : '#f00'; ctx.fillRect(0, 0, 64, 48); }, 50);
  rec.start();
  await new Promise((r) => setTimeout(r, 1200));
  await new Promise((r) => { rec.onstop = r; rec.stop(); });
  clearInterval(draw);
  for (const track of stream.getTracks()) track.stop();
  const { scrubMovie } = await import('/js/scrub.js');
  const original = new File(chunks, 'VID_20261027_101010.mp4', { type: 'video/mp4' });
  const out = await scrubMovie(original);
  const video = document.createElement('video');
  video.muted = true;
  const url = URL.createObjectURL(out);
  const played = await new Promise((resolve) => {
    video.onloadeddata = () => resolve(true);
    video.onerror = () => resolve(false);
    setTimeout(() => resolve(false), 8000);
    video.src = url;
  });
  URL.revokeObjectURL(url);
  return { size: [original.size, out.size], played, name: out.name, w: video.videoWidth };
})()`);
if (movieCheck?.skipped) console.log('  - movie scrub playback: no MP4 encoder in this browser, skipped');
else ok(movieCheck?.played && movieCheck.w === 64 && movieCheck.size[0] === movieCheck.size[1] && movieCheck.name === 'video.mp4',
  `a scrubbed movie keeps its size and still plays (${JSON.stringify(movieCheck)})`);

// A photo inside a document is cleaned without re-encoding. The browser
// still decodes it, and still turns a portrait shot upright.
const pastedPhoto = await alice.eval(`(async () => {
  const c = document.createElement('canvas'); c.width = 30; c.height = 20;
  c.getContext('2d').fillRect(0, 0, 10, 10);
  const jpeg = new Uint8Array(await (await new Promise((r) => c.toBlob(r, 'image/jpeg'))).arrayBuffer());
  // EXIF: big-endian, IFD0 with Orientation 6 and a Make string.
  const tiff = [0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 2,
    0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0,
    0x01, 0x0f, 0, 2, 0, 0, 0, 12, 0, 0, 0, 38, 0, 0, 0, 0,
    ...new TextEncoder().encode('AlicePhone1'), 0];
  const app1 = [0xff, 0xe1, 0, tiff.length + 8, 0x45, 0x78, 0x69, 0x66, 0, 0, ...tiff];
  const withExif = new Uint8Array([...jpeg.subarray(0, 2), ...app1, ...jpeg.subarray(2)]);
  const { blankJpegMeta } = await import('/js/imagemeta.js');
  const cleaned = withExif.slice();
  blankJpegMeta(cleaned);
  const bitmap = await createImageBitmap(new Blob([cleaned], { type: 'image/jpeg' }), { imageOrientation: 'from-image' });
  // Sent on its own, the same photo is cleaned the same way: not re-encoded,
  // so every pixel is the camera's.
  const { scrubImage } = await import('/js/scrub.js');
  const sent = new Uint8Array(await (await scrubImage(new File([withExif], 'portrait.jpg', { type: 'image/jpeg' }))).arrayBuffer());
  const pixels = async (bytes) => {
    const b = await createImageBitmap(new Blob([bytes], { type: 'image/jpeg' }), { imageOrientation: 'from-image' });
    const c2 = new OffscreenCanvas(b.width, b.height);
    const ctx = c2.getContext('2d');
    ctx.drawImage(b, 0, 0);
    return { size: b.width + 'x' + b.height, data: Array.from(ctx.getImageData(0, 0, b.width, b.height).data).join() };
  };
  const [was, now] = [await pixels(withExif), await pixels(sent)];
  return {
    size: bitmap.width + 'x' + bitmap.height,
    make: new TextDecoder('latin1').decode(cleaned).includes('AlicePhone'),
    same: cleaned.length === withExif.length,
    sentSize: now.size,
    sentMake: new TextDecoder('latin1').decode(sent).includes('AlicePhone'),
    lossless: was.data === now.data,
  };
})()`);
ok(pastedPhoto.size === '20x30' && !pastedPhoto.make && pastedPhoto.same,
  `a photo cleaned in place still decodes, upright, without its maker (${JSON.stringify(pastedPhoto)})`);
ok(pastedPhoto.sentSize === '20x30' && !pastedPhoto.sentMake && pastedPhoto.lossless,
  'a JPEG sent on its own loses its metadata without losing a pixel, and stays upright');

// A WebP is cleaned chunk by chunk, not re-encoded — re-encoding is what
// used to turn an animated sticker into its first frame. Built here from a
// real WebP, wrapped the way phones and editors write it, with EXIF and XMP.
const webpCheck = await alice.eval(`(async () => {
  const c = document.createElement('canvas'); c.width = 24; c.height = 16;
  c.getContext('2d').fillRect(0, 0, 12, 8);
  const plain = new Uint8Array(await (await new Promise((r) => c.toBlob(r, 'image/webp'))).arrayBuffer());
  if (String.fromCharCode(...plain.subarray(0, 4), ...plain.subarray(8, 12)) !== 'RIFFWEBP') return { skipped: true };
  const enc = new TextEncoder();
  const chunk = (type, data) => {
    const out = new Uint8Array(8 + data.length + (data.length & 1));
    out.set(enc.encode(type)); new DataView(out.buffer).setUint32(4, data.length, true); out.set(data, 8);
    return out;
  };
  // Whatever the encoder wrote — a plain VP8 or an extended file — gains an
  // extended header saying it has EXIF and XMP, and the two chunks.
  let chunks = plain.slice(12);
  if (String.fromCharCode(...chunks.subarray(0, 4)) === 'VP8X') chunks[8] |= 0x0c;
  else {
    const vp8x = new Uint8Array(10); vp8x[0] = 0x0c; vp8x[4] = 23; vp8x[7] = 15;
    chunks = new Uint8Array([...chunk('VP8X', vp8x), ...chunks]);
  }
  const parts = [enc.encode('WEBP'), chunks,
    chunk('EXIF', enc.encode('MM\\0*AlicePhone-maker')), chunk('XMP ', enc.encode('<x:xmpmeta>Alice Example</x:xmpmeta>'))];
  const body = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0; for (const p of parts) { body.set(p, at); at += p.length; }
  const file = new Uint8Array(8 + body.length);
  file.set(enc.encode('RIFF')); new DataView(file.buffer).setUint32(4, body.length, true); file.set(body, 8);
  const { scrubImage } = await import('/js/scrub.js');
  const out = new Uint8Array(await (await scrubImage(new File([file], 'sticker.webp', { type: 'image/webp' }))).arrayBuffer());
  const bitmap = await createImageBitmap(new Blob([out], { type: 'image/webp' }));
  return { size: bitmap.width + 'x' + bitmap.height, alice: new TextDecoder().decode(out).includes('Alice'),
    vp8Kept: new TextDecoder('latin1').decode(out).includes(new TextDecoder('latin1').decode(plain.subarray(20, 60))) };
})()`);
if (webpCheck?.skipped) console.log('  - WebP chunk cleaning: this browser cannot write a WebP to start from, skipped');
else ok(webpCheck.size === '24x16' && !webpCheck.alice && webpCheck.vp8Kept,
  `a WebP loses its EXIF and XMP without being re-encoded, and still decodes (${JSON.stringify(webpCheck)})`);

// A real AVIF exercises conversion to JPEG. A PNG disguised as HEIC must be
// refused by the signature check, rather than relying on the decoder's sniffing.
const pick = (peer, make, name, type) => peer.eval(`(async () => {
  const blob = await (${make})();
  const input = document.querySelector('#file-input');
  const dt = new DataTransfer();
  dt.items.add(new File([blob], ${JSON.stringify(name)}, { type: ${JSON.stringify(type)} }));
  input.files = dt.files;
  input.dispatchEvent(new Event('change', { bubbles: true }));
  return true;
})()`);
const pngMaker = `async () => {
  const c = document.createElement('canvas'); c.width = 30; c.height = 20;
  c.getContext('2d').fillRect(0, 0, 10, 10);
  return new Promise((r) => c.toBlob(r, 'image/png'));
}`;
await alice.eval(`window.__asked = []; window.confirm = (q) => { window.__asked.push(q); return true; }; true`);
await pick(alice, pngMaker, 'mislabeled.heic', 'image/heic');
await sleep(500);
ok(!(await bob.receivedFiles()).some((f) => f.name === 'mislabeled.jpg' || f.name === 'mislabeled.heic')
  && (await alice.eval(`window.__asked.length`)) === 0,
  'a PNG labelled HEIC is refused without being reported as cleaned or sent as an original');
const avif = readFileSync(new URL('./vectors/photo.avif', import.meta.url)).toString('base64');
const avifMaker = `async () => new Blob([Uint8Array.from(atob(${JSON.stringify(avif)}), (c) => c.charCodeAt(0))])`;
await pick(alice, avifMaker, 'sunset.avif', 'image/avif');
const converted = await waitFor(async () => (await bob.receivedFiles()).find((f) => f.name === 'sunset.jpg') || false,
  { timeout: 20000 });
ok(converted, `a real AVIF photo leaves as a clean JPEG under its own name (${JSON.stringify(converted)})`);
// One the browser cannot read is not sent as though it were clean: the
// person is asked, and nothing goes unless they agree.
await alice.eval(`window.__asked = []; window.confirm = (q) => { window.__asked.push(q); return false; }; true`);
// A HEIC container signature with no decodable image: select the intended
// decoder, which must fail and ask before sending the original.
const unreadableHeic = `async () => new Blob([new Uint8Array([
  0,0,0,24, 102,116,121,112, 104,101,105,99, 0,0,0,0, 104,101,105,99, 109,105,102,49,
])])`;
await pick(alice, unreadableHeic, 'IMG_0001.heic', 'image/heic');
await sleep(1500);
const askedNo = await alice.eval(`window.__asked.length`);
ok(askedNo === 1 && !(await bob.receivedFiles()).some((f) => f.name === 'IMG_0001.heic'),
  'an unreadable HEIC asks first, and is not sent when declined');
await alice.eval(`window.confirm = () => true; true`);
await pick(alice, unreadableHeic, 'IMG_0002.heic', 'image/heic');
ok(await waitFor(async () => (await bob.receivedFiles()).some((f) => f.name === 'IMG_0002.heic'), { timeout: 20000 }),
  'and goes as it is when the person agrees');
const noteOf = (peer, name) => peer.eval(`(() => {
  const bubble = [...document.querySelectorAll('.msg.mine')].find((m) => m.querySelector('.file-name')?.textContent === ${JSON.stringify(name)});
  return bubble?.querySelector('.file-note')?.textContent ?? null;
})()`);
ok(/with its metadata/.test(await noteOf(alice, 'IMG_0002.heic') || ''),
  'and the sender is told, under their copy, that it went with its metadata');

// An office document goes with its author and company emptied out. Under a
// kilobyte the size is shown to the byte, so the receiver showing exactly
// the size the scrubber gives here proves the cleaned copy is what left.
const plan = zip([
  { name: '[Content_Types].xml', data: '<Types/>' },
  { name: 'word/document.xml', data: '<w:document>Meet at six.</w:document>' },
  { name: 'docProps/core.xml', data: `<cp:coreProperties><dc:creator>Alice Example</dc:creator><dc:description>${'x'.repeat(900)}</dc:description></cp:coreProperties>`, deflate: false },
]);
const planClean = await scrubFile(new File([plan], 'Plan.docx', { type: '' }));
await pick(alice, `async () => new Blob([Uint8Array.from(atob(${JSON.stringify(plan.toString('base64'))}), (c) => c.charCodeAt(0))])`,
  'Plan.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
const planGot = await waitFor(async () => (await bob.receivedFiles()).find((f) => f.name === 'Plan.docx') || false,
  { timeout: 20000 });
ok(planGot && planClean.size < 1024 && plan.length > 1024 && planGot.size === `${planClean.size} B`,
  `a Word document arrives under its own name with its properties emptied (${planGot?.size} of ${plan.length} B)`);
ok(/without metadata/.test(await noteOf(alice, 'Plan.docx') || '') && (await noteOf(bob, 'Plan.docx')) === null,
  'the sender sees it left without metadata; the receiver is shown no claim it cannot check');

// A signed PDF would have its signature broken by any change: the person is
// asked, in their words, and nothing goes when they decline.
await alice.eval(`window.__asked = []; window.confirm = (q) => { window.__asked.push(q); return false; }; true`);
await pick(alice, `async () => new Blob(['%PDF-1.7\\n1 0 obj << /Type /Sig /ByteRange [0 1 2 3] >> endobj\\n%%EOF\\n'])`,
  'Signed contract.pdf', 'application/pdf');
await sleep(1500);
const signedAsk = await alice.eval(`window.__asked`);
ok(signedAsk.length === 1 && /signed/i.test(signedAsk[0]) && !(await bob.receivedFiles()).some((f) => f.name === 'Signed contract.pdf'),
  `a signed PDF asks before its signature is broken, and stays when declined (${signedAsk[0]})`);
await alice.eval(`window.confirm = () => true; true`);

// Comments and tracked changes are content, but a document that still has
// them waits for the person: take them out and send, send as it is, or not.
const reviewedDoc = zip([
  { name: '[Content_Types].xml', data: '<Types/>' },
  { name: 'word/document.xml', data: '<w:document><w:body><w:p><w:r><w:t xml:space="preserve">Meet at </w:t></w:r><w:ins w:id="1" w:author="Carol Reviewer"><w:r><w:t>six</w:t></w:r></w:ins>' +
    '<w:del w:id="2" w:author="Carol Reviewer"><w:r><w:delText>five</w:delText></w:r></w:del></w:p></w:body></w:document>' },
  { name: 'word/comments.xml', data: '<w:comments><w:comment w:id="0" w:author="Bob $&amp; Jones"><w:p/></w:comment></w:comments>' },
]);
const reviewedClean = await scrubFile(new File([reviewedDoc], 'r.docx', { type: '' }), { removeKept: true });
const reviewedAsIs = await scrubFile(new File([reviewedDoc], 'r.docx', { type: '' }));
const pickReviewed = (name) => pick(alice, `async () => new Blob([Uint8Array.from(atob(${JSON.stringify(reviewedDoc.toString('base64'))}), (c) => c.charCodeAt(0))])`,
  name, 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
const keptShown = () => waitFor(() => alice.eval(`(() => {
  const box = document.querySelector('#kept-ask');
  return box && !box.classList.contains('hidden') && {
    text: document.querySelector('#kept-ask-text').textContent,
    remove: !document.querySelector('#kept-remove').classList.contains('hidden'),
    focused: box.contains(document.activeElement),
  };
})()`), { timeout: 10000 });
const answerKept = (id) => alice.eval(`document.querySelector('#${id}').click(), true`);
const sizeOf = async (name) => (await waitFor(async () => (await bob.receivedFiles()).find((f) => f.name === name) || false, { timeout: 20000 }))?.size;

await pickReviewed('Review draft.docx');
const asked = await keptShown();
ok(asked && /comments and tracked changes/.test(asked.text) && asked.text.includes('Bob $& Jones') && asked.text.includes('Carol Reviewer')
  && asked.remove && asked.focused,
  `a document with comments and tracked changes waits, naming who made them, with focus in the question (${asked?.text})`);
await answerKept('kept-cancel');
await sleep(1000);
ok(!(await bob.receivedFiles()).some((f) => f.name === 'Review draft.docx')
  && await alice.eval(`[...document.querySelectorAll('.msg.system')].some((m) => /Not sent/.test(m.textContent))`),
  'on "Don’t send" it stays, and the sender is told how to send it without them');

await pickReviewed('Review clean.docx');
await keptShown();
await answerKept('kept-remove');
ok(await sizeOf('Review clean.docx') === `${reviewedClean.size} B` && reviewedClean.kept === undefined && reviewedClean.size !== reviewedAsIs.size,
  'on "Remove them and send" it goes with them taken out');
ok(/comments, tracked changes or hidden text/.test(await noteOf(alice, 'Review clean.docx') || ''),
  'and the sender is told so under their copy');

await pickReviewed('Review as is.docx');
await keptShown();
await answerKept('kept-asis');
ok(await sizeOf('Review as is.docx') === `${reviewedAsIs.size} B`, 'on "Send as it is" it goes cleaned of metadata, with them left in');

// A PDF's comments and a redaction never applied are put the same way; a
// redaction cannot be taken out here, so that choice is not offered.
await pick(alice, `async () => new Blob(['%PDF-1.7\\n1 0 obj << /Type /Annot /Subtype /Highlight /T (alice) >> endobj\\n2 0 obj << /Subtype /Redact /T (Legal) >> endobj\\n%%EOF\\n'])`,
  'Annotated.pdf', 'application/pdf');
const pdfAsked2 = await keptShown();
ok(pdfAsked2 && /comments and redactions that were marked but never applied/.test(pdfAsked2.text) && /alice, Legal|Legal, alice/.test(pdfAsked2.text) && !pdfAsked2.remove,
  `a PDF with comments and an unapplied redaction waits, without offering to remove what it cannot (${pdfAsked2?.text})`);
await alice.eval(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })), true`);
await sleep(1000);
ok(await alice.eval(`document.querySelector('#kept-ask').classList.contains('hidden')`) && !(await bob.receivedFiles()).some((f) => f.name === 'Annotated.pdf'),
  'and Escape closes the question without sending');

// The name is peer-controlled text and reaches the DOM. Under Trusted Types a
// markup-shaped name must arrive as literal characters, not as elements.
const nastyName = '<img src=x onerror=alert(1)>.txt';
ok(await alice.sendFile(nastyName, 'small'), 'peer A sends a file with a markup-shaped name');
const nasty = await waitFor(async () => {
  const files = await bob.receivedFiles();
  return files.find((f) => f.name === nastyName) || false;
}, { timeout: 30000 });
ok(nasty, 'the hostile filename arrives as text, not markup');
ok(await bob.eval(`!document.querySelector('#messages img[src="x"]')`),
  'no element was created from the filename');

// A socket error mid-conversation, with the login still valid, must leave
// the conversation on screen. It used to rerun the boot-time check, which on
// a good session showed the landing page — the room vanished mid-sentence.
await alice.eval(`window.__sockets.at(-1).onerror(new Event('error')); true`);
await sleep(1500);
ok(await alice.eval(`!document.querySelector('#chat-wrap').classList.contains('hidden')
  && document.querySelector('#landing').classList.contains('hidden')`),
  'a socket error with a valid login leaves the conversation on screen');

// Losing the server mid-conversation loses nothing already running: the
// session is direct. A is told newcomers cannot arrive, and is not torn down
// to reconnect — a rejoin would be a new peer and a new code to compare.
await alice.eval(`window.__sockets.at(-1).close(); true`);
const lostNote = await waitFor(async () => (await alice.notices()).find((n) => /server connection dropped/i.test(n)) || false,
  { timeout: 5000 });
ok(lostNote, 'losing the server mid-conversation is explained, not shown as a failure');
const afterLoss = 'after the server went ' + suffix;
await bob.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(afterLoss)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await alice.transcript()).includes(afterLoss)),
  'the conversation carries on directly without the server');
ok(await alice.verified(), 'and the session stays verified — nothing was renegotiated');

// The composer takes more than one line: Shift+Enter breaks the line and the
// field grows with it, Enter sends, and the far side shows the break.
const key = (type, k, extra = {}) => cdp.send('Input.dispatchKeyEvent', {
  type, key: k, code: k === 'Enter' ? 'Enter' : `Key${k.toUpperCase()}`,
  windowsVirtualKeyCode: k === 'Enter' ? 13 : k.toUpperCase().charCodeAt(0),
  ...(type === 'keyDown' && k !== 'Enter' ? { text: k } : {}),
  ...(type === 'keyDown' && k === 'Enter' ? { text: '\r' } : {}),
  ...extra,
}, alice.sessionId);
const press = async (k, extra) => { await key('keyDown', k, extra); await key('keyUp', k, extra); };
await alice.eval(`document.querySelector('#msg-input').focus(); true`);
const oneLine = await alice.eval(`document.querySelector('#msg-input').offsetHeight`);
await press('a');
await press('Enter', { modifiers: 8 }); // Shift
await press('b');
const composed = await alice.eval(`({ value: document.querySelector('#msg-input').value,
  height: document.querySelector('#msg-input').offsetHeight })`);
ok(composed.value === 'a\nb', `Shift+Enter starts a new line instead of sending (${JSON.stringify(composed.value)})`);
ok(composed.height > oneLine, `the field grows with the second line (${oneLine}px → ${composed.height}px)`);
await press('Enter');
const twoLines = await waitFor(() => bob.eval(`(() => {
  const el = [...document.querySelectorAll('.msg-text')].find((n) => n.textContent === 'a\\nb');
  return el ? el.getClientRects().length && el.getBoundingClientRect().height > parseFloat(getComputedStyle(el).lineHeight) * 1.5 : false;
})()`), { timeout: 10000 });
ok(twoLines, 'Enter sends it, and it arrives on two lines');
ok(await alice.eval(`document.querySelector('#msg-input').value === ''
  && document.querySelector('#msg-input').offsetHeight === ${oneLine}`), 'the field empties back to one line');

// Addresses become links, safely: elements rather than markup, http(s) only,
// the visible text is the address, and the sentence's full stop stays out.
const linkText = 'see https://example.com/a?b=1. not javascript:alert(1) nor <a href=x>y</a>';
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(linkText)};
  document.querySelector('#send-btn').click(); true
`);
const links = await waitFor(() => bob.eval(`(() => {
  const bubble = [...document.querySelectorAll('.msg-text')].find((n) => n.textContent === ${JSON.stringify(linkText)});
  return bubble && [...bubble.querySelectorAll('a')].map((a) => ({ href: a.getAttribute('href'), text: a.textContent, rel: a.rel, target: a.target }));
})()`), { timeout: 10000 });
ok(links && links.length === 1 && links[0].href === 'https://example.com/a?b=1' && links[0].text === 'https://example.com/a?b=1',
  `exactly the web address becomes a link (${JSON.stringify(links)})`);
ok(links && /noopener/.test(links[0].rel) && /noreferrer/.test(links[0].rel) && links[0].target === '_blank',
  'and it opens apart from this page, sending no referrer');

// A pasted screenshot goes out as an attachment, not as nothing.
await alice.eval(`(async () => {
  const canvas = new OffscreenCanvas(20, 10);
  canvas.getContext('2d').fillRect(0, 0, 20, 10);
  const blob = await canvas.convertToBlob({ type: 'image/png' });
  const data = new DataTransfer();
  data.items.add(new File([blob], 'Screenshot 2026-10-15 at 10.11.12.png', { type: 'image/png' }));
  document.querySelector('#msg-input').dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
  return true;
})()`);
const pasted = await waitFor(() => bob.eval(`(() => {
  const link = [...document.querySelectorAll('.file-download')].find((a) => a.getAttribute('download') === 'photo.png');
  return !!link && !!link.closest('.file-msg').querySelector('.file-preview-img');
})()`), { timeout: 20000 });
ok(pasted, 'a pasted screenshot arrives as an image, under a neutral name');

// Copying from a word processor puts a picture of the selection beside the
// text. That is a text paste, and must not send the picture.
const before = await bob.eval(`document.querySelectorAll('.file-msg').length`);
await alice.eval(`(async () => {
  const canvas = new OffscreenCanvas(20, 10);
  canvas.getContext('2d').fillRect(0, 0, 20, 10);
  const blob = await canvas.convertToBlob({ type: 'image/png' });
  const data = new DataTransfer();
  data.setData('text/plain', 'quarterly numbers');
  data.items.add(new File([blob], 'image.png', { type: 'image/png' }));
  document.querySelector('#msg-input').dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
  return true;
})()`);
await sleep(2500);
ok(await bob.eval(`document.querySelectorAll('.file-msg').length`) === before,
  'pasting text that comes with a picture of itself sends no picture');

// A bracket that closes one inside the address belongs to it.
const wiki = 'read https://en.wikipedia.org/wiki/Foo_(bar) (and https://example.org/x).';
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(wiki)};
  document.querySelector('#send-btn').click(); true
`);
const wikiLinks = await waitFor(() => bob.eval(`(() => {
  const bubble = [...document.querySelectorAll('.msg-text')].find((n) => n.textContent === ${JSON.stringify(wiki)});
  return bubble && [...bubble.querySelectorAll('a')].map((a) => a.textContent);
})()`), { timeout: 10000 });
ok(JSON.stringify(wikiLinks) === JSON.stringify(['https://en.wikipedia.org/wiki/Foo_(bar)', 'https://example.org/x']),
  `brackets: kept inside an address, dropped around one (${JSON.stringify(wikiLinks)})`);

// A lookalike host is shown as what it is. "аpple.com" below begins with a
// Cyrillic а; the link must not read as apple.com.
const homograph = 'login at https://\u0430pple.com/account now';
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(homograph)};
  document.querySelector('#send-btn').click(); true
`);
const spoof = await waitFor(() => bob.eval(`(() => {
  const a = [...document.querySelectorAll('.msg-link')].find((l) => l.getAttribute('href').includes('xn--'));
  return a && { text: a.textContent, href: a.getAttribute('href') };
})()`), { timeout: 10000 });
ok(spoof && spoof.text === spoof.href && spoof.text.includes('xn--pple'),
  `a lookalike host is shown in punycode, not as the name it imitates (${spoof?.text})`);

// A user name before an @ reads as the host and is not where the link goes.
const userinfo = 'pay at https://bank.example@elsewhere.example/login ok';
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(userinfo)};
  document.querySelector('#send-btn').click(); true
`);
const disguised = await waitFor(() => bob.eval(`(() => {
  const bubble = [...document.querySelectorAll('.msg-text')].find((n) => n.textContent === ${JSON.stringify(userinfo)});
  return bubble && { links: bubble.querySelectorAll('a').length };
})()`), { timeout: 10000 });
ok(disguised && disguised.links === 0,
  `a link disguised with a user name is left as plain text (${JSON.stringify(disguised)})`);

// A voice note is named for what it is, not for when it was made: a
// timestamped name handed the other side the sender's clock to the
// millisecond.
await alice.eval(`document.querySelector('#record-btn').click(); true`);
const recHint = await waitFor(() => alice.eval(
  `document.querySelector('.chat-footer.recording') && document.querySelector('#msg-input').placeholder`), { timeout: 10000 });
ok(/🔴/.test(recHint || ''), `recording is visible while the microphone is live (${recHint || 'no sign'})`);
await sleep(1200);
await alice.eval(`document.querySelector('#record-btn').click(); true`);
const voice = await waitFor(() => bob.eval(`(() => {
  const link = [...document.querySelectorAll('.file-download')]
    .find((a) => /^voice/.test(a.getAttribute('download')));
  return link && { name: link.getAttribute('download'),
    label: link.closest('.file-msg').querySelector('.file-name').textContent };
})()`), { timeout: 30000 });
ok(voice && /^voice\.(webm|ogg|m4a)$/.test(voice.name), `a voice note carries no timestamp (${voice?.name})`);
ok(voice && voice.label === '🎙️ Voice message', `and is shown as a voice message (${voice?.label})`);
ok(await alice.eval(`!document.querySelector('.chat-footer.recording')
  && document.querySelector('#msg-input').placeholder !== ''
  && !/🔴/.test(document.querySelector('#msg-input').placeholder)`),
  'the recording sign clears once the note is sent');

// Stopping sends, so a recording needs a way to be thrown away: the discard
// button ends the microphone at once and nothing reaches the other side.
const voicesAtBob = () => bob.eval(`[...document.querySelectorAll('.file-download')]
  .filter((a) => /^voice/.test(a.getAttribute('download'))).length`);
const voicesBefore = await voicesAtBob();
await alice.eval(`(() => {
  const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getUserMedia = async (c) => (window.__mic = await real(c));
  document.querySelector('#record-btn').click();
  return true;
})()`);
ok(await waitFor(() => alice.eval(`!!document.querySelector('.chat-footer.recording')
  && !document.querySelector('#rec-cancel-btn').classList.contains('hidden')`), { timeout: 10000 }),
  'while recording, a discard button is offered');
await sleep(800);
await alice.eval(`document.querySelector('#rec-cancel-btn').click(); true`);
const discarded = await alice.eval(`({
  live: window.__mic.getTracks().some((tr) => tr.readyState === 'live'),
  recording: !!document.querySelector('.chat-footer.recording'),
  hidden: document.querySelector('#rec-cancel-btn').classList.contains('hidden'),
  note: [...document.querySelectorAll('.msg.system')].some((n) => /discarded/.test(n.textContent)),
})`);
ok(!discarded.live && !discarded.recording && discarded.hidden && discarded.note,
  `discarding ends the microphone and says nothing was sent (${JSON.stringify(discarded)})`);
await sleep(2500);
ok(await voicesAtBob() === voicesBefore, 'and no voice note reaches the other side');

// Two taps while the microphone prompt is open must not open two streams:
// the first would be orphaned, live, with no button left to stop it.
await alice.eval(`(() => {
  const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  window.__mics = [];
  navigator.mediaDevices.getUserMedia = (c) => new Promise((resolve) => setTimeout(async () => {
    const stream = await real(c);
    window.__mics.push(stream);
    resolve(stream);
  }, 800));
  window.__restoreGum = () => { navigator.mediaDevices.getUserMedia = real; };
  document.querySelector('#record-btn').click();
  document.querySelector('#record-btn').click();
  return true;
})()`);
await waitFor(() => alice.eval(`!!document.querySelector('.chat-footer.recording')`), { timeout: 10000 });
await sleep(1200);
await alice.eval(`document.querySelector('#rec-cancel-btn').click(); window.__restoreGum(); true`);
const mics = await alice.eval(`window.__mics.map((m) => m.getTracks().some((tr) => tr.readyState === 'live'))`);
ok(mics.length === 1 && !mics[0], `a double tap opens one microphone, and discard ends it (${JSON.stringify(mics)})`);


// ── Second session: a saved contact must not need a new comparison ──
// Fresh pages in the same browser contexts, so cookies and the pinned identity
// survive exactly as they would for a returning user.
//
// B is recording when A goes. The record button is also the stop button and
// is disabled once nobody verified is left, so the microphone must not be
// left running with no way to end it.
await bob.eval(`(() => {
  const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getUserMedia = async (c) => (window.__mic = await real(c));
  document.querySelector('#record-btn').click();
  return true;
})()`);
ok(await waitFor(() => bob.eval(`!!document.querySelector('.chat-footer.recording')`), { timeout: 10000 }),
  'B is recording a voice note');
await alice.goto(BASE + '/');
const orphaned = await waitFor(() => bob.eval(`(() => {
  const note = [...document.querySelectorAll('.msg.system')].find((n) => /nobody verified/.test(n.textContent));
  return note && {
    live: window.__mic.getTracks().some((tr) => tr.readyState === 'live'),
    recording: !!document.querySelector('.chat-footer.recording'),
  };
})()`), { timeout: 20000 });
ok(orphaned && !orphaned.live && !orphaned.recording,
  `when the peer leaves mid-recording the microphone stops and the reason is shown (${JSON.stringify(orphaned)})`);
// Left alone, B reads who went and what the room is waiting for now.
const leftNote = await waitFor(async () => (await bob.notices()).find((line) => line.includes('👋')) || false,
  { timeout: 15000 });
ok(leftNote && /^👋 \S.* (left the room|disconnected)$/.test(leftNote), `the departure names who left, first (${leftNote})`);
ok(await waitFor(() => bob.eval(`document.querySelector('#msg-input').placeholder === 'Waiting for someone to join…'`)),
  'the disabled message field says it is waiting for someone, not "Type a message"');
await bob.goto(BASE + '/');
await waitFor(() => alice.eval(`!document.querySelector('#landing').classList.contains('hidden')`));
await waitFor(() => bob.eval(`!document.querySelector('#landing').classList.contains('hidden')`));

await chooseDirectTransport(alice);
await chooseDirectTransport(bob);
await alice.eval(`document.querySelector('#create-room').click(); true`);
const room2 = await waitFor(async () => {
  const code = await alice.eval(`document.querySelector('#room-code').textContent`);
  return code && code.length === 24 ? code : false;
});
await bob.eval(`
  document.querySelector('#room-code-input').value = ${JSON.stringify(room2)};
  document.querySelector('#join-room').click(); true
`);
ok(await waitFor(() => bob.inChat()), 'the saved contacts reconnect in a new room');

const autoA = await waitFor(() => alice.verified(), { timeout: 30000 });
const autoB = await waitFor(() => bob.verified(), { timeout: 30000 });
ok(autoA && autoB,
  'a recognised contact unlocks without anyone comparing a code again');

const secret2 = 'second session ' + suffix;
await alice.eval(`
  document.querySelector('#msg-input').value = ${JSON.stringify(secret2)};
  document.querySelector('#send-btn').click(); true
`);
ok(await waitFor(async () => (await bob.transcript()).includes(secret2)),
  'the reconnected pair exchanges messages');

// ── Reading back ──
// Someone scrolled up to read was pulled to the end by every new line, and a
// message burning down there burned out of view.
await alice.eval(`(() => {
  const ttl = document.querySelector('#ttl-select');
  ttl.value = '0'; ttl.dispatchEvent(new Event('change'));
  return true;
})()`);
for (let i = 0; i < 30; i++) {
  await alice.eval(`
    document.querySelector('#msg-input').value = ${JSON.stringify('filler ' + i + ' ' + suffix)};
    document.querySelector('#send-btn').click(); true
  `);
}
ok(await waitFor(async () => (await bob.transcript()).includes('filler 29 ' + suffix)), 'a long conversation arrives');
await bob.eval(`document.querySelector('#messages').scrollTop = 0; true`);
await sleep(300);
const offView = 'out of view ' + suffix;
await alice.sendBurning(offView);
ok(await waitFor(async () => (await bob.transcript()).includes(offView)), 'a burning message arrives while B reads back');
const held = await bob.eval(`({
  top: document.querySelector('#messages').scrollTop,
  pill: !document.querySelector('#jump-new').classList.contains('hidden'),
})`);
ok(held.top < 50 && held.pill, `B stays where they were reading, with a button to the new message (${JSON.stringify(held)})`);
await sleep(5000);
ok((await bob.transcript()).includes(offView), 'and it does not burn out of view');
await bob.eval(`document.querySelector('#jump-new').click(); true`);
ok(await waitFor(() => bob.eval(`document.querySelector('#jump-new').classList.contains('hidden')`)),
  'the button goes once the end is reached');
ok(await waitFor(async () => !(await bob.transcript()).includes(offView), { timeout: 15000 }),
  'and the message burns once it has been seen');

// ── The end of the conversation stays in view ──
// A picture takes its height only once decoded, after the log has already
// scrolled to it, and half of it was left below the screen. A phone's
// keyboard shrinks the log from the bottom, and the latest message went
// behind it. Whoever was reading at the end now stays there.
const shortOfEnd = () => bob.eval(`(() => {
  const log = document.querySelector('#messages');
  return Math.round(log.scrollHeight - log.scrollTop - log.clientHeight);
})()`);
await alice.eval(`(() => {
  const burn = document.querySelector('#burn-toggle');
  if (burn.checked) burn.click();
  const ttl = document.querySelector('#ttl-select');
  ttl.value = '0';
  ttl.dispatchEvent(new Event('change'));
  return true;
})()`);
await bob.eval(`(() => { const log = document.querySelector('#messages'); log.scrollTop = log.scrollHeight; return true; })()`);
// A queued scroll may arrive after image layout changes but before its load
// handler. Force that order so the test also catches the race on fast runners.
await bob.eval(`(() => {
  const log = document.querySelector('#messages');
  const beforePreview = (event) => {
    if (!event.target.matches?.('.file-preview-img') || event.target.alt !== 'tall.png') return;
    log.removeEventListener('load', beforePreview, true);
    log.dispatchEvent(new Event('scroll'));
  };
  log.addEventListener('load', beforePreview, true);
  return true;
})()`);
await alice.sendGeneratedImage(300, 900, 'tall.png');
ok(await waitFor(() => bob.eval(`(() => {
  const last = [...document.querySelectorAll('.msg.theirs .file-preview-img')].at(-1);
  return !!last && last.complete && last.naturalHeight === 900;
})()`), { timeout: 40000 }), 'a tall picture arrives');
await sleep(300);
const short = await shortOfEnd();
ok(short < 4, `once it is drawn, the conversation still ends at it (${short}px short)`);
await cdp.send('Emulation.setDeviceMetricsOverride', { width: 800, height: 380, deviceScaleFactor: 1, mobile: false }, bob.sessionId);
await sleep(500);
const shortAfter = await shortOfEnd();
await cdp.send('Emulation.clearDeviceMetricsOverride', {}, bob.sessionId);
ok(shortAfter < 4, `and when the window shrinks, as a keyboard makes it, the end stays in view (${shortAfter}px short)`);

await bob.eval(`document.querySelector('#messages').scrollTop = 0; true`);
await sleep(200);
await alice.sendGeneratedImage(300, 1000, 'readback.png');
ok(await waitFor(() => bob.eval(`!!document.querySelector('.msg.theirs img[alt="readback.png"]')`),
  { timeout: 40000 }), 'a picture arrives while the reader is higher in the conversation');
// Preview loading is lazy. Request this offscreen decode explicitly rather
// than depending on the browser's distance and network heuristics.
await bob.eval(`document.querySelector('.msg.theirs img[alt="readback.png"]').loading = 'eager'; true`);
ok(await waitFor(() => bob.eval(`(() => {
  const last = document.querySelector('.msg.theirs img[alt="readback.png"]');
  return !!last && last.complete && last.naturalHeight === 1000;
})()`), { timeout: 40000 }), 'the offscreen preview decodes when explicitly requested');
await sleep(300);
ok(await bob.eval(`document.querySelector('#messages').scrollTop < 50
  && !document.querySelector('#jump-new').classList.contains('hidden')`),
  'loading it leaves the reader in place, with the new-message button');

// ── Back ──
// A conversation lives only in the page; back, or a phone's edge swipe, used
// to end it at a touch. Now it closes what is open, then asks again.
await bob.eval(`(() => {
  const own = [...document.querySelectorAll('.msg.theirs')].at(-1);
  own.querySelector('.msg-reply').click();
  history.back();
  return true;
})()`);
ok(await waitFor(() => bob.eval(`document.querySelector('#reply-bar').classList.contains('hidden')`)),
  'back first closes a reply being written');
ok(await bob.inChat(), 'and stays in the room');
await bob.eval(`history.back(); true`);
ok(await waitFor(async () => (await bob.notices()).some((l) => /back again/i.test(l))),
  'back in the room asks for a second press before leaving');
ok(await bob.inChat(), 'without leaving yet');
await sleep(3500);
await bob.eval(`history.back(); true`);
await sleep(800);
ok(await bob.inChat(), 'a second press long after the first only asks again');
await bob.eval(`history.back(); true`);
await sleep(300);
await bob.eval(`history.back(); true`).catch(() => {});
ok(await waitFor(async () => (await alice.notices()).some((l) => l.includes('👋')), { timeout: 20000 }),
  'two presses in quick succession leave');

ok(alice.errors.length === 0 && bob.errors.length === 0,
  `no uncaught exceptions in either peer${
    [...alice.errors, ...bob.errors].length ? ': ' + [...alice.errors, ...bob.errors][0] : ''}`);

cdp.close();
cleanup();
console.log(failures === 0 ? '\nALL PASS ✅' : `\n${failures} FAILURE(S) ❌`);
process.exit(failures === 0 ? 0 : 1);
