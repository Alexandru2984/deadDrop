/**
 * Can this be used without a mouse, and without seeing it?
 *
 *   DD_URL=… DD_INVITE=… node test/browser.a11y.mjs
 *
 * Checked in a browser rather than by reading the markup, because the answer
 * depends on what the accessibility tree ends up containing — which is the
 * product of the HTML, the translations applied at runtime, and whatever the app
 * does to the DOM afterwards. A label that exists in the source and never gets
 * applied is not a label.
 *
 * The failure this guards against is quiet: every control on the chat screen is
 * an emoji, and an emoji with no accessible name is announced by its Unicode
 * name. The panic button — which wipes the tab and logs you out — was announced
 * as "skull".
 */

import { chooseDirectTransport, Peer, launchBrowser, waitFor, sleep } from './lib/browser.mjs';

const BASE = process.env.DD_URL || 'http://127.0.0.1:8100';
const INVITE = process.env.DD_INVITE || '';
const PASS = 'a11y-test-passphrase-2208';

let failures = 0;
const ok = (c, m) => { if (c) console.log('  ✓', m); else { console.error('  ✗', m); failures++; } };

if (!INVITE) {
  console.error('a11y: set DD_INVITE');
  process.exit(1);
}

const suffix = Math.floor(Math.random() * 1e6);
console.log(`Accessibility check against ${BASE}`);
const { cdp, cleanup } = await launchBrowser('a11y');
const peer = await Peer.open(cdp, 'a11y');
await peer.goto(BASE + '/');

/**
 * Every visible interactive element and the name a screen reader would use.
 * aria-label wins; then the text content; then title, which several readers do
 * not announce at all and which no touch user can reach.
 */
const controls = () => peer.eval(`
  (() => {
    const visible = (el) => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden';
    };
    return [...document.querySelectorAll('button, a[href], input, select, textarea')]
      .filter(visible)
      .map((el) => {
        // The name a reader would use, in the order the accessible-name
        // algorithm resolves it. A control wrapped in a label takes the
        // label's text, which is why reading the element alone is not enough.
        const labelled = el.getAttribute('aria-labelledby');
        const byId = labelled && document.getElementById(labelled);
        const wrapping = el.closest('label');
        const forAttr = el.id && document.querySelector(\`label[for="\${el.id}"]\`);
        return {
          id: el.id || el.className || el.tagName.toLowerCase(),
          tag: el.tagName.toLowerCase(),
          aria: el.getAttribute('aria-label') || '',
          labelled: (byId?.textContent || wrapping?.textContent || forAttr?.textContent || '').trim(),
          text: (el.textContent || '').trim(),
          placeholder: el.getAttribute('placeholder') || '',
          title: el.getAttribute('title') || '',
        };
      });
  })()
`);

/** A name that is not the element's own icon. */
const named = (c) => {
  const name = c.aria || c.labelled
    || (c.tag === 'input' ? c.placeholder : c.text);
  if (!name) return false;
  // An emoji-only name is the failure this exists to catch.
  return /[a-z0-9]/i.test(name.replace(/[\p{Extended_Pictographic}️]/gu, ''));
};

console.log('\nsign-in page');
let list = await controls();
let unnamed = list.filter((c) => !named(c));
ok(unnamed.length === 0,
  `every control has a name that is not just an icon${unnamed.length ? ': ' + unnamed.map((c) => c.id).join(', ') : ` (${list.length} checked)`}`);

// The whole page has to be reachable from the keyboard, in order.
const tabOrder = await peer.eval(`
  (() => {
    const focusable = [...document.querySelectorAll(
      'button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])')]
      .filter((el) => el.offsetParent !== null && !el.disabled);
    return focusable.filter((el) => el.tabIndex < 0).map((el) => el.id || el.className);
  })()
`);
ok(tabOrder.length === 0,
  `nothing visible is removed from the tab order${tabOrder.length ? ': ' + tabOrder.join(', ') : ''}`);

ok(await peer.eval(`
  (() => {
    const el = document.querySelector('#auth-user');
    el.focus();
    const s = getComputedStyle(el, ':focus-visible');
    return document.activeElement === el;
  })()
`), 'focus can be placed on the first field');

console.log('\nchat screen');
ok(await peer.register(`zz_ax_${suffix}`, INVITE, PASS), 'an account is registered');
console.log('\nkeyboard');

// The account panel belongs to the landing page, so this runs before a room is
// opened. Getting that wrong is how the first version of this test 'found' a
// bug that was its own: it clicked a button the chat screen had hidden.
const press = (key) => peer.eval(`
  (() => {
    window.dispatchEvent(new KeyboardEvent('keydown', { key: ${JSON.stringify(key)}, bubbles: true }));
    return true;
  })()
`);
const openPanel = () => peer.eval(`
  (() => { const b = document.querySelector('#settings-btn'); b.focus(); b.click(); return true; })()
`);

// Opening a dialog has to take focus with it. Without that, the next Tab walks
// through the page underneath — operating controls the user cannot see.
await openPanel();
ok(await waitFor(() => peer.eval(
  `!document.querySelector('#account-panel').classList.contains('hidden')`)),
  'the account panel opens');
ok(await peer.eval(`document.querySelector('#account-panel').contains(document.activeElement)`),
  'focus moves into it');

await press('Escape');
ok(await waitFor(() => peer.eval(
  `document.querySelector('#account-panel').classList.contains('hidden')`)),
  'Escape closes it');
ok(await peer.eval(`document.activeElement === document.querySelector('#settings-btn')`),
  'and focus returns to what opened it');

// The trap this replaces: Escape was the panic gesture, so a user dismissing a
// dialog the ordinary way was pressing the button that wipes their session.
await openPanel();
await waitFor(() => peer.eval(`!document.querySelector('#account-panel').classList.contains('hidden')`));
for (let i = 0; i < 3; i++) await press('Escape');
ok(await waitFor(() => peer.eval(
  `!document.querySelector('#landing').classList.contains('hidden')`)),
  'dismissing a dialog with Escape never counts toward the panic wipe');

await chooseDirectTransport(peer);
await peer.eval(`document.querySelector('#create-room').click(); true`);
ok(await waitFor(() => peer.inChat()), 'a room opens');

list = await controls();
unnamed = list.filter((c) => !named(c));
ok(unnamed.length === 0,
  `every chat control has a real name${unnamed.length ? ': ' + unnamed.map((c) => `${c.id} (${c.text})`).join(', ') : ` (${list.length} checked)`}`);

// The panic button is the specific one worth naming here: it wipes the tab, and
// it used to announce as its own emoji.
const panic = list.find((c) => c.id === 'panic-btn');
ok(panic && /panic/i.test(panic.aria), `the panic button says what it does ("${panic?.aria}")`);

console.log('\nannouncements');
ok(await peer.eval(`document.querySelector('#messages')?.getAttribute('role') === 'log'`),
  'the transcript is a log region, so arriving messages are announced');
ok(await peer.eval(`document.querySelector('#messages')?.getAttribute('aria-live') === 'polite'`),
  'and announced without interrupting');
ok(await peer.eval(`document.querySelector('#status')?.getAttribute('role') === 'status'`),
  'connection state changes are announced');
ok(await peer.eval(`['call-recovery-announcement', 'device-status', 'contact-backup-status']
  .every((id) => document.getElementById(id)?.getAttribute('role') === 'status')`),
  'recovery, devices and backup have polite status announcements');
ok(await peer.eval(`['call-camera', 'call-microphone', 'contact-backup-pass', 'contact-backup-file']
  .every((id) => document.getElementById(id)?.labels?.[0]?.textContent.trim())`),
  'device and backup fields have visible labels');

console.log('\noverlays');
for (const [id, role] of [['qr-verify', 'dialog'], ['incoming-call', 'alertdialog'],
  ['call-overlay', 'dialog'], ['account-panel', 'dialog']]) {
  const got = await peer.eval(`document.querySelector('#${id}')?.getAttribute('role')`);
  const label = await peer.eval(`document.querySelector('#${id}')?.getAttribute('aria-label') || ''`);
  ok(got === role && label.length > 2, `#${id} is a ${role} with a name ("${label}")`);
}

console.log('\ncontrast');

// Computed from what the browser actually paints, not from the palette: text
// inherits colours through places nobody thinks to check, and a token that
// passes in isolation can still land on a surface where it does not.
const contrastIssues = () => peer.eval(`
  (async () => {
    // Measure what settles on screen, not a frame of a fade-in: messages
    // appear from transparent, and on a slow machine the check otherwise lands
    // mid-animation. Endless animations (the logo's pulse) are not waited on.
    await Promise.all(document.getAnimations()
      .filter((a) => a.effect?.getTiming().iterations !== Infinity)
      .map((a) => a.finished.catch(() => {})));
    const lin = (c) => { c /= 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
    const lum = ([r, g, b]) => 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    const rgb = (s) => (s.match(/\\d+/g) || []).slice(0, 3).map(Number);
    // rgb() has no alpha; only a fourth component is one.
    const alpha = (s) => { const n = s.match(/[\\d.]+/g) || []; return n.length >= 4 ? Number(n[3]) : 1; };

    // The first ancestor that actually paints something behind this text.
    const backdrop = (el) => {
      for (let n = el; n && n !== document.documentElement; n = n.parentElement) {
        const bg = getComputedStyle(n).backgroundColor;
        if (bg && alpha(bg) > 0.5) return rgb(bg);
      }
      return rgb(getComputedStyle(document.body).backgroundColor) || [0, 0, 0];
    };

    const ratio = (a, b) => {
      const [x, y] = [lum(a), lum(b)];
      return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
    };

    const bad = [];
    for (const el of document.querySelectorAll('body *')) {
      // Only elements holding their own visible text.
      const own = [...el.childNodes].filter((n) => n.nodeType === 3 && n.textContent.trim()).length;
      if (!own) continue;
      const r = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      if (r.width < 1 || r.height < 1 || style.visibility === 'hidden') continue;
      // WCAG exempts inactive controls: a disabled button is meant to look off.
      if (el.closest(':disabled')) continue;

      const size = parseFloat(style.fontSize);
      const bold = Number(style.fontWeight) >= 700;
      // WCAG's own definition of large text: 24px, or 18.66px when bold.
      const large = size >= 24 || (bold && size >= 18.66);
      const need = large ? 3 : 4.5;
      // What is painted, not what is declared: text drawn at reduced opacity —
      // its own, an ancestor's, or an rgba colour — is blended into whatever
      // is behind it, and that blend is what has to be readable.
      let opacity = alpha(style.color);
      for (let n = el; n && n !== document.documentElement; n = n.parentElement) {
        opacity *= Number(getComputedStyle(n).opacity);
      }
      const behind = backdrop(el);
      const painted = rgb(style.color).map((c, i) => c * opacity + behind[i] * (1 - opacity));
      const got = ratio(painted, behind);
      if (got < need) {
        bad.push(\`\${el.id || el.className || el.tagName}: \${got.toFixed(2)} (needs \${need})\`);
      }
    }
    return [...new Set(bad)];
  })()
`);

// Every view with text on it, not only the one the suite happens to be on:
// the privacy switches and the account panel hold the smallest, faintest text.
const views = {
  chat: `true`,
  'landing, privacy options and account panel open': `
    document.querySelector('#chat-wrap').classList.add('hidden');
    document.querySelector('#landing').classList.remove('hidden');
    document.querySelector('#account-panel').classList.remove('hidden');
    document.querySelector('#privacy-prefs').open = true; true`,
  'sign-in': `
    document.querySelector('#landing').classList.add('hidden');
    document.querySelector('#auth').classList.remove('hidden'); true`,
};
const lowContrast = [];
// Both themes: the light one is a second palette, and every token in it has
// to hold up on every surface the dark one was checked on.
for (const theme of ['dark', 'light']) {
  await peer.eval(`document.documentElement.dataset.theme = '${theme}'; true`);
  for (const [view, show] of Object.entries(views)) {
    await peer.eval(show);
    await sleep(100);
    for (const issue of await contrastIssues()) lowContrast.push(`${theme}, ${view} → ${issue}`);
  }
  await peer.eval(`
    document.querySelector('#auth').classList.add('hidden');
    document.querySelector('#account-panel').classList.add('hidden');
    document.querySelector('#privacy-prefs').open = false;
    document.querySelector('#chat-wrap').classList.remove('hidden'); true`);
}
ok(lowContrast.length === 0,
  `every piece of visible text meets WCAG AA, in both themes${lowContrast.length ? ': ' + lowContrast.slice(0, 12).join('; ') : ''}`);

// A peer's name is drawn in a colour of its own, so the check above only ever
// sees the hues of whoever happened to be in the room. Every hue, then, on
// every surface a name can sit on.
const peerHues = (theme) => peer.eval(`
  (() => {
    document.documentElement.dataset.theme = '${theme}';
    const lin = (c) => { c /= 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
    const lum = ([r, g, b]) => 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    const paint = (prop, value) => {
      const probe = document.createElement('span');
      probe.style[prop] = value;
      document.body.append(probe);
      const got = (getComputedStyle(probe)[prop].match(/\\d+/g) || []).slice(0, 3).map(Number);
      probe.remove();
      return got;
    };
    const surfaces = ['--bg', '--surface', '--mine', '--theirs'].map((v) => paint('backgroundColor', 'var(' + v + ')'));
    let worst = Infinity;
    for (let h = 0; h < 360; h++) {
      const fg = lum(paint('color', 'hsl(' + h + ', 65%, var(--peer-lightness))'));
      for (const bg of surfaces) {
        const b = lum(bg);
        worst = Math.min(worst, (Math.max(fg, b) + 0.05) / (Math.min(fg, b) + 0.05));
      }
    }
    return worst;
  })()`);
for (const theme of ['dark', 'light']) {
  const worst = await peerHues(theme);
  ok(worst >= 4.5, `${theme}: every peer's name colour reads at 4.5:1 or more (worst ${worst.toFixed(2)})`);
}
await peer.eval(`document.documentElement.dataset.theme = 'dark'; true`);

console.log('\ntheme');
const shown = () => peer.eval(`({
  theme: document.documentElement.dataset.theme,
  bg: getComputedStyle(document.body).backgroundColor,
  bar: document.querySelector('meta[name="theme-color"]').content,
  call: (() => {
    const o = document.querySelector('#call-overlay');
    o.classList.remove('hidden');
    const bg = getComputedStyle(o).backgroundColor;
    o.classList.add('hidden');
    return bg;
  })(),
})`);
const reloadWith = async (prefs) => {
  await peer.eval(`localStorage.setItem('dd_prefs', ${JSON.stringify(JSON.stringify(prefs))}); true`);
  await peer.goto(BASE + '/');
  await waitFor(() => peer.eval(`document.readyState === 'complete'`));
};
const LIGHT = 'rgb(244, 245, 247)', DARK = 'rgb(10, 10, 15)';
let now = await shown();
ok(now.theme === 'dark' && now.bg === DARK && now.bar === '#0a0a0f', 'dark until someone chooses otherwise');
await reloadWith({ theme: 'light' });
now = await shown();
ok(now.theme === 'light' && now.bg === LIGHT && now.bar === '#f4f5f7',
  'a light theme chosen earlier is the one the page opens in, browser bar included');
ok(now.call === DARK, 'the call screen stays dark in the light theme: it frames video');
await reloadWith({ theme: 'neon' });
ok((await shown()).theme === 'dark', 'a theme value nobody could have chosen reads as dark');
await reloadWith({ theme: 'system' });
await cdp.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'light' }] }, peer.sessionId);
await sleep(100);
now = await shown();
ok(now.bg === LIGHT && now.bar === '#f4f5f7', '"like the device" follows a device in light mode');
await cdp.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'dark' }] }, peer.sessionId);
await sleep(100);
now = await shown();
ok(now.bg === DARK && now.bar === '#0a0a0f', '…and changes with it, without a reload');
await cdp.send('Emulation.setEmulatedMedia', { features: [] }, peer.sessionId);
await reloadWith({});
await peer.eval(`(() => { const s = document.querySelector('#theme-select'); s.value = 'light';
  s.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
now = await shown();
ok(now.theme === 'light' && JSON.parse(await peer.eval(`localStorage.getItem('dd_prefs')`)).theme === 'light',
  'the Theme control switches at once and is remembered');

console.log('\ndecoration is not announced');
ok(await peer.eval(`[...document.querySelectorAll('.logo')].every((el) => el.getAttribute('aria-hidden') === 'true')`),
  'the logo is hidden from assistive technology');

console.log('\npanic forgets the theme too');
await peer.eval(`for (let i = 0; i < 3; i++)
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); true`);
ok(await waitFor(() => peer.eval(`document.documentElement.dataset.theme === 'dark'
  && localStorage.getItem('dd_prefs') === null`).catch(() => false), { timeout: 8000 }),
  'after a panic wipe the page is dark again and no setting is left behind');

ok(peer.errors.length === 0, `no uncaught exceptions${peer.errors.length ? ': ' + peer.errors[0] : ''}`);

cdp.close();
cleanup();
console.log(failures === 0 ? '\nALL PASS ✅' : `\n${failures} FAILURE(S) ❌`);
process.exit(failures === 0 ? 0 : 1);
