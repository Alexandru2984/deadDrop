/**
 * Dead Drop — messages left for an offline contact. Part of the app's one class, in a file of its
 * own: app.js adds these methods to it before the instance is made, and
 * they use `this` exactly as if written there.
 */

import { mintInbox, acceptCapability, sealDrop, namesToCheck, openDrop, DROP_TTLS, MAX_DROP_TEXT } from './drops.js';
import { t } from './i18n.js';
import { DROP_READ_TTLS, DROP_POLL_MS, h, linkify } from './app-shared.js';

export class DropMethods {
  /* ── Messages left for an offline contact ──
   * Between saved contacts only: the keys to each other's inbox are handed
   * over in a verified session, and the server keeps sealed boxes it cannot
   * read or connect to anyone. See drops.js. */

  /** Give a saved contact the key to a fresh inbox for messages from them. */
  async _maybeOpenInbox(peerId) {
    const s = this.peers.get(peerId);
    const vault = this.vault;
    const identity = this.identity;
    if (!s || !identity || !vault || this.guest || !s.knownContact || !s.identityFp || !s.verified || s.inboxSent) return;
    s.inboxSent = true;
    const fp = s.identityFp;
    const current = () => !this._wiping && this.peers.get(peerId) === s && this.identity === identity;
    try {
      // Stored before it is handed over: a key given out that this browser
      // does not hold would make every message left with it unreadable.
      const capability = await vault.withDropRecords(async () => {
        const { record: previous, revision } = await vault.loadDropRecord(fp);
        const { record, capability: minted } = mintInbox(previous);
        if (!current()) return null;
        await vault.saveDropRecord(fp, record, revision, identity.generation, current);
        return minted;
      });
      if (!capability || !current()) return;
      await this._sendBestEffort(s.conn, { type: 'drop-inbox', ...capability });
    } catch {
      // Storage unavailable: no inbox this time, and no harm done.
    }
  }

  async _storeOutbox(peerId, s) {
    const vault = this.vault;
    const identity = this.identity;
    if (!vault || !identity) return;
    const capability = s.pendingInbox;
    s.pendingInbox = null;
    const fp = s.identityFp;
    const current = () => !this._wiping && this.peers.get(peerId) === s && this.identity === identity;
    try {
      await vault.withDropRecords(async () => {
        const { record: previous, revision } = await vault.loadDropRecord(fp);
        const record = acceptCapability(previous, capability);
        if (!record || !current()) return;
        await vault.saveDropRecord(fp, record, revision, identity.generation, current);
      });
    } catch { /* storage unavailable */ }
  }

  _stopDrops(clear) {
    clearTimeout(this._dropTimer);
    this._dropTimer = null;
    this._dropGeneration = (this._dropGeneration || 0) + 1;
    this._dropPane?.abort();
    this._dropPane = null;
    this.el.dropsSend.disabled = false;
    this.el.dropsRefresh.disabled = false;
    this.el.dropsRefresh.classList.add('hidden');
    this.el.dropsStatus.textContent = '';
    this.el.dropsStatus.classList.add('hidden');
    if (clear) {
      // Leaving for sign-in: what was opened here goes with the session.
      for (const card of this.el.dropsInbox?.querySelectorAll('.drop-opened') || []) {
        card._remove?.();
      }
      this.el.dropsInbox.replaceChildren();
      this.el.dropsInbox.classList.add('hidden');
      this.el.dropsCompose.classList.add('hidden');
      this.el.dropsText.value = '';
      this._dropsOpened?.clear();
      this._dropReceipts?.clear();
    }
  }

  _dropWork() {
    this._dropPane ||= new AbortController();
    const signal = this._dropPane.signal;
    const vault = this.vault;
    const identity = this.identity;
    const current = () => !signal.aborted && !this._wiping && !!identity && !!vault && this.identity === identity
      && !this.el.landing.classList.contains('hidden');
    return { signal, vault, identity, current, check: () => {
      if (!current()) throw new DOMException('Operation cancelled', 'AbortError');
    } };
  }

  _sweepDrops() {
    const now = Date.now();
    for (const card of this.el.dropsInbox?.querySelectorAll('.drop-opened') || []) {
      if (card._until && now >= card._until) card._remove?.();
    }
  }

  _concealDrops() {
    for (const card of this.el.dropsInbox?.querySelectorAll('.drop-opened') || []) {
      card._conceal?.();
    }
  }

  /**
   * Bring the drops section up to date: who messages can be left for, and
   * what is waiting here. Asked again every minute while the page is shown.
   */
  async _refreshDrops({ manual = false } = {}) {
    clearTimeout(this._dropTimer);
    this._dropTimer = null;
    const generation = this._dropGeneration = (this._dropGeneration || 0) + 1;
    if (!this.identity || this.guest || !this.username) {
      this._stopDrops(true);
      return;
    }
    const work = this._dropWork();
    const current = () => work.current() && this._dropGeneration === generation;
    const refresh = this.el.dropsRefresh;
    if (!current()) return;
    refresh.disabled = true;
    const [contacts, records] = await Promise.all([
      work.vault.listContacts().catch(() => []), work.vault.listDropRecords().catch(() => []),
    ]);
    if (!current()) return;
    const labels = new Map(contacts.map((c) => [c.fingerprint, c.label || '—']));
    const pinned = records.filter(({ fp }) => labels.has(fp));
    refresh.classList.toggle('hidden', !pinned.some(({ record }) => record?.inbox?.length));

    // Who a message can be left for: contacts who handed us an inbox.
    const recipients = pinned.filter(({ record }) => record?.outbox);
    const chosen = this.el.dropsTo.value;
    this.el.dropsTo.replaceChildren(...recipients.map(({ fp }) => h('option', { value: fp, text: labels.get(fp) })));
    if (recipients.some(({ fp }) => fp === chosen)) this.el.dropsTo.value = chosen;
    this.el.dropsCompose.classList.toggle('hidden', recipients.length === 0);

    // What is waiting: the next few names of every inbox, asked in one go.
    const wanted = [];
    for (const { fp, record } of pinned) {
      for (const name of await namesToCheck(record).catch(() => [])) wanted.push({ fp, name });
    }
    if (!current()) return;
    const present = new Set();
    let failed = false;
    for (let i = 0; i < wanted.length; i += 128) {
      const batch = wanted.slice(i, i + 128);
      try {
        const res = await this._postJSON('/api/drop/check', { ids: batch.map((w) => w.name.id) }, work);
        if (!res.ok) { failed = true; break; }
        for (const id of res.data.present || []) present.add(id);
      } catch { failed = true; break; }
      if (!current()) return;
    }
    if (!current()) return;
    refresh.disabled = false;
    const waiting = wanted.filter((w) => present.has(w.name.id));
    if (!failed) this._renderWaitingDrops(waiting, labels);
    if (manual && (failed || !waiting.length)) {
      this._renderDropNote(t(failed ? 'drops.refreshFailed' : 'drops.empty'));
    }
    if (!document.hidden) this._dropTimer = setTimeout(() => this._refreshDrops(), DROP_POLL_MS);
  }

  _renderWaitingDrops(waiting, labels) {
    const box = this.el.dropsInbox;
    const existing = new Map([...box.querySelectorAll('.drop-waiting')].map((row) => [row.dataset.drop, row]));
    for (const { fp, name } of waiting) {
      if (this._dropsOpened?.has(name.id)) continue;
      if (existing.delete(name.id)) continue;
      const open = h('button', { class: 'btn btn-sm primary', type: 'button', 'data-i18n': 'drops.open', text: t('drops.open') });
      const row = h('div', { class: 'drop-waiting', 'data-drop': name.id },
        h('span', { class: 'drop-from', text: t('drops.waiting').replace('{name}', labels.get(fp)) }),
        open);
      open.addEventListener('click', () => this._collectDrop(fp, name, labels.get(fp), row));
      box.append(row);
    }
    for (const row of existing.values()) {
      if (!row.querySelector('button').disabled) row.remove();
    }
    box.classList.toggle('hidden', box.childElementCount === 0);
  }

  /** Collect a box — which removes it from the server — and show what it says. */
  async _collectDrop(fp, name, label, row) {
    const work = this._dropWork();
    const button = row.querySelector('button');
    if (!work.current() || button.disabled) return;
    button.disabled = true;
    this._dropReceipts ||= new Map();
    let receipt = this._dropReceipts.get(name.id);
    if (!receipt) {
      receipt = crypto.randomUUID().replaceAll('-', '');
      this._dropReceipts.set(name.id, receipt);
    }
    const request = { id: name.id, receipt };
    try {
      let res;
      try {
        res = await this._postJSON('/api/drop/claim', request, work);
      } catch {
        if (work.current()) this._renderDropNote(t('drops.retry'));
        return;
      }
      if (!res.ok) {
        if (res.status === 404) {
          this._dropReceipts.delete(name.id);
          row.remove();
        }
        this._renderDropNote(t(res.status === 404 ? 'drops.gone' : 'drops.retry'));
        return;
      }
      const message = await work.vault.withDropRecords(async () => {
        work.check();
        const { record, revision } = await work.vault.loadDropRecord(fp);
        const opened = await openDrop(record, name, res.data.box, res.data.iv);
        await work.vault.saveDropRecord(fp, opened.record, revision, work.identity.generation, work.current);
        return opened.message;
      });
      if (!work.current() || !row.isConnected) return;
      this._dropReceipts.delete(name.id);
      (this._dropsOpened ||= new Set()).add(name.id);
      row.replaceWith(this._renderOpenedDrop(label, message));
      // The local ratchet has already advanced. A lost acknowledgement can
      // leave only ciphertext, which the server reaps after the claim window.
      this._postJSON('/api/drop/ack', request, work).catch(() => {});
    } catch {
      if (work.current()) this._renderDropNote(t('drops.unreadable'));
    } finally {
      button.disabled = false;
      if (work.current()) this.el.dropsInbox.classList.toggle('hidden', this.el.dropsInbox.childElementCount === 0);
    }
  }

  _renderOpenedDrop(label, { text: content, readTtl }) {
    const text = h('p', { class: 'drop-text' }, ...linkify(content));
    const close = h('button', { class: 'btn btn-sm drop-close', type: 'button', 'data-i18n': 'drops.close', text: t('drops.close') });
    const reveal = h('button', { class: 'btn btn-sm drop-reveal', type: 'button', 'data-i18n': 'drops.reveal', text: t('drops.reveal') });
    const copy = h('button', {
      class: 'btn btn-sm drop-copy', type: 'button',
      'data-i18n-aria': 'aria.msgCopy', 'aria-label': t('aria.msgCopy'), title: t('aria.msgCopy'),
      text: '📋',
    });
    const card = h('div', { class: 'drop-opened', role: 'article' },
      h('div', { class: 'drop-from', text: t('drops.from').replace('{name}', label) }),
      text);
    const conceal = (hidden) => {
      const active = document.activeElement;
      card.classList.toggle('concealed', hidden);
      text.classList.toggle('hidden', hidden);
      copy.classList.toggle('hidden', hidden);
      reveal.classList.toggle('hidden', !hidden);
      if (hidden && (active === copy || text.contains(active))) reveal.focus();
      if (!hidden && active === reveal) close.focus();
    };
    conceal(document.hidden || !document.hasFocus());
    card._conceal = () => conceal(true);
    reveal.addEventListener('click', () => conceal(false));
    const remove = () => {
      clearInterval(card._timer);
      content = '';
      text.textContent = '';
      card.remove();
      this.el.dropsInbox.classList.toggle('hidden', this.el.dropsInbox.childElementCount === 0);
    };
    card._remove = remove;
    close.addEventListener('click', (e) => { e.stopPropagation(); remove(); });
    copy.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!content || card.classList.contains('concealed')) return;
      try {
        await this._copySecret(content);
        copy.textContent = '✓';
        setTimeout(() => { copy.textContent = '📋'; }, 1500);
      } catch {
        if (!card.isConnected) return;
        window.getSelection()?.selectAllChildren(text);
        this._renderDropNote(t('share.copyFailed'));
      }
    });
    const ttl = DROP_READ_TTLS.has(readTtl) ? readTtl : 0;
    if (ttl) {
      const left = h('span', { class: 'drop-countdown', text: `${ttl}s` });
      const until = Date.now() + ttl * 1000;
      card._until = until;
      card._timer = setInterval(() => {
        const secs = Math.ceil((until - Date.now()) / 1000);
        if (secs <= 0) remove();
        else left.textContent = `${secs}s`;
      }, 1000);
      card.append(h('div', { class: 'drop-actions' }, left, reveal, close, copy));
    } else {
      card.append(h('div', { class: 'drop-actions' }, reveal, close, copy));
    }
    return card;
  }

  _renderDropNote(text) {
    const note = h('p', { class: 'drop-note', role: 'status', text });
    this.el.dropsInbox.append(note);
    this.el.dropsInbox.classList.remove('hidden');
    setTimeout(() => {
      note.remove();
      this.el.dropsInbox.classList.toggle('hidden', this.el.dropsInbox.childElementCount === 0);
    }, 8000);
  }

  /** Leave a message in a saved contact's inbox. */
  async _leaveDrop() {
    const work = this._dropWork();
    const fp = this.el.dropsTo.value;
    const text = this.el.dropsText.value;
    const say = (key, ok = false, name = '') => {
      if (work.current()) this._accountMsg(this.el.dropsStatus, t(key).replace('{name}', name), ok);
    };
    if (!work.current() || this.el.dropsSend.disabled || !fp || !text.trim() || this.guest) return;
    if (text.length > MAX_DROP_TEXT) { say('drops.tooLong'); return; }
    const ttl = Number.parseInt(this.el.dropsExpiry.value, 10);
    const readTtl = Number.parseInt(this.el.dropsRead.value, 10);
    if (!DROP_TTLS.includes(ttl) || !DROP_READ_TTLS.has(readTtl)) return;
    const name = this.el.dropsTo.selectedOptions[0]?.textContent || '';
    this.el.dropsSend.disabled = true;
    try {
      // Held until the name used is stored as used: two messages sent at once
      // would otherwise both be sealed under the same one.
      await work.vault.withDropRecords(async () => {
        for (let attempt = 0; attempt < 2; attempt++) {
          work.check();
          const { record, revision } = await work.vault.loadDropRecord(fp);
          const sealed = await sealDrop(record, { text, readTtl });
          const res = await this._postJSON('/api/drop', { id: sealed.id, box: sealed.box, iv: sealed.iv, ttl }, work);
          if (res.ok || res.status === 409) {
            // Taken, or a box already sits under that name: either way that
            // name is used, and the next message goes under the next one.
            await work.vault.saveDropRecord(fp, sealed.advance(), revision, work.identity.generation, work.current);
            work.check();
            if (res.ok) {
              if (this.el.dropsText.value === text) this.el.dropsText.value = '';
              say(`drops.left.${ttl}`, true, name);
              return;
            }
            continue;
          }
          say(res.status === 429 ? 'drops.full' : 'drops.failed');
          return;
        }
        say('drops.failed');
      });
    } catch {
      say('drops.failed');
    } finally {
      if (work.current()) this.el.dropsSend.disabled = false;
    }
  }
}
