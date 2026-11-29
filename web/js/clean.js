/**
 * Dead Drop — standalone in-browser file metadata cleaner (/guide.html).
 *
 * Cleans photos, videos, audio recordings, Office/LibreOffice documents and
 * PDFs locally in the tab without uploading a single byte to the server.
 */

const ro = document.documentElement.lang === 'ro';
const TEXT = ro ? {
  save: 'Salvează copia curată',
  cleaned: '🧽 Metadate eliminate local',
  cleanedAll: '🧽 Metadate, comentarii și modificări eliminate local',
  stripAlso: 'Scoate și comentariile / modificările',
  unsupported: 'Acest tip de fișier nu are un profil de curățare a metadatelor aici.',
  failed: 'Metadatele acestui fișier nu au putut fi eliminate în browser (poate are parolă, e semnat digital sau e corupt).',
  keptPrefix: 'Încă în document: ',
  keptAuthors: ' (nume găsite: {names})',
  comments: 'comentarii',
  changes: 'modificări urmărite',
  hiddenText: 'text ascuns',
  hiddenSlides: 'slide-uri ascunse',
  hiddenSheets: 'foi ascunse',
  redactions: 'redactări marcate, dar neaplicate',
} : {
  save: 'Save clean copy',
  cleaned: '🧽 Metadata removed locally',
  cleanedAll: '🧽 Metadata, comments and tracked changes removed locally',
  stripAlso: 'Remove comments & changes too',
  unsupported: 'This file type does not have a metadata cleaner here.',
  failed: 'Could not remove metadata from this file in the browser (it may be password-protected, digitally signed, or malformed).',
  keptPrefix: 'Still inside the document: ',
  keptAuthors: ' (names found: {names})',
  comments: 'comments',
  changes: 'tracked changes',
  hiddenText: 'hidden text',
  hiddenSlides: 'hidden slides',
  hiddenSheets: 'hidden sheets',
  redactions: 'unapplied redactions',
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
}

function describeKept(kept) {
  const items = [
    kept.comments && TEXT.comments,
    kept.changes && TEXT.changes,
    kept.hiddenText && TEXT.hiddenText,
    kept.hiddenSlides && TEXT.hiddenSlides,
    kept.sheets?.length && TEXT.hiddenSheets,
    kept.redactions && TEXT.redactions,
  ].filter(Boolean);
  let msg = TEXT.keptPrefix + items.join(', ');
  if (kept.people?.length) {
    msg += TEXT.keptAuthors.replace('{names}', kept.people.slice(0, 5).join(', '));
  }
  return msg;
}

const activeUrls = [];
function clearUrls() {
  while (activeUrls.length) URL.revokeObjectURL(activeUrls.pop());
}

const pickBtn = document.getElementById('clean-pick');
const fileInput = document.getElementById('clean-input');
const box = document.getElementById('clean-box');
const results = document.getElementById('clean-results');

async function handleFiles(fileList) {
  const files = [...(fileList || [])].slice(0, 10);
  if (!files.length || !results) return;
  clearUrls();
  results.replaceChildren();
  const { isScrubbable, scrubFile } = await import('./scrub.js');
  for (const file of files) {
    const row = el('div', { class: 'clean-item' });
    const title = el('strong', { class: 'clean-name', text: file.name });
    row.append(title);
    results.append(row);
    if (!isScrubbable(file)) {
      row.append(el('span', { class: 'clean-note', text: TEXT.unsupported }));
      continue;
    }
    try {
      const cleaned = await scrubFile(file);
      let url = URL.createObjectURL(cleaned);
      activeUrls.push(url);
      title.textContent = cleaned.name !== file.name ? `${file.name} → ${cleaned.name}` : cleaned.name;
      const status = el('span', { class: 'clean-status yes', text: TEXT.cleaned });
      const save = el('a', {
        class: 'btn primary btn-sm clean-save',
        href: url,
        download: cleaned.name,
        text: TEXT.save,
      });
      const actions = el('div', { class: 'clean-actions' }, save);
      row.append(status);
      if (cleaned.kept) {
        const warn = el('span', { class: 'clean-warn', text: describeKept(cleaned.kept) });
        row.append(warn);
        if (cleaned.kept.removable !== false) {
          const stripBtn = el('button', {
            class: 'btn btn-sm',
            type: 'button',
            text: TEXT.stripAlso,
          });
          stripBtn.addEventListener('click', async () => {
            stripBtn.disabled = true;
            try {
              const deeper = await scrubFile(file, { removeKept: true });
              const nextUrl = URL.createObjectURL(deeper);
              activeUrls.push(nextUrl);
              save.href = nextUrl;
              save.download = deeper.name;
              status.textContent = TEXT.cleanedAll;
              stripBtn.remove();
              if (deeper.kept) warn.textContent = describeKept(deeper.kept);
              else warn.remove();
            } catch {
              stripBtn.disabled = false;
            }
          });
          actions.append(stripBtn);
        }
      }
      row.append(actions);
    } catch {
      row.append(el('span', { class: 'clean-note no', text: TEXT.failed }));
    }
  }
}

if (pickBtn && fileInput && box) {
  pickBtn.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', () => {
    handleFiles(fileInput.files);
    fileInput.value = '';
  });
  box.addEventListener('dragover', (e) => {
    e.preventDefault();
    box.classList.add('drag-over');
  });
  box.addEventListener('dragleave', () => box.classList.remove('drag-over'));
  box.addEventListener('drop', (e) => {
    e.preventDefault();
    box.classList.remove('drag-over');
    handleFiles(e.dataTransfer?.files);
  });
}
