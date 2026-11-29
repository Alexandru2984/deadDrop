/**
 * Dead Drop — remove what a photo says about where it was taken.
 *
 * A phone camera writes EXIF into every JPEG: GPS coordinates to a few metres,
 * the time, the device model and often its serial number. PNG and WebP carry
 * the same in eXIf/XMP chunks. End-to-end encryption delivers all of it to the
 * other person intact, and a peer is exactly who should not get a home address
 * from a picture of a cat.
 *
 * JPEG, PNG, WebP and GIF are cleaned without re-encoding (imagemeta.js): a
 * JPEG's descriptive segments are blanked and anything after the picture cut
 * off, a PNG, WebP or GIF keeps only the blocks it takes to draw it. Every pixel,
 * the colour profile and an animation's frames stay as they were, and a
 * portrait photo keeps a minimal EXIF holding only its orientation. HEIC,
 * AVIF and TIFF, and a file too odd to walk, are re-encoded through a
 * canvas, which keeps the pixels and nothing else; orientation is applied
 * while decoding.
 *
 * A video from a phone carries the same in its MPEG-4 or QuickTime boxes:
 * ©xyz under udta, com.apple.quicktime.location in meta, XMP in a uuid box,
 * and the capture time in every movie, track and media header. Those are
 * blanked where they lie — zeroed and renamed `free`, which every player
 * skips — so no byte moves and every sample offset stays valid. Timed
 * metadata tracks that some action cameras record are left as they are.
 *
 * Office documents are handled in docscrub.js, PDFs in pdfscrub.js.
 */

import { DOCUMENTS, DOCUMENT_EXTENSIONS, scrubDocument } from './docscrub.js';
import { scrubPdf } from './pdfscrub.js';
import {
  cleanFlac, cleanGif, cleanJpeg, cleanMp3, cleanPng, cleanWav, cleanWebp,
  isMpegAudioFrame, skipId3v2,
} from './imagemeta.js';

// Cleaned where they lie, losslessly, before a canvas is tried.
const LOSSLESS = {
  'image/jpeg': cleanJpeg, 'image/png': cleanPng, 'image/webp': cleanWebp, 'image/gif': cleanGif,
  'audio/mpeg': cleanMp3, 'audio/mp3': cleanMp3,
  'audio/wav': cleanWav, 'audio/x-wav': cleanWav, 'audio/wave': cleanWav,
  'audio/flac': cleanFlac, 'audio/x-flac': cleanFlac,
};

// Formats a canvas can write back without changing what kind of file it is.
const SCRUBBABLE = new Set(['image/jpeg', 'image/png', 'image/webp']);
// Photos a canvas can read but not write: HEIC from iPhones and newer
// Androids, AVIF, TIFF. They carry the same EXIF, and leave as JPEG. Where
// the browser cannot even read one, the caller is told so (`undecodable`)
// rather than handed the original as if it were clean.
const CONVERTED = new Set(['image/heic', 'image/heif', 'image/avif', 'image/tiff']);
// Some systems hand over a HEIC photo, or a document, with no type at all, or
// only as "some bytes".
const BY_EXTENSION = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif',
  mp4: 'video/mp4', mov: 'video/quicktime', m4v: 'video/mp4', '3gp': 'video/3gpp',
  m4a: 'audio/mp4', mp3: 'audio/mpeg', wav: 'audio/wav', flac: 'audio/flac',
  heic: 'image/heic', heif: 'image/heif', avif: 'image/avif', tif: 'image/tiff', tiff: 'image/tiff',
  ...DOCUMENT_EXTENSIONS,
  pdf: 'application/pdf',
};

/** A file's type, or the one its extension names when it came without. */
export function typeOf(file) {
  const type = String(file?.type || '').toLowerCase();
  if (type && type !== 'application/octet-stream') return type;
  const ext = /\.([a-z0-9]+)$/i.exec(String(file?.name || ''))?.[1]?.toLowerCase();
  return Object.hasOwn(BY_EXTENSION, ext ?? '') ? BY_EXTENSION[ext] : type;
}
// A decoded image costs four bytes a pixel. A small file can declare a huge
// canvas; refuse rather than let a 25 MB PNG ask for gigabytes.
const MAX_PIXELS = 50_000_000;
const JPEG_QUALITY = 0.92;

// MPEG-4 and QuickTime, as phones and voice recorders write them.
const MOVIES = new Set(['video/mp4', 'video/quicktime', 'video/3gpp', 'audio/mp4', 'audio/x-m4a']);

const EXT = {
  'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif',
  'video/mp4': 'mp4', 'video/quicktime': 'mov', 'video/3gpp': '3gp',
  'audio/mp4': 'm4a', 'audio/x-m4a': 'm4a',
  'audio/mpeg': 'mp3', 'audio/mp3': 'mp3',
  'audio/wav': 'wav', 'audio/x-wav': 'wav', 'audio/wave': 'wav',
  'audio/flac': 'flac', 'audio/x-flac': 'flac',
};

// Names a camera, a screenshot tool or a messaging app writes by itself. They
// carry the same thing EXIF did — IMG_20261014_153212, PXL_…, Screenshot
// 2026-10-14 at 15.32.12 — the moment it was taken, and often which phone.
const GENERATED_PREFIX = /^(img|pxl|dsc|dscn|dcim|mvimg|vid|photo|image|screenshot|screen ?shot|screen[-_ ]?recording|scr|captura|voice|audio|rec|recording|gopro|gx|dji|whatsapp ?(image|video|audio)|signal|telegram|snapchat|fb_img)[-_ .]/i;
const DATE_OR_TIME = /\d{8}|\d{6}[-_]\d{6}|\d{4}[-_.]\d{2}[-_.]\d{2}|\d{2}[.:]\d{2}[.:]\d{2}|\d{10,}/;

/**
 * The name to send a scrubbed image under. A name a person chose ("cat.jpg")
 * is kept; one a device generated, with the capture time in it, becomes
 * "photo.<ext>" — stripping EXIF and then sending the timestamp in the file
 * name would be keeping half the promise.
 */
export function scrubbedName(name, type) {
  const kind = String(type || '').toLowerCase();
  const ext = EXT[kind] || 'jpg';
  const stem = kind.startsWith('video/') ? 'video' : kind.startsWith('audio/') ? 'recording' : 'photo';
  const base = String(name || '').replace(/\.[^.]*$/, '');
  if (!base || GENERATED_PREFIX.test(base) || DATE_OR_TIME.test(base)) return `${stem}.${ext}`;
  return String(name);
}

/** True when `file` is a picture, movie or document rewritten before sending. */
export function isScrubbable(file) {
  const type = typeOf(file);
  return Object.hasOwn(LOSSLESS, type) || SCRUBBABLE.has(type) || CONVERTED.has(type) || MOVIES.has(type)
    || DOCUMENTS.has(type) || type === 'application/pdf';
}

/**
 * A metadata-free copy of `file`, whichever kind it is. A document's comes
 * back with a `kept` note when comments, changes or hidden parts are left in
 * it; with `removeKept`, those that can be are taken out first.
 */
export async function scrubFile(file, { removeKept = false } = {}) {
  const type = typeOf(file);
  if (!isScrubbable(file)) return file;
  // MIME labels and extensions select a cleaner; neither proves what the file
  // contains. Refuse a mismatch before a permissive decoder can reinterpret it
  // and report an unrelated format as cleaned.
  const head = new Uint8Array(await file.slice(0, 4096).arrayBuffer());
  if (!matchesType(head, type)) throw new Error('File content does not match its type');
  if (MOVIES.has(type)) return scrubMovie(file);
  if (file.size > MAX_IN_MEMORY_SCRUB) {
    throw Object.assign(new Error('too large to clean'), { undecodable: true, prompt: 'scrub.tooLarge' });
  }
  if (DOCUMENTS.has(type)) return scrubDocument(file, type, { removeKept });
  if (type === 'application/pdf') return scrubPdf(file, { removeKept });
  return scrubImage(file);
}

function matchesType(bytes, type) {
  const starts = (values) => values.every((v, i) => bytes[i] === v);
  const text = new TextDecoder('latin1').decode(bytes);
  if (type === 'image/jpeg') return starts([0xff, 0xd8, 0xff]);
  if (type === 'image/png') return starts([137, 80, 78, 71, 13, 10, 26, 10]);
  if (type === 'image/gif') return /^GIF8[79]a/.test(text);
  if (type === 'image/webp') return text.startsWith('RIFF') && text.slice(8, 12) === 'WEBP';
  if (type === 'audio/wav' || type === 'audio/x-wav' || type === 'audio/wave') {
    return text.startsWith('RIFF') && text.slice(8, 12) === 'WAVE';
  }
  if (type === 'audio/flac' || type === 'audio/x-flac') {
    if (text.startsWith('fLaC')) return true;
    const pos = skipId3v2(bytes, 0);
    return pos > 0 && (pos >= bytes.length || text.slice(pos, pos + 4) === 'fLaC');
  }
  if (type === 'audio/mpeg' || type === 'audio/mp3') {
    if (bytes.length >= 10 && text.startsWith('ID3') && bytes[3] < 0xff && bytes[4] < 0xff
      && ((bytes[6] | bytes[7] | bytes[8] | bytes[9]) & 0x80) === 0) {
      const pos = skipId3v2(bytes, 0);
      if (pos < 0 || pos >= bytes.length) return true;
      let at = pos;
      while (at < bytes.length && bytes[at] === 0) at++;
      return at >= bytes.length || isMpegAudioFrame(bytes, at);
    }
    return isMpegAudioFrame(bytes, 0);
  }
  if (type === 'image/tiff') return starts([0x49, 0x49, 42, 0]) || starts([0x4d, 0x4d, 0, 42]);
  if (type === 'image/heic' || type === 'image/heif' || type === 'image/avif') {
    if (text.slice(4, 8) !== 'ftyp' || bytes.length < 16) return false;
    const brands = [text.slice(8, 12)];
    const end = Math.min(new DataView(bytes.buffer).getUint32(0), bytes.length);
    for (let i = 16; i + 4 <= end; i += 4) brands.push(text.slice(i, i + 4));
    return type === 'image/avif' ? brands.some((b) => b === 'avif' || b === 'avis')
      : brands.some((b) => /^(?:hei[cfmsx]|hev[cmsx]|mif1|msf1)$/.test(b));
  }
  if (MOVIES.has(type)) return bytes.length >= 8 && /^(?:ftyp|moov|mdat|wide|free|skip)$/.test(text.slice(4, 8));
  if (type === 'application/pdf') return text.slice(0, 1024).includes('%PDF-');
  if (DOCUMENTS.has(type)) {
    // Encrypted Office files use OLE, which the document cleaner reports as
    // unreadable and asks about; they must never be labelled as cleaned.
    return starts([0x50, 0x4b, 3, 4]) || starts([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
  }
  return false;
}

// Boxes that hold nothing but description: where, when, which device.
const BLANK = new Set(['udta', 'meta', 'uuid', 'XMP_', 'ID32', 'auth', 'titl', 'dscp', 'cprt']);
// Headers with a creation and a modification time right after version/flags.
const TIMED = new Set(['mvhd', 'tkhd', 'mdhd']);
// Boxes made only of other boxes, on the way down to the ones above.
const NESTED = new Set(['moov', 'trak', 'mdia']);
const FREE = [0x66, 0x72, 0x65, 0x65];
// A movie's description runs to a few megabytes even for hours of video; one
// claiming more is not a movie this should read into memory.
const MAX_MOVIE_BOX = 256 * 1024 * 1024;
// Pictures and documents are read whole to be cleaned. Past this, cleaning one
// would take more memory than a phone can spare, so the person is asked.
const MAX_IN_MEMORY_SCRUB = 256 * 1024 * 1024;

/**
 * Returns `file` with its descriptive boxes blanked in place. Throws when the
 * file is not a well-formed movie: sending it unscrubbed would be quietly
 * breaking the promise, as with an image that cannot be rewritten.
 */
export async function scrubMovie(file) {
  const type = typeOf(file);
  // Only the boxes that describe the movie are read and rewritten; the
  // pictures and sound, nearly all of a movie, are carried over as slices of
  // the original file without ever being read into memory. A movie of a
  // gigabyte costs what its few megabytes of description do.
  const parts = [];
  let sawMovie = false;
  let pos = 0;
  while (file.size - pos >= 8) {
    const head = new Uint8Array(await file.slice(pos, pos + 16).arrayBuffer());
    const view = new DataView(head.buffer);
    const type4 = String.fromCharCode(...head.subarray(4, 8));
    let size = view.getUint32(0);
    let header = 8;
    if (size === 1) {
      if (head.length < 16) throw new Error('truncated box');
      const large = view.getBigUint64(8);
      if (large > BigInt(file.size - pos)) throw new Error('box overruns its parent');
      size = Number(large);
      header = 16;
    } else if (size === 0) {
      size = file.size - pos; // runs to the end of the file
    }
    if (size < header || size > file.size - pos) throw new Error('malformed box');
    if (BLANK.has(type4) || TIMED.has(type4) || NESTED.has(type4)) {
      if (size > MAX_MOVIE_BOX) throw new Error('movie description too large');
      const box = new Uint8Array(await file.slice(pos, pos + size).arrayBuffer());
      // The same walk as before, over this one box: what it does to a box
      // does not depend on anything outside it.
      if (blankBoxes(box, 0, box.length, 0).has('moov')) sawMovie = true;
      parts.push(box);
    } else {
      parts.push(file.slice(pos, pos + size));
    }
    pos += size;
  }
  if (pos < file.size) parts.push(file.slice(pos));
  if (!sawMovie) throw new Error('no movie box');
  return new File(parts, scrubbedName(file.name, type), { type, lastModified: 0 });
}

/** Walks the boxes in [start, end); returns the types seen at this level. */
function blankBoxes(bytes, start, end, depth) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const seen = new Set();
  let pos = start;
  while (end - pos >= 8) {
    let size = view.getUint32(pos);
    const type = String.fromCharCode(...bytes.subarray(pos + 4, pos + 8));
    let header = 8;
    if (size === 1) {
      if (end - pos < 16) throw new Error('truncated box');
      const large = view.getBigUint64(pos + 8);
      if (large > BigInt(end - pos)) throw new Error('box overruns its parent');
      size = Number(large);
      header = 16;
    } else if (size === 0) {
      size = end - pos; // runs to the end of its parent
    }
    if (size < header || size > end - pos) throw new Error('malformed box');
    const body = pos + header;
    const boxEnd = pos + size;
    seen.add(type);
    if (BLANK.has(type)) {
      bytes.set(FREE, pos + 4);
      bytes.fill(0, body, boxEnd);
    } else if (TIMED.has(type) && boxEnd - body >= 4) {
      const span = bytes[body] === 1 ? 16 : 8;
      if (boxEnd - body >= 4 + span) bytes.fill(0, body + 4, body + 4 + span);
    } else if (NESTED.has(type) && depth < 8) {
      blankBoxes(bytes, body, boxEnd, depth + 1);
    }
    pos = boxEnd;
  }
  return seen;
}

/**
 * Returns a metadata-free copy of `file`, or `file` itself when its type is not
 * one we rewrite. Throws when a rewritable image cannot be rewritten: sending
 * the original instead would be quietly doing the thing the user turned this
 * on to prevent.
 */
export async function scrubImage(file) {
  const type = typeOf(file);
  if (Object.hasOwn(LOSSLESS, type)) {
    const clean = LOSSLESS[type](new Uint8Array(await file.arrayBuffer()));
    if (clean) return new File([clean], scrubbedName(file.name, type), { type, lastModified: 0 });
    // A canvas cannot write a GIF back, let alone keep it moving.
    if (!SCRUBBABLE.has(type)) throw Object.assign(new Error('cannot walk the GIF'), { undecodable: true });
  }
  if (!SCRUBBABLE.has(type) && !CONVERTED.has(type)) return file;
  const converting = CONVERTED.has(type);
  const outType = converting ? 'image/jpeg' : type;
  let bitmap;
  try {
    bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
  } catch (err) {
    if (!converting) throw err;
    throw Object.assign(new Error('this browser cannot read the photo'), { undecodable: true });
  }
  try {
    if (!bitmap.width || !bitmap.height || bitmap.width * bitmap.height > MAX_PIXELS) {
      throw new Error('image dimensions out of range');
    }
    const blob = await encode(bitmap, outType, converting);
    if (!blob || blob.type !== outType) throw new Error('re-encoding failed');
    const name = converting ? String(file.name || '').replace(/\.[^.]*$/, '') + '.jpg' : file.name;
    return new File([blob], scrubbedName(name, outType), { type: outType, lastModified: 0 });
  } finally {
    bitmap.close?.();
  }
}

// A converted photo may have had transparency, which JPEG cannot keep: it
// is laid on white rather than left to turn black.
async function encode(bitmap, type, onWhite = false) {
  const quality = type === 'image/png' ? undefined : JPEG_QUALITY;
  const draw = (ctx) => {
    if (onWhite) {
      ctx.fillStyle = '#fff';
      ctx.fillRect(0, 0, bitmap.width, bitmap.height);
    }
    ctx.drawImage(bitmap, 0, 0);
  };
  if (typeof OffscreenCanvas === 'function') {
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    draw(canvas.getContext('2d'));
    return canvas.convertToBlob({ type, quality });
  }
  const canvas = document.createElement('canvas');
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  draw(canvas.getContext('2d'));
  try {
    return await new Promise((resolve) => canvas.toBlob(resolve, type, quality));
  } finally {
    canvas.width = 0;
    canvas.height = 0;
  }
}
