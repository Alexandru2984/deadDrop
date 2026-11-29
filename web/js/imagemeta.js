/**
 * Dead Drop — remove a photo's metadata without decoding it.
 *
 * A phone photo pasted into a Word document or a slide is kept as the
 * original JPEG, EXIF and all: where it was taken, when, and on which phone.
 * A PDF made from that document carries the same JPEG again. The canvas
 * re-encoding used for photos sent on their own cannot reach inside those,
 * and would change pixels the document's layout depends on.
 *
 * Instead the descriptive segments are blanked where they lie: EXIF, XMP,
 * Photoshop's IPTC block, makers' own segments and comments become zeros of
 * the same length, so
 * the picture and every byte after it stay where they were. What decoding
 * needs — the JFIF header, the colour profile, Adobe's colour-transform flag —
 * is kept. A photo's orientation can be kept in a minimal EXIF of its own, so
 * a portrait shot pasted into a document does not turn on its side.
 *
 * A PNG or WebP keeps only the chunks it takes to draw it — colour profile
 * and animation frames included — and loses the rest outright: text, EXIF,
 * XMP, times, makers' private chunks. Neither format has a length to keep.
 * Re-encoding them through a canvas instead used to turn an animated sticker
 * into its first frame.
 *
 * A GIF keeps its frames, their timing and its loop count, and loses its
 * comments and the application blocks that describe it: XMP, Photoshop's
 * IPTC and the like.
 */

const APP0 = 0xe0;
const APP1 = 0xe1;
const APP2 = 0xe2;
const APP14 = 0xee;
const COM = 0xfe;
const ICC_PROFILE = [0x49, 0x43, 0x43, 0x5f, 0x50, 0x52, 0x4f, 0x46, 0x49, 0x4c, 0x45, 0]; // "ICC_PROFILE\0"

// Every application segment and comment says something about where the
// picture came from — EXIF, XMP, IPTC, a maker's notes, a multi-picture
// index — except the three a decoder reads to draw it.
function isDescriptive(bytes, marker, body, segEnd) {
  if (marker === COM) return true;
  if (marker < APP0 || marker > 0xef || marker === APP0 || marker === APP14) return false;
  if (marker === APP2) return segEnd - body < ICC_PROFILE.length || ICC_PROFILE.some((b, i) => bytes[body + i] !== b);
  return true;
}
const SOS = 0xda;
const EOI = 0xd9;

/**
 * Walks the JPEG in bytes[start, end) segment by segment — through every
 * scan of a progressive file, past stuffed bytes and restart markers —
 * calling visit(marker, body, segEnd) for each segment with a length.
 * Returns the index just past the end-of-image marker, or -1 when the walk
 * could not reach it.
 */
function walkJpeg(bytes, start, end, visit) {
  if (end - start < 4 || bytes[start] !== 0xff || bytes[start + 1] !== 0xd8) return -1;
  let pos = start + 2;
  let scanning = false;
  while (pos + 1 < end) {
    if (scanning) {
      // Entropy-coded data: 0xFF is followed by a stuffed zero, a restart
      // marker or another 0xFF; anything else is the next marker.
      if (bytes[pos] !== 0xff) { pos++; continue; }
      const next = bytes[pos + 1];
      if (next === 0 || next === 0xff || (next >= 0xd0 && next <= 0xd7)) { pos += next === 0xff ? 1 : 2; continue; }
      scanning = false;
      continue;
    }
    if (bytes[pos] !== 0xff) return -1;
    const marker = bytes[pos + 1];
    if (marker === 0xff) { pos++; continue; } // fill byte
    if (marker === EOI) return pos + 2;
    // Standalone markers carry no length.
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { pos += 2; continue; }
    if (pos + 4 > end) return -1;
    const segEnd = pos + 2 + ((bytes[pos + 2] << 8) | bytes[pos + 3]);
    if (segEnd > end || segEnd < pos + 4) return -1;
    visit(marker, pos + 4, segEnd);
    pos = segEnd;
    if (marker === SOS) scanning = true;
  }
  return -1;
}

/**
 * Blanks the metadata segments of the JPEG in bytes[start, end), in place —
 * those between the scans of a progressive file too. Returns true when
 * anything was blanked.
 */
export function blankJpegMeta(bytes, start = 0, end = bytes.length, { keepOrientation = true } = {}) {
  let changed = false;
  walkJpeg(bytes, start, end, (marker, body, segEnd) => {
    if (!isDescriptive(bytes, marker, body, segEnd)) return;
    const orientation = keepOrientation && marker === APP1 ? exifOrientation(bytes, body, segEnd) : 0;
    bytes.fill(0, body, segEnd);
    if (orientation > 1) writeOrientation(bytes, body, segEnd, orientation);
    changed = true;
  });
  return changed;
}

/**
 * Where the picture in bytes[start, end) ends: just past its EOI marker, or
 * -1 when it cannot be found. Phones put more after it — a motion photo's
 * video, with its own location; Samsung's block of capture times; the
 * depth and gain maps of a multi-picture file — which no decoder reads.
 */
export function jpegEnd(bytes, start = 0, end = bytes.length) {
  return walkJpeg(bytes, start, end, () => {});
}

/**
 * A clean copy of a JPEG sent on its own: descriptive segments blanked, the
 * orientation kept, and cut at the end of the picture. Lossless — the colour
 * profile and every pixel stay as the camera wrote them. Null when the file
 * cannot be walked to its end, so the caller re-encodes it instead.
 */
export function cleanJpeg(input) {
  const bytes = input.slice();
  const end = jpegEnd(bytes);
  if (end < 0) return null;
  blankJpegMeta(bytes, 0, end);
  return bytes.subarray(0, end);
}

const EXIF_HEADER = [0x45, 0x78, 0x69, 0x66, 0, 0]; // "Exif\0\0"

/** The orientation tag of the EXIF block in [start, end), or 0. */
function exifOrientation(bytes, start, end) {
  if (end - start < 14 || EXIF_HEADER.some((b, i) => bytes[start + i] !== b)) return 0;
  return tiffOrientation(bytes, start + 6, end);
}

/** The orientation tag of the TIFF structure at `tiff`, or 0. */
function tiffOrientation(bytes, tiff, end) {
  if (end - tiff < 8) return 0;
  const little = bytes[tiff] === 0x49 && bytes[tiff + 1] === 0x49;
  if (!little && !(bytes[tiff] === 0x4d && bytes[tiff + 1] === 0x4d)) return 0;
  const u16 = (at) => (at + 2 > end ? -1 : little ? bytes[at] | (bytes[at + 1] << 8) : (bytes[at] << 8) | bytes[at + 1]);
  const u32 = (at) => (at + 4 > end ? -1 : little
    ? (bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)) >>> 0
    : ((bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0);
  const ifd = u32(tiff + 4);
  if (ifd < 8 || tiff + ifd + 2 > end) return 0;
  const count = u16(tiff + ifd);
  for (let i = 0; i < count; i++) {
    const entry = tiff + ifd + 2 + i * 12;
    if (entry + 12 > end) return 0;
    if (u16(entry) === 0x0112) {
      const value = u16(entry + 8);
      return value >= 1 && value <= 8 ? value : 0;
    }
  }
  return 0;
}

/** A minimal EXIF holding only the orientation, at the start of a blank segment. */
function writeOrientation(bytes, start, end, orientation) {
  const exif = [
    ...EXIF_HEADER,
    0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, // big-endian TIFF, IFD0 at 8
    0, 1, // one entry
    0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0, // Orientation, SHORT, 1
    0, 0, 0, 0, // no next IFD
  ];
  if (end - start >= exif.length) bytes.set(exif, start);
}

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
// What it takes to draw a PNG, colour-managed and animated. Everything else —
// text, EXIF, XMP, times, a maker's private chunks, content credentials — is
// description, and goes.
const PNG_KEPT = new Set([
  'IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'cHRM', 'gAMA', 'iCCP', 'sBIT', 'sRGB',
  'cICP', 'mDCV', 'cLLI', 'bKGD', 'pHYs', 'sPLT', 'hIST', 'acTL', 'fcTL', 'fdAT',
]);

/**
 * A copy of the PNG with only the chunks it needs to be drawn, ending at
 * IEND. Null when it is not a PNG this can walk to its end, or when it says
 * it is turned on its side — then it is re-encoded, which applies that.
 */
export function cleanPng(bytes) {
  if (bytes.length < 8 || PNG_SIGNATURE.some((b, i) => bytes[i] !== b)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kept = [bytes.subarray(0, 8)];
  let pos = 8;
  for (;;) {
    if (pos + 12 > bytes.length) return null;
    const length = view.getUint32(pos);
    const chunkEnd = pos + 12 + length;
    if (chunkEnd > bytes.length) return null;
    const type = String.fromCharCode(...bytes.subarray(pos + 4, pos + 8));
    if (type === 'eXIf' && tiffOrientation(bytes, pos + 8, pos + 8 + length) > 1) return null;
    if (PNG_KEPT.has(type)) kept.push(bytes.subarray(pos, chunkEnd));
    pos = chunkEnd;
    if (type === 'IEND') break;
  }
  return concat(kept);
}

/** The PNG without its descriptive chunks, or null when it had none. */
export function stripPngMeta(bytes) {
  const out = cleanPng(bytes);
  return out && out.length !== bytes.length ? out : null;
}

// What it takes to draw a WebP, still or animated.
const WEBP_KEPT = new Set(['VP8 ', 'VP8L', 'VP8X', 'ALPH', 'ICCP', 'ANIM', 'ANMF']);
const WEBP_EXIF = 0x08;
const WEBP_XMP = 0x04;

/**
 * A copy of the WebP without its EXIF, XMP and unknown chunks, its header
 * flags and size made to match. Null when it is not a WebP this can walk, or
 * when its EXIF turns it on its side — then it is re-encoded.
 */
export function cleanWebp(bytes) {
  const tag = (at) => String.fromCharCode(...bytes.subarray(at, at + 4));
  if (bytes.length < 20 || tag(0) !== 'RIFF' || tag(8) !== 'WEBP') return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const riffEnd = 8 + view.getUint32(4, true);
  if (riffEnd > bytes.length) return null;
  const kept = [];
  let pos = 12;
  while (pos + 8 <= riffEnd) {
    const length = view.getUint32(pos + 4, true);
    const chunkEnd = pos + 8 + length + (length & 1);
    if (chunkEnd > riffEnd) return null;
    const type = tag(pos);
    if (type === 'EXIF') {
      const data = pos + 8;
      const tiff = EXIF_HEADER.every((b, i) => bytes[data + i] === b) ? data + 6 : data;
      if (tiffOrientation(bytes, tiff, data + length) > 1) return null;
    }
    if (WEBP_KEPT.has(type)) kept.push(bytes.slice(pos, chunkEnd));
    pos = chunkEnd;
  }
  if (pos !== riffEnd || !kept.length) return null;
  const vp8x = kept.find((c) => String.fromCharCode(...c.subarray(0, 4)) === 'VP8X');
  if (vp8x) vp8x[8] &= ~(WEBP_EXIF | WEBP_XMP);
  const body = concat(kept);
  const out = new Uint8Array(12 + body.length);
  out.set(bytes.subarray(0, 12));
  new DataView(out.buffer).setUint32(4, 4 + body.length, true);
  out.set(body, 12);
  return out;
}

// Application blocks a GIF needs drawn as made: the loop count (Netscape's,
// and the older ANIMEXTS) and an ICC colour profile. Any other — XMP,
// Photoshop's IPTC, an editor's own — is description, as is a comment.
const GIF_KEPT_APPS = new Set(['NETSCAPE2.0', 'ANIMEXTS1.0', 'ICCRGBG1012']);

/**
 * A copy of the GIF with its frames, their timing and its loop count, and
 * nothing else, ending at its trailer — added when the file stopped short
 * of one, as some encoders do. Null when it is not a GIF this can walk.
 */
export function cleanGif(bytes) {
  const header = String.fromCharCode(...bytes.subarray(0, 6));
  if ((header !== 'GIF87a' && header !== 'GIF89a') || bytes.length < 13) return null;
  const colourTable = (packed) => (packed & 0x80 ? 3 << ((packed & 7) + 1) : 0);
  // Past the data sub-blocks starting at `pos`, or -1 when they overrun.
  const subBlocks = (pos) => {
    while (pos < bytes.length) {
      if (bytes[pos] === 0) return pos + 1;
      pos += 1 + bytes[pos];
    }
    return -1;
  };
  let pos = 13 + colourTable(bytes[10]);
  if (pos > bytes.length) return null;
  const kept = [bytes.subarray(0, pos)];
  while (pos < bytes.length && bytes[pos] !== 0x3b) {
    const start = pos;
    if (bytes[pos] === 0x2c) {
      if (pos + 11 > bytes.length) return null;
      pos = subBlocks(pos + 10 + colourTable(bytes[pos + 9]) + 1);
      if (pos < 0) return null;
      kept.push(bytes.subarray(start, pos));
    } else if (bytes[pos] === 0x21 && pos + 2 < bytes.length) {
      const label = bytes[pos + 1];
      pos = subBlocks(pos + 2);
      if (pos < 0) return null;
      const app = label === 0xff && bytes[start + 2] === 11
        ? String.fromCharCode(...bytes.subarray(start + 3, start + 14)) : '';
      // Graphic control (a frame's delay and transparency), plain text, and
      // the application blocks above.
      if (label === 0xf9 || label === 0x01 || GIF_KEPT_APPS.has(app)) kept.push(bytes.subarray(start, pos));
    } else {
      return null;
    }
  }
  kept.push(Uint8Array.of(0x3b));
  return concat(kept);
}

// What a WAV file needs to play: its format, sample count (for non-PCM) and
// samples. Everything else — LIST/INFO, embedded ID3, Broadcast Wave's bext,
// field recorders' iXML, Adobe's _PMX XMP — is description, and goes.
const WAV_KEPT = new Set(['fmt ', 'fact', 'data', 'ds64']);

/**
 * A copy of the WAV with only its audio format and sample chunks, its RIFF
 * size updated to match. Null when it is not a WAV this can walk.
 */
export function cleanWav(bytes) {
  const tag = (at) => String.fromCharCode(...bytes.subarray(at, at + 4));
  if (bytes.length < 20 || tag(0) !== 'RIFF' || tag(8) !== 'WAVE') return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const riffEnd = Math.min(8 + view.getUint32(4, true), bytes.length);
  const kept = [];
  let sawFmt = false;
  let sawData = false;
  let pos = 12;
  while (pos + 8 <= riffEnd) {
    const length = view.getUint32(pos + 4, true);
    const padded = length + (length & 1);
    const chunkEnd = pos + 8 + padded;
    if (pos + 8 + length > riffEnd) return null;
    const type = tag(pos);
    if (WAV_KEPT.has(type)) {
      if (type === 'fmt ') sawFmt = true;
      if (type === 'data') sawData = true;
      const slice = bytes.slice(pos, Math.min(chunkEnd, riffEnd));
      if (slice.length < 8 + padded) {
        const aligned = new Uint8Array(8 + padded);
        aligned.set(slice);
        kept.push(aligned);
      } else {
        kept.push(slice);
      }
    }
    pos = Math.min(chunkEnd, riffEnd);
  }
  if (!sawFmt || !sawData) return null;
  const body = concat(kept);
  const out = new Uint8Array(12 + body.length);
  out.set(bytes.subarray(0, 12));
  new DataView(out.buffer).setUint32(4, 4 + body.length, true);
  out.set(body, 12);
  return out;
}

/**
 * Skips any leading ID3v2 tags starting at `start`. Returns the byte offset
 * after them, or -1 if an ID3v2 header is malformed or overruns `bytes`.
 */
export function skipId3v2(bytes, start = 0) {
  let pos = start;
  while (pos + 10 <= bytes.length
    && bytes[pos] === 0x49 && bytes[pos + 1] === 0x44 && bytes[pos + 2] === 0x33) {
    if (bytes[pos + 3] === 0xff || bytes[pos + 4] === 0xff) return -1;
    if ((bytes[pos + 6] | bytes[pos + 7] | bytes[pos + 8] | bytes[pos + 9]) & 0x80) return -1;
    const size = ((bytes[pos + 6] & 0x7f) << 21)
      | ((bytes[pos + 7] & 0x7f) << 14)
      | ((bytes[pos + 8] & 0x7f) << 7)
      | (bytes[pos + 9] & 0x7f);
    const footer = (bytes[pos + 5] & 0x10) ? 10 : 0;
    pos += 10 + size + footer;
    if (pos > bytes.length) return -1;
  }
  return pos;
}

/** True when `bytes[pos..pos+4]` is a valid MPEG audio frame header. */
export function isMpegAudioFrame(bytes, pos) {
  if (pos + 4 > bytes.length) return false;
  if (bytes[pos] !== 0xff || (bytes[pos + 1] & 0xe0) !== 0xe0) return false;
  const version = (bytes[pos + 1] >> 3) & 3;
  const layer = (bytes[pos + 1] >> 1) & 3;
  const bitrate = (bytes[pos + 2] >> 4) & 0x0f;
  const sampleRate = (bytes[pos + 2] >> 2) & 3;
  return version !== 1 && layer !== 0 && bitrate !== 0 && bitrate !== 15 && sampleRate !== 3;
}

/**
 * A copy of the MP3 without leading ID3v2 tags or trailing ID3v1, APEv2 and
 * Lyrics3v2 tags. Null when no valid MPEG audio frame follows.
 */
export function cleanMp3(bytes) {
  let start = skipId3v2(bytes, 0);
  if (start < 0) return null;
  let end = bytes.length;
  let strippedTail = true;
  while (strippedTail && end > start) {
    strippedTail = false;
    if (end - start >= 128
      && bytes[end - 128] === 0x54 && bytes[end - 127] === 0x41 && bytes[end - 126] === 0x47
      && bytes[end - 125] !== 0x2b) {
      end -= 128;
      strippedTail = true;
    }
    if (end - start >= 227
      && bytes[end - 227] === 0x54 && bytes[end - 226] === 0x41
      && bytes[end - 225] === 0x47 && bytes[end - 224] === 0x2b) {
      end -= 227;
      strippedTail = true;
    }
    if (end - start >= 32
      && String.fromCharCode(...bytes.subarray(end - 32, end - 24)) === 'APETAGEX') {
      const view = new DataView(bytes.buffer, bytes.byteOffset + end - 32, 32);
      const tagSize = view.getUint32(12, true);
      const flags = view.getUint32(20, true);
      const total = tagSize + ((flags & 0x80000000) ? 32 : 0);
      if (tagSize >= 32 && total <= end - start) {
        end -= total;
        strippedTail = true;
      }
    }
    if (end - start >= 15
      && String.fromCharCode(...bytes.subarray(end - 9, end)) === 'LYRICS200') {
      const sizeStr = String.fromCharCode(...bytes.subarray(end - 15, end - 9));
      if (/^\d{6}$/.test(sizeStr)) {
        const total = Number.parseInt(sizeStr, 10) + 15;
        if (total <= end - start
          && String.fromCharCode(...bytes.subarray(end - total, end - total + 11)) === 'LYRICSBEGIN') {
          end -= total;
          strippedTail = true;
        }
      }
    }
  }
  while (start < end && bytes[start] === 0) start++;
  if (!isMpegAudioFrame(bytes, start)) return null;
  return bytes.slice(start, end);
}

/**
 * A copy of the FLAC keeping only STREAMINFO (0) and SEEKTABLE (3) metadata
 * blocks before the audio frames — dropping VORBIS_COMMENT (4), PICTURE (6),
 * APPLICATION (2), CUESHEET (5) and PADDING (1), plus any prepended ID3v2 tag.
 */
export function cleanFlac(bytes) {
  let pos = skipId3v2(bytes, 0);
  if (pos < 0 || pos + 4 > bytes.length) return null;
  if (bytes[pos] !== 0x66 || bytes[pos + 1] !== 0x4c || bytes[pos + 2] !== 0x61 || bytes[pos + 3] !== 0x43) {
    return null;
  }
  pos += 4;
  const blocks = [];
  let isLast = false;
  while (!isLast) {
    if (pos + 4 > bytes.length) return null;
    const header = bytes[pos];
    isLast = (header & 0x80) !== 0;
    const type = header & 0x7f;
    if (type === 127) return null;
    const length = (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3];
    const blockEnd = pos + 4 + length;
    if (blockEnd > bytes.length) return null;
    if (blocks.length === 0 && (type !== 0 || length !== 34)) return null;
    if (type === 0 || type === 3) {
      const copy = bytes.slice(pos, blockEnd);
      copy[0] = type;
      blocks.push(copy);
    }
    pos = blockEnd;
  }
  if (!blocks.length || pos >= bytes.length) return null;
  blocks[blocks.length - 1][0] |= 0x80;
  return concat([Uint8Array.of(0x66, 0x4c, 0x61, 0x43), ...blocks, bytes.subarray(pos)]);
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}
