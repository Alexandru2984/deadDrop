/**
 * Movie and document metadata removal, on files built byte by byte.
 *
 *   node test/scrub.selftest.mjs
 *
 * A phone video says where it was shot (©xyz under udta, or Apple's location
 * key under meta), when (every movie, track and media header), and on what.
 * The scrubber blanks those in place. What has to hold: none of it survives,
 * not one byte moves — so the sample offsets the player reads still point at
 * the same media — and anything that is not a well-formed movie is refused
 * rather than sent as it was.
 *
 * An office document says who wrote it, for which company and when, in its
 * property parts. Those are emptied; every other part must come out byte for
 * byte, the archive must still be one any ZIP reader accepts — checked with
 * Python's zipfile, which shares no code with ours — and an archive that
 * cannot be read is put to the person rather than sent unasked.
 */

import { scrubMovie, scrubbedName, isScrubbable, scrubFile, typeOf } from '../web/js/scrub.js';
import { deflateRawSync, deflateSync, inflateSync } from 'node:zlib';
import { zip, crc32 } from './lib/zip.mjs';
import { blankJpegMeta, jpegEnd, stripPngMeta, cleanPng, cleanWebp, cleanGif } from '../web/js/imagemeta.js';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

let failures = 0;
const ok = (c, m) => { if (c) console.log('  ✓', m); else { console.error('  ✗', m); failures++; } };

const enc = new TextEncoder();
const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
function box(type, ...parts) {
  const body = parts.flatMap((p) => (typeof p === 'string' ? [...enc.encode(p)] : [...p]));
  return [...u32(8 + body.length), ...enc.encode(type), ...body];
}
// A FullBox header whose first fields are creation and modification time.
const timed = (type, version, ...rest) => box(type, [version, 0, 0, 0],
  version === 1 ? [0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0xca, 0xfe, 0xba, 0xbe]
    : [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe], ...rest);

const GPS = '+44.4268+026.1025/';
const media = [...enc.encode('MEDIA-PAYLOAD-UNTOUCHED'), 1, 2, 3, 4, 5];
const movie = new Uint8Array([
  ...box('ftyp', 'isom', [0, 0, 2, 0], 'isommp41'),
  ...box('moov',
    timed('mvhd', 0, new Array(88).fill(7)),
    box('udta', box('©xyz', [0, 18, 0x15, 0xc7], GPS), box('©mod', 'Pixel 9 Pro')),
    box('meta', [0, 0, 0, 0], box('hdlr', new Array(20).fill(0)),
      box('keys', 'com.apple.quicktime.location.ISO6709'), box('ilst', GPS)),
    box('trak',
      timed('tkhd', 1, new Array(80).fill(9)),
      box('mdia', timed('mdhd', 0, [0, 0, 0x3e, 0x80, 0, 0, 0, 0]), box('hdlr', 'vide-handler')),
      box('udta', 'track-owner-serial-SN123456')),
    box('uuid', 'XMP-<exif:GPSLatitude>44,25.6N</exif:GPSLatitude>')),
  ...box('mdat', media),
]);

const file = new File([movie], 'VID_20261014_153212.mp4', { type: 'video/mp4' });
ok(isScrubbable(file), 'an MP4 is one of the files scrubbed before sending');
const out = await scrubMovie(file);
const bytes = new Uint8Array(await out.arrayBuffer());
const text = new TextDecoder('latin1').decode(bytes);

ok(bytes.length === movie.length, `nothing is added or removed (${movie.length} → ${bytes.length} bytes)`);
ok(!text.includes(GPS) && !text.includes('GPSLatitude') && !text.includes('location.ISO6709'),
  'no location survives: not in udta, not in meta, not in XMP');
ok(!text.includes('Pixel 9') && !text.includes('SN123456'), 'nor the device or a serial number');
ok(!text.includes('\xde\xad\xbe\xef') && !text.includes('\xca\xfe\xba\xbe'),
  'the creation and modification times are zero in every header, version 0 and 1');
const mdatAt = text.indexOf('mdat');
ok(mdatAt === movie.length - media.length - 4
  && bytes.subarray(mdatAt + 4).every((b, i) => b === media[i]),
  'the media sits where it was, byte for byte');
ok(text.includes('mvhd') && text.includes('tkhd') && text.includes('mdhd') && text.includes('hdlr'),
  'the boxes a player needs are all still there');
ok((text.match(/free/g) || []).length === 4, 'each blanked box reads as free space');
ok(out.name === 'video.mp4' && out.lastModified === 0,
  `a camera-generated name goes too (${out.name})`);
ok(scrubbedName('holiday.mov', 'video/quicktime') === 'holiday.mov', 'a name a person chose is kept');

// Not a movie, or a broken one: refused, never sent as it was.
const refused = async (bytesIn, name) => {
  try { await scrubMovie(new File([bytesIn], 'x.mp4', { type: 'video/mp4' })); return false; } catch { return true; }
};
ok(await refused(new Uint8Array([...box('ftyp', 'isom'), ...box('mdat', media)])), 'a file with no movie box is refused');
const overrun = movie.slice();
overrun.set(u32(0x7fffffff), 0);
ok(await refused(overrun), 'a box claiming more than the file holds is refused');
ok(await refused(new Uint8Array([0, 0, 0, 4, 0x66, 0x74, 0x79, 0x70])), 'a box shorter than its own header is refused');
ok(await refused(enc.encode('not a movie at all, just text that goes on')), 'plain text is refused');

// A 64-bit size, as long recordings use.
const large = new Uint8Array([...box('ftyp', 'isom'),
  0, 0, 0, 1, ...enc.encode('moov'), 0, 0, 0, 0, 0, 0, 0, 16 + 8 + GPS.length,
  ...box('udta', GPS)]);
const largeOut = new TextDecoder('latin1').decode(new Uint8Array(await (await scrubMovie(
  new File([large], 'a.mp4', { type: 'video/mp4' }))).arrayBuffer()));
ok(!largeOut.includes(GPS), 'boxes with a 64-bit size are walked as well');

// A long recording: the pictures and sound are carried over without being
// read. Only the boxes that describe the movie may come into memory.
{
  const bulk = new Uint8Array(8 * 1024 * 1024).fill(0x5a);
  const head = movie.subarray(0, movie.length - media.length - 8);
  const real = new File([head, new Uint8Array(u32(8 + bulk.length)), enc.encode('mdat'), bulk],
    'VID_20261014_153212.mp4', { type: 'video/mp4' });
  let read = 0;
  const counted = {
    name: real.name, type: real.type, size: real.size,
    slice(start, end) {
      const piece = real.slice(start, end);
      piece.arrayBuffer = () => { read += piece.size; return Blob.prototype.arrayBuffer.call(piece); };
      return piece;
    },
    arrayBuffer() { read += real.size; return real.arrayBuffer(); },
  };
  const cleaned = await scrubMovie(counted);
  const tail = new Uint8Array(await cleaned.slice(cleaned.size - bulk.length).arrayBuffer());
  ok(cleaned.size === real.size && tail.every((b) => b === 0x5a), 'a long movie comes out whole, its media untouched');
  ok(read < 64 * 1024, `and only its description was read — ${read} bytes of ${real.size}`);
  const cleanedText = new TextDecoder('latin1').decode(new Uint8Array(await cleaned.slice(0, head.length).arrayBuffer()));
  ok(!cleanedText.includes(GPS) && !cleanedText.includes('Pixel 9'), 'with its location and device gone as before');
}

// A HEIC photo handed over with no type is still recognised by its name.
const untyped = new File([new Uint8Array(4)], 'IMG_4021.HEIC', { type: '' });
ok(typeOf(untyped) === 'image/heic' && isScrubbable(untyped),
  'a photo that arrives without a type is judged by its extension');
ok(!isScrubbable(new File(['x'], 'notes.txt', { type: 'text/plain' })), 'and a text file is left alone');

// ── Office documents ──

const AUTHOR = 'Alice Example';
const COMPANY = 'Example Holdings SRL';
const TENANT = '72f988bf-86f1-41af-91ab-2d7cd011db47';
const BODY = '<w:document><w:body><w:p><w:r><w:t>The quarterly numbers are attached.</w:t></w:r></w:p></w:body></w:document>';
const docx = zip([
  { name: '[Content_Types].xml', data: '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>' },
  { name: '_rels/.rels', data: '<Relationships/>' },
  { name: 'word/document.xml', data: BODY, descriptor: true },
  { name: 'docProps/core.xml', data: `<cp:coreProperties><dc:creator>${AUTHOR}</dc:creator><cp:lastModifiedBy>${AUTHOR}</cp:lastModifiedBy><dcterms:created>2026-10-27T14:32:00Z</dcterms:created></cp:coreProperties>` },
  { name: 'docProps/app.xml', data: `<Properties><Company>${COMPANY}</Company><Template>C:\\Users\\alice\\Normal.dotm</Template><TotalTime>94</TotalTime></Properties>` },
  { name: 'docProps/custom.xml', data: `<Properties><property name="MSIP_Label_SiteId"><vt:lpwstr>${TENANT}</vt:lpwstr></property></Properties>`, deflate: false },
]);
const docIn = new File([docx], 'Quarterly report.docx', { type: '' });
ok(isScrubbable(docIn) && typeOf(docIn).includes('wordprocessingml'),
  'a Word document is recognised, even arriving without a type');
const docOut = await scrubFile(docIn);
const docBytes = Buffer.from(await docOut.arrayBuffer());

const dir = mkdtempSync(join(tmpdir(), 'dd-scrub-'));
const inspect = (bytes) => {
  const path = join(dir, 'doc.zip');
  writeFileSync(path, bytes);
  // Reads every part, checks every CRC, and reports what a reader sees.
  return JSON.parse(execFileSync('python3', ['-I', '-c', `
import json, sys, zipfile, xml.parsers.expat
def wellformed(data):
    try:
        xml.parsers.expat.ParserCreate().Parse(data, True)
        return True
    except xml.parsers.expat.ExpatError:
        return False
z = zipfile.ZipFile(sys.argv[1])
bad = z.testzip()
print(json.dumps({
  "bad": bad,
  "comment": z.comment.decode("latin1"),
  "parts": {i.filename: z.read(i).decode("latin1" if i.filename.endswith(".bin") else "utf-8") for i in z.infolist()},
  "malformed": [i.filename for i in z.infolist() if i.filename.endswith((".xml", ".rels")) and not wellformed(z.read(i))],
  "times": sorted({i.date_time for i in z.infolist()}),
  "extra": sum(len(i.extra) + len(i.comment) for i in z.infolist()),
}))`, path], { encoding: 'utf8' }));
};
try {
  const seen = inspect(docBytes);
  ok(seen.bad === null, 'the rebuilt archive opens, and every part passes its checksum');
  const all = Object.values(seen.parts).join('') + seen.comment;
  ok(!all.includes(AUTHOR), 'the author and last editor are gone');
  ok(!all.includes(COMPANY) && !all.includes('alice') && !all.includes('<TotalTime>'),
    'so are the company, the template path and the editing time');
  ok(!all.includes(TENANT), "and the custom properties, with a sensitivity label's tenant ID");
  ok(!docBytes.includes('ALICE-LAPTOP') && seen.comment === '' && seen.extra === 0,
    'comments and extra fields are dropped from the archive itself');
  ok(seen.times.length === 1 && seen.times[0].join() === '1980,1,1,0,0,0',
    `every part's time is 1980-01-01 (${JSON.stringify(seen.times)})`);
  ok(seen.parts['word/document.xml'] === BODY, 'the document itself is unchanged');
  ok(/coreProperties/.test(seen.parts['docProps/core.xml']) && /extended-properties/.test(seen.parts['docProps/app.xml']),
    'the property parts are still there, empty, so Office finds what its index lists');
  ok(docOut.name === 'Quarterly report.docx' && docOut.type.includes('wordprocessingml') && docOut.lastModified === 0,
    'the name a person gave it is kept');

  // The untouched parts are copied as they were compressed, not re-packed.
  const original = deflateRawSync(Buffer.from(BODY));
  ok(docBytes.includes(original), 'other parts are carried byte for byte, still compressed');

  // OpenDocument: meta.xml is emptied, keeping the version it declared, and
  // the uncompressed mimetype stays the first part, as the format requires.
  const odt = zip([
    { name: 'mimetype', data: 'application/vnd.oasis.opendocument.text', deflate: false },
    { name: 'content.xml', data: '<office:document-content office:version="1.3"/>' },
    { name: 'meta.xml', data: `<office:document-meta office:version="1.3"><office:meta><meta:initial-creator>${AUTHOR}</meta:initial-creator><dc:creator>${AUTHOR}</dc:creator><meta:editing-duration>PT1H2M</meta:editing-duration></office:meta></office:document-meta>` },
  ]);
  const odtOut = Buffer.from(await (await scrubFile(new File([odt], 'notes.odt', { type: 'application/vnd.oasis.opendocument.text' }))).arrayBuffer());
  const odtSeen = inspect(odtOut);
  ok(odtSeen.bad === null && !JSON.stringify(odtSeen.parts).includes(AUTHOR) && !odtSeen.parts['meta.xml'].includes('PT1H2M'),
    'an OpenDocument file loses its creator and editing time');
  ok(odtSeen.parts['meta.xml'].includes('office:version="1.3"'), 'and keeps the version its meta part declared');
  ok(odtOut.subarray(30, 38).toString() === 'mimetype' && odtOut.readUInt16LE(8) === 0,
    'mimetype is still first and stored');

  // What names the person out of their sight: where the template was, the
  // accounts behind comment authors, the printer and its driver's notes.
  const OFFICE_REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const EMAIL = 'alice@example.com';
  const LIVE_ID = '9c4e0d1a2b3c4d5e';
  const devmode = () => {
    const d = Buffer.alloc(220 + 64);
    d.write('\\\\PRINT01\\Floor3-HP', 0, 'utf16le');
    d.writeUInt16LE(0x0401, 64); // dmSpecVersion
    d.writeUInt16LE(220, 68); // dmSize
    d.writeUInt16LE(64, 70); // dmDriverExtra
    d.writeUInt16LE(2, 76); // landscape
    d.write('A4', 102, 'utf16le'); // dmFormName
    d.write('alice JOB-1234', 220, 'utf16le');
    return d;
  };
  const traced = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: BODY },
    { name: 'word/_rels/document.xml.rels', data: `<Relationships><Relationship Id="rId1" Type="${OFFICE_REL}/styles" Target="styles.xml"/></Relationships>` },
    { name: 'word/_rels/settings.xml.rels', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
      `<Relationship Id="rId2" Type="${OFFICE_REL}/mailMergeSource" Target="file:///C:\\Users\\alice\\Documents\\Guests.xlsx" TargetMode="External"/>` +
      `<Relationship Id="rId1" Type="${OFFICE_REL}/attachedTemplate" TargetMode='External' Target='file:///C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Templates\\Normal.dotm'/></Relationships>` },
    { name: 'word/people.xml', data: '<w15:people xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">' +
      `<w15:person w15:author="${AUTHOR}"><w15:presenceInfo w15:providerId="AD" w15:userId="S::${EMAIL}::4f1c2d3e"/></w15:person>` +
      `<w15:person w15:author="Bob &quot;B&quot; Jones"><w15:presenceInfo w15:providerId="Windows Live" w15:userId="${LIVE_ID}"/></w15:person></w15:people>` },
    { name: 'word/printerSettings/printerSettings1.bin', data: devmode() },
  ]);
  const tracedOut = Buffer.from(await (await scrubFile(new File([traced], 'Invitation.docx', { type: '' }))).arrayBuffer());
  const tracedSeen = inspect(tracedOut);
  const utf16 = (text) => Buffer.from(text, 'utf16le').toString('latin1');
  ok(tracedSeen.bad === null && tracedSeen.malformed.length === 0, 'the rewritten parts are still well-formed XML');
  const rels = tracedSeen.parts['word/_rels/settings.xml.rels'];
  ok(!rels.includes('alice') && rels.includes('Target="Normal.dotm"') && rels.includes('Target="Guests.xlsx"'),
    "a Word template's path, with the user name in it, keeps only the file name — a mail merge's data too");
  ok(tracedSeen.parts['word/_rels/document.xml.rels'].includes('Target="styles.xml"'), 'the links inside the document are left alone');
  const people = tracedSeen.parts['word/people.xml'];
  ok(!people.includes(EMAIL) && !people.includes(LIVE_ID) && !/providerId="(?:AD|Windows Live)"/.test(people),
    "the work e-mail and Microsoft account behind comment authors' names are gone");
  ok(people.includes(`w15:userId="${AUTHOR}"`) && people.includes('w15:userId="Bob &quot;B&quot; Jones"')
    && (people.match(/w15:providerId="None"/g) || []).length === 2,
    "and each says what Office writes for someone not signed in: the name, provider None");
  const printer = Buffer.from(tracedSeen.parts['word/printerSettings/printerSettings1.bin'], 'latin1');
  ok(printer.length === devmode().length && !printer.includes(utf16('PRINT01')) && !printer.includes(utf16('alice')),
    "the printer's name and its driver's notes on the user are zeroed");
  ok(printer.readUInt16LE(68) === 220 && printer.readUInt16LE(76) === 2 && printer.includes(utf16('A4')),
    'while the paper, the orientation and the settings around them stay');

  const book = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'xl/workbook.xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ' +
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" mc:Ignorable="x15">' +
      '<fileVersion appName="xl" lastEdited="7" lowestEdited="7" rupBuild="27425"/><workbookPr defaultThemeVersion="202300"/>' +
      '<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:Choice Requires="x15">' +
      '<x15ac:absPath url="C:\\Users\\alice\\OneDrive - Example Holdings\\Budget\\" xmlns:x15ac="http://schemas.microsoft.com/office/spreadsheetml/2010/11/ac"/>' +
      '</mc:Choice></mc:AlternateContent><bookViews><workbookView xWindow="-110" yWindow="-110"/></bookViews>' +
      '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets><calcPr calcId="191029"/></workbook>' },
    { name: 'xl/persons/person.xml', data: '<personList xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments">' +
      `<person displayName="${AUTHOR}" id="{6A3E1F02-1B2C-4D5E-8F90-A1B2C3D4E5F6}" userId="${EMAIL}" providerId="AD"/></personList>` },
  ]);
  const bookSeen = inspect(Buffer.from(await (await scrubFile(new File([book], 'Budget.xlsx', { type: '' }))).arrayBuffer()));
  const workbook = bookSeen.parts['xl/workbook.xml'];
  ok(bookSeen.malformed.length === 0 && !workbook.includes('alice') && !workbook.includes('absPath'),
    'the folder Excel last saved a workbook in is gone');
  ok(workbook.includes('<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>') && workbook.includes('<bookViews>'),
    'and the rest of the workbook is as it was');
  ok(bookSeen.parts['xl/persons/person.xml'].includes(`userId="${AUTHOR}" providerId="None"`) && !bookSeen.parts['xl/persons/person.xml'].includes(EMAIL),
    "so is the account behind an Excel comment's author");

  const deck = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'ppt/authors.xml', data: '<p188:authorLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main">' +
      `<p188:author id="{1A2B3C4D-0000-4000-8000-000000000001}" name="${AUTHOR}" initials="AE" userId="S::${EMAIL}::8d3c" providerId="AD"/></p188:authorLst>` },
    { name: 'ppt/commentAuthors.xml', data: '<p:cmAuthorLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">' +
      `<p:cmAuthor id="1" name="${AUTHOR}" initials="AE" lastIdx="1" clrIdx="0"><p:extLst><p:ext uri="{19B8F6BF-5375-455C-9EA6-DF929625EA0E}">` +
      `<p15:presenceInfo xmlns:p15="http://schemas.microsoft.com/office/powerpoint/2012/main" userId="S::${EMAIL}::8d3c" providerId="AD"/>` +
      '</p:ext></p:extLst></p:cmAuthor></p:cmAuthorLst>' },
  ]);
  const deckSeen = inspect(Buffer.from(await (await scrubFile(new File([deck], 'Pitch.pptx', { type: '' }))).arrayBuffer()));
  ok(deckSeen.malformed.length === 0 && !JSON.stringify(deckSeen.parts).includes(EMAIL)
    && deckSeen.parts['ppt/authors.xml'].includes(`name="${AUTHOR}" initials="AE" userId="${AUTHOR}" providerId="None"`)
    && deckSeen.parts['ppt/commentAuthors.xml'].includes(`userId="${AUTHOR}" providerId="None"`),
    "and behind a PowerPoint comment's, in both the new and the older list");

  // Identifiers Office keeps through every copy, which match a copy to the
  // original on the author's disk.
  const W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"';
  const stamped = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: `<w:document ${W}><w:body>` +
      '<w:p w14:paraId="1A2B3C4D" w14:textId="77777777" w:rsidR="00A1B2C3" w:rsidRDefault="00D4E5F6" w:rsidP="00A1B2C3">' +
      '<w:r w:rsidRPr="00D4E5F6"><w:t>The quarterly numbers are attached.</w:t></w:r></w:p>' +
      '<w:sectPr w:rsidR="00A1B2C3" w:rsidSect="00D4E5F6"/></w:body></w:document>' },
    { name: 'word/settings.xml', data: `<w:settings ${W}><w:zoom w:percent="100"/>` +
      '<w:rsids><w:rsidRoot w:val="00A1B2C3"/><w:rsid w:val="00A1B2C3"/><w:rsid w:val="00D4E5F6"/></w:rsids>' +
      '<w14:docId w14:val="5B1C2D3E"/><w15:docId w15:val="{6A1B2C3D-4E5F-4061-8273-94A5B6C7D8E9}"/></w:settings>' },
    { name: 'word/styles.xml', data: `<w:styles ${W}><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:rsid w:val="00A1B2C3"/></w:style></w:styles>` },
    { name: 'word/commentsExtended.xml', data: `<w15:commentsEx ${W}><w15:commentEx w15:paraId="1a2b3c4d" w15:done="0"/></w15:commentsEx>` },
    { name: 'word/commentsIds.xml', data: '<w16cid:commentsIds xmlns:w16cid="http://schemas.microsoft.com/office/word/2016/wordml/cid">' +
      '<w16cid:commentId w16cid:paraId="1A2B3C4D" w16cid:durableId="2B3C4D5E"/></w16cid:commentsIds>' },
  ]);
  const stampedSeen = inspect(Buffer.from(await (await scrubFile(new File([stamped], 'Report.docx', { type: '' }))).arrayBuffer()));
  const wordAll = Object.values(stampedSeen.parts).join('');
  ok(stampedSeen.bad === null && stampedSeen.malformed.length === 0 && !/rsid|docId|00A1B2C3|00D4E5F6|5B1C2D3E|6A1B2C3D/i.test(wordAll),
    "Word's editing sessions, on every paragraph and in the settings, and the document's own IDs, are gone");
  const paraId = /<w:p w14:paraId="([0-9A-F]{8})" w14:textId="([0-9A-F]{8})">/.exec(stampedSeen.parts['word/document.xml']);
  ok(paraId && paraId[1] !== '1A2B3C4D' && paraId[2] !== '77777777' && parseInt(paraId[1], 16) < 0x80000000
    && stampedSeen.parts['word/commentsExtended.xml'].includes(`w15:paraId="${paraId[1]}"`)
    && stampedSeen.parts['word/commentsIds.xml'].includes(`w16cid:paraId="${paraId[1]}"`)
    && !/2B3C4D5E/.test(stampedSeen.parts['word/commentsIds.xml']),
    'paragraph and comment IDs are new, and what pointed at the old ones points at the new');
  ok(stampedSeen.parts['word/document.xml'].includes('<w:r><w:t>The quarterly numbers are attached.</w:t></w:r>')
    && stampedSeen.parts['word/styles.xml'].includes('<w:name w:val="heading 1"/></w:style>') && stampedSeen.parts['word/settings.xml'].includes('<w:zoom w:percent="100"/>'),
    'and the text, the styles and the settings are as they were');

  const EXT_URI = '{B025F937-C7B1-47D3-B67F-A62EFF666E3E}';
  const stampedBook = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'xl/workbook.xml', data: '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:xr="http://schemas.microsoft.com/office/spreadsheetml/2014/revision" xmlns:xr6="http://schemas.microsoft.com/office/spreadsheetml/2016/revision6" xmlns:xr10="http://schemas.microsoft.com/office/spreadsheetml/2016/revision10">' +
      '<xr:revisionPtr revIDLastSave="0" documentId="13_ncr:1_{F1E2D3C4-B5A6-4978-8695-A4B3C2D1E0F9}" xr6:coauthVersionLast="47" xr6:coauthVersionMax="47" xr10:uidLastSave="{00000000-0000-0000-0000-000000000000}"/>' +
      '<sheets><sheet name="Budget" sheetId="1"/></sheets></workbook>' },
    { name: 'xl/worksheets/sheet1.xml', data: '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:xr="http://schemas.microsoft.com/office/spreadsheetml/2014/revision" xr:uid="{0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D}">' +
      `<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>1200</t></is></c></row></sheetData><extLst><ext uri="${EXT_URI}"/></extLst></worksheet>` },
    { name: 'xl/tables/table1.xml', data: '<table xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:xr="http://schemas.microsoft.com/office/spreadsheetml/2014/revision" xmlns:xr3="http://schemas.microsoft.com/office/spreadsheetml/2016/revision3" id="1" xr:uid="{1B2C3D4E-5F60-4B7C-8D9E-0F1A2B3C4D5E}" name="Costs" ref="A1:A2">' +
      '<tableColumns count="1"><tableColumn id="1" xr3:uid="{2C3D4E5F-6071-4C8D-9EAF-1A2B3C4D5E6F}" name="Amount"/></tableColumns></table>' },
  ]);
  const stampedBookSeen = inspect(Buffer.from(await (await scrubFile(new File([stampedBook], 'Budget.xlsx', { type: '' }))).arrayBuffer()));
  const bookAll = Object.values(stampedBookSeen.parts).join('');
  ok(stampedBookSeen.malformed.length === 0 && !/revisionPtr|documentId|xr\d*:uid|F1E2D3C4|0A1B2C3D|1B2C3D4E|2C3D4E5F/.test(bookAll),
    "Excel's document ID, and the IDs of its sheets, tables and columns, are gone");
  ok(bookAll.includes('<sheets><sheet name="Budget" sheetId="1"/></sheets>') && bookAll.includes('<t>1200</t>')
    && bookAll.includes(`<ext uri="${EXT_URI}"/>`) && bookAll.includes('<tableColumn id="1" name="Amount"/>'),
    "while the cells, the table, and the fixed IDs naming Office's extensions stay");

  const SLIDE_ID = '3168075583';
  const SHAPE_ID = '{0F1E2D3C-4B5A-4978-8796-A5B4C3D2E1F0}';
  const stampedDeck = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'ppt/slides/slide1.xml', data: '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree>' +
      `<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title 1"><a:extLst><a:ext uri="{FF2B5EF4-FFF2-40B4-BE49-F238E27FC236}"><a16:creationId xmlns:a16="http://schemas.microsoft.com/office/drawing/2014/main" id="${SHAPE_ID}"/></a:ext></a:extLst></p:cNvPr></p:nvSpPr></p:sp>` +
      `</p:spTree></p:cSld><p:extLst><p:ext uri="{BB962C8B-B14F-4D97-AF65-F5344CB8AC3E}"><p14:creationId xmlns:p14="http://schemas.microsoft.com/office/powerpoint/2010/main" val="${SLIDE_ID}"/></p:ext></p:extLst></p:sld>` },
    { name: 'ppt/comments/modernComment_100_BCD3B6F.xml', data: '<p188:cmLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main" xmlns:pc="http://schemas.microsoft.com/office/powerpoint/2013/main/command" xmlns:ac="http://schemas.microsoft.com/office/drawing/2013/main/command">' +
      `<p188:cm id="{5D6E7F80-91A2-4B3C-8D4E-5F60718293A4}"><ac:deMkLst><pc:docMk/><pc:sldMk cId="0" creationId="${SLIDE_ID}"/><ac:spMk id="2" creationId="${SHAPE_ID}"/></ac:deMkLst></p188:cm></p188:cmLst>` },
    { name: 'ppt/revisionInfo.xml', data: '<p1510:revInfo xmlns:p1510="http://schemas.microsoft.com/office/powerpoint/2015/10/main"><p1510:revLst><p1510:client id="{9E8D7C6B-5A49-4382-9170-6F5E4D3C2B1A}" v="2541" dt="2026-10-27T14:32:00.000"/></p1510:revLst></p1510:revInfo>' },
    { name: 'ppt/changesInfos/changesInfo1.xml', data: '<pc:chgInfo xmlns:pc="http://schemas.microsoft.com/office/powerpoint/2013/main/command">' +
      `<pc:docChgLst><pc:chgData name="${AUTHOR}" userId="S::${EMAIL}::7e1f" providerId="AD" clId="Web-{9E8D7C6B-5A49-4382-9170-6F5E4D3C2B1A}"/></pc:docChgLst></pc:chgInfo>` },
  ]);
  const stampedDeckSeen = inspect(Buffer.from(await (await scrubFile(new File([stampedDeck], 'Pitch.pptx', { type: '' }))).arrayBuffer()));
  const slide = stampedDeckSeen.parts['ppt/slides/slide1.xml'];
  const comment = stampedDeckSeen.parts['ppt/comments/modernComment_100_BCD3B6F.xml'];
  const newSlideId = /p14:creationId [^>]*val="(\d+)"/.exec(slide)?.[1];
  const newShapeId = /a16:creationId [^>]*id="(\{[0-9A-F-]{36}\})"/.exec(slide)?.[1];
  ok(stampedDeckSeen.malformed.length === 0 && newSlideId && newShapeId && !JSON.stringify(stampedDeckSeen.parts).includes(SLIDE_ID)
    && !JSON.stringify(stampedDeckSeen.parts).includes(SHAPE_ID),
    "every slide's and shape's creation ID is a new one");
  ok(comment.includes(`<pc:sldMk cId="0" creationId="${newSlideId}"/>`) && comment.includes(`<ac:spMk id="2" creationId="${newShapeId}"/>`),
    'and a comment still points at its slide and shape');
  ok(!/9E8D7C6B|2026-10-27/.test(stampedDeckSeen.parts['ppt/revisionInfo.xml']) && /revInfo/.test(stampedDeckSeen.parts['ppt/revisionInfo.xml'])
    && !stampedDeckSeen.parts['ppt/changesInfos/changesInfo1.xml'].includes(EMAIL),
    'the last client to save, and when, are gone, and the account behind a change');

  // A document taken from SharePoint carries the library's record of it.
  const SITE = 'https://example.sharepoint.com/sites/Finance/_layouts/15/DocIdRedir.aspx?ID=FIN-1234-56';
  const spProps = (decl) => `${decl}<p:properties xmlns:p="http://schemas.microsoft.com/office/2006/metadata/properties" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
    `<documentManagement><_dlc_DocId xmlns="http://schemas.microsoft.com/sharepoint/v3">FIN-1234-56</_dlc_DocId><_dlc_DocIdUrl xmlns="http://schemas.microsoft.com/sharepoint/v3"><Url>${SITE}</Url><Description>FIN-1234-56</Description></_dlc_DocIdUrl>` +
    `<SharedWithUsers xmlns="ab12cd34-0000-4000-8000-000000000000"><UserInfo><DisplayName>Bob Jones</DisplayName><AccountId>15</AccountId><AccountType/></UserInfo></SharedWithUsers></documentManagement></p:properties>`;
  const BIBLIOGRAPHY = '<?xml version="1.0" standalone="yes"?><b:Sources xmlns:b="http://schemas.openxmlformats.org/officeDocument/2006/bibliography" SelectedStyle="/APA.XSL"><b:Source><b:Tag>Smi26</b:Tag></b:Source></b:Sources>';
  const library = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: BODY },
    { name: 'customXml/item1.xml', data: spProps('<?xml version="1.0"?>') },
    { name: 'customXml/item2.xml', data: Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(spProps('<?xml version="1.0" encoding="utf-16"?>'), 'utf16le')]) },
    { name: 'customXml/item3.xml', data: '<?xml version="1.0" encoding="UTF-8"?><CoverPageProperties xmlns="http://schemas.microsoft.com/office/2006/coverPageProps">' +
      '<PublishDate>2026-10-27</PublishDate><Abstract>Quarterly results</Abstract><CompanyAddress>Str. Example 1, Bucharest</CompanyAddress><CompanyPhone>+40 21 000 0000</CompanyPhone><CompanyFax/><CompanyEmail>office@example.ro</CompanyEmail></CoverPageProperties>' },
    { name: 'customXml/item4.xml', data: BIBLIOGRAPHY },
  ]);
  const libraryOut = Buffer.from(await (await scrubFile(new File([library], 'Report.docx', { type: '' }))).arrayBuffer());
  const librarySeen = inspect(libraryOut);
  const items = JSON.stringify(librarySeen.parts);
  ok(librarySeen.bad === null && librarySeen.malformed.length === 0 && !/sharepoint|FIN-1234|Bob Jones/.test(items)
    && librarySeen.parts['customXml/item1.xml'].includes('<p:properties xmlns:p="http://schemas.microsoft.com/office/2006/metadata/properties"/>')
    && librarySeen.parts['customXml/item2.xml'].includes('<p:properties xmlns:p="http://schemas.microsoft.com/office/2006/metadata/properties"/>'),
    "SharePoint's record of a document — its address, ID, and whom it was shared with — is emptied, whether stored as UTF-8 or UTF-16");
  const cover = librarySeen.parts['customXml/item3.xml'];
  ok(!/Bucharest|\+40|office@|2026-10-27/.test(cover) && cover.includes('<Abstract>Quarterly results</Abstract>') && cover.includes('<CompanyFax/>'),
    "a cover page's company address, phone, e-mail and date are emptied; its abstract is content, and stays");
  ok(libraryOut.includes(deflateRawSync(Buffer.from(BIBLIOGRAPHY))), 'and a bibliography is carried as it was');

  const SETUP = Buffer.from('PRINT01 Floor3 alice JOB-1234').toString('base64');
  const odtPrinted = zip([
    { name: 'mimetype', data: 'application/vnd.oasis.opendocument.text', deflate: false },
    { name: 'content.xml', data: '<office:document-content office:version="1.3"/>' },
    { name: 'settings.xml', data: '<office:document-settings xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0">' +
      '<office:settings><config:config-item-set config:name="ooo:configuration-settings">' +
      '<config:config-item config:name="PrinterName" config:type="string">PRINT01 Floor3 (alice)</config:config-item>' +
      `<config:config-item config:type="base64Binary" config:name="PrinterSetup">${SETUP}</config:config-item>` +
      '<config:config-item config:name="PrinterIndependentLayout" config:type="string">high-resolution</config:config-item>' +
      '</config:config-item-set><config:config-item-set config:name="ooo:view-settings">' +
      '<config:config-item config:name="PrinterName" config:type="string"/><config:config-item config:name="ViewId" config:type="string">view2</config:config-item>' +
      '</config:config-item-set></office:settings></office:document-settings>' },
  ]);
  const odtPrintedSeen = inspect(Buffer.from(await (await scrubFile(new File([odtPrinted], 'notes.odt', { type: '' }))).arrayBuffer()));
  const odfSettings = odtPrintedSeen.parts['settings.xml'];
  ok(odtPrintedSeen.malformed.length === 0 && !odfSettings.includes('alice') && !odfSettings.includes(SETUP),
    "LibreOffice's printer name and settings are emptied");
  ok(odfSettings.includes('config:name="PrinterIndependentLayout" config:type="string">high-resolution<') && odfSettings.includes('>view2<'),
    'and its other settings kept');

  const ODF_NS = 'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:officeooo="http://openoffice.org/2009/office"';
  const odtSessions = zip([
    { name: 'mimetype', data: 'application/vnd.oasis.opendocument.text', deflate: false },
    { name: 'content.xml', data: `<office:document-content ${ODF_NS} office:version="1.3"><office:automatic-styles>` +
      '<style:style style:name="P1" style:family="paragraph"><style:text-properties officeooo:rsid="00123abc" officeooo:paragraph-rsid="00123abc"/></style:style>' +
      '<style:style style:name="T1" style:family="text"><style:text-properties style:font-name="Liberation Serif" officeooo:rsid="0045def0"/></style:style>' +
      '</office:automatic-styles><office:body><office:text><text:p text:style-name="P1">The quarterly numbers are attached.</text:p></office:text></office:body></office:document-content>' },
    { name: 'styles.xml', data: `<office:document-styles ${ODF_NS}><office:styles><style:default-style style:family="paragraph"><style:text-properties officeooo:rsid="00123abc"/></style:default-style></office:styles></office:document-styles>` },
    { name: 'settings.xml', data: '<office:document-settings xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0">' +
      '<office:settings><config:config-item-set config:name="ooo:configuration-settings">' +
      '<config:config-item config:name="Rsid" config:type="int">4567920</config:config-item><config:config-item config:name="RsidRoot" config:type="int">1194684</config:config-item>' +
      '<config:config-item config:name="PrinterIndependentLayout" config:type="string">high-resolution</config:config-item>' +
      '</config:config-item-set></office:settings></office:document-settings>' },
  ]);
  const odtSessionsSeen = inspect(Buffer.from(await (await scrubFile(new File([odtSessions], 'notes.odt', { type: '' }))).arrayBuffer()));
  const odfAll = Object.values(odtSessionsSeen.parts).join('');
  ok(odtSessionsSeen.malformed.length === 0 && !/rsid|00123abc|0045def0|4567920|1194684/i.test(odfAll),
    "LibreOffice's editing sessions, on its styles and in its settings, are gone");
  ok(odfAll.includes('<style:text-properties style:font-name="Liberation Serif"/>') && odfAll.includes('>The quarterly numbers are attached.</text:p>')
    && odfAll.includes('>high-resolution<'),
    'and the formatting, the text and the other settings stay');

  // Comments and tracked changes are content and stay, but the person is
  // asked first, told whose names they carry.
  const keptOf = async (entries, name) => (await scrubFile(new File([zip(entries)], name, { type: '' }))).kept ?? null;
  const reviewed = await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: `<w:document ${W}><w:body><w:tbl><w:tblPr><w:tblBorders><w:insideH w:val="single"/></w:tblBorders></w:tblPr></w:tbl>` +
      '<w:p><w:ins w:id="1" w:author="Carol Reviewer" w:date="2026-10-27T14:32:00Z"><w:r><w:t>six</w:t></w:r></w:ins>' +
      '<w:del w:id="2" w:author="Carol Reviewer"><w:r><w:delText>five</w:delText></w:r></w:del></w:p></w:body></w:document>' },
    { name: 'word/comments.xml', data: `<w:comments ${W}><w:comment w:id="0" w:author="Bob Jones" w:initials="BJ"><w:p><w:r><w:t>Check this</w:t></w:r></w:p></w:comment>` +
      '<w:comment w:id="1" w:author="Ana &amp; Co &#x219B;"/></w:comments>' },
  ], 'Plan.docx');
  ok(reviewed?.comments && reviewed.changes && [...reviewed.people].sort().join('|') === 'Ana & Co ↛|Bob Jones|Carol Reviewer',
    `a Word document's comments and tracked changes are noticed, with their authors (${JSON.stringify(reviewed)})`);
  ok(await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: `<w:document ${W}><w:body><w:tblBorders><w:insideH/><w:insideV/></w:tblBorders><w:moveFromRangeStart w:id="1"/><w:p><w:r><w:t>Meet at six.</w:t></w:r></w:p></w:body></w:document>` },
    { name: 'word/comments.xml', data: `<w:comments ${W}/>` },
  ], 'Clean.docx') === null && docOut.kept === undefined,
    'and one with neither is sent without asking — table borders and empty lists are not mistaken for them');
  const sheetNotes = await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'xl/comments1.xml', data: '<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>Dan Analyst</author><author>tc={11111111-2222-4333-8444-555555555555}</author></authors>' +
      '<commentList><comment ref="A1" authorId="0"><text><t>Too high</t></text></comment></commentList></comments>' },
    { name: 'xl/threadedComments/threadedComment1.xml', data: '<ThreadedComments xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments">' +
      '<threadedComment ref="B2" dT="2026-10-27T14:32:00.00" personId="{AAAAAAAA-0000-4000-8000-000000000001}" id="{BBBBBBBB-0000-4000-8000-000000000001}"><text>Why?</text></threadedComment></ThreadedComments>' },
    { name: 'xl/persons/person.xml', data: '<personList xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments">' +
      `<person displayName="Eve Finance" id="{AAAAAAAA-0000-4000-8000-000000000001}" userId="${EMAIL}" providerId="AD"/>` +
      '<person displayName="Frank Former" id="{AAAAAAAA-0000-4000-8000-000000000002}" userId="frank" providerId="None"/></personList>' },
  ], 'Budget.xlsx');
  ok(sheetNotes?.comments && !sheetNotes.changes && [...sheetNotes.people].sort().join('|') === 'Dan Analyst|Eve Finance',
    `Excel's notes and threaded comments are noticed, named by who wrote them and no one else (${JSON.stringify(sheetNotes)})`);
  const deckNotes = await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'ppt/comments/modernComment_100_1.xml', data: '<p188:cmLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main">' +
      '<p188:cm id="{CCCCCCCC-0000-4000-8000-000000000001}" authorId="{DDDDDDDD-0000-4000-8000-000000000001}"><p188:txBody/></p188:cm></p188:cmLst>' },
    { name: 'ppt/authors.xml', data: '<p188:authorLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main">' +
      '<p188:author id="{DDDDDDDD-0000-4000-8000-000000000001}" name="Grace Designer" initials="GD" userId="Grace Designer" providerId="None"/>' +
      '<p188:author id="{DDDDDDDD-0000-4000-8000-000000000002}" name="Heidi Gone" initials="HG" userId="Heidi Gone" providerId="None"/></p188:authorLst>' },
  ], 'Pitch.pptx');
  ok(deckNotes?.comments && deckNotes.people.join('|') === 'Grace Designer',
    `so are PowerPoint's (${JSON.stringify(deckNotes)})`);
  const odtNotes = await keptOf([
    { name: 'mimetype', data: 'application/vnd.oasis.opendocument.text', deflate: false },
    { name: 'content.xml', data: '<office:document-content><office:body><office:text><text:tracked-changes text:track-changes="true">' +
      '<text:changed-region text:id="ct1"><text:insertion><office:change-info><dc:creator>Judy Editor</dc:creator><dc:date>2026-10-27T14:32:00</dc:date></office:change-info></text:insertion></text:changed-region></text:tracked-changes>' +
      '<text:p><office:annotation office:name="n1"><dc:creator>Ivan Lector</dc:creator><text:p>Source?</text:p></office:annotation>Meet at six.<office:annotation-end office:name="n1"/></text:p></office:text></office:body></office:document-content>' },
  ], 'notes.odt');
  ok(odtNotes?.comments && odtNotes.changes && [...odtNotes.people].sort().join('|') === 'Ivan Lector|Judy Editor',
    `and LibreOffice's (${JSON.stringify(odtNotes)})`);

  // What is hidden is one click from whoever receives it.
  const hiddenDoc = await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: `<w:document ${W}><w:body><w:p><w:r><w:t>Meet at six.</w:t></w:r>` +
      '<w:r><w:rPr><w:b/><w:vanish/></w:rPr><w:t xml:space="preserve">Real budget: 2.4M</w:t></w:r></w:p></w:body></w:document>' },
  ], 'Hidden.docx');
  ok(hiddenDoc?.hiddenText && !hiddenDoc.comments && !hiddenDoc.changes, 'hidden text in a Word document is noticed');
  ok(await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: `<w:document ${W}><w:body><w:p><w:pPr><w:rPr><w:vanish/></w:rPr></w:pPr><w:r><w:t>Shown</w:t></w:r>` +
      '<w:r><w:rPr><w:vanish w:val="0"/></w:rPr><w:t>Also shown</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t xml:space="preserve"> </w:t></w:r></w:p></w:body></w:document>' },
  ], 'Shown.docx') === null, 'but not a hidden paragraph mark, text marked not hidden, or a hidden space');
  const hiddenBook = await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'xl/workbook.xml', data: '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' +
      '<sheet name="Budget" sheetId="1" r:id="rId1"/><sheet name="Salaries &amp; bonuses" sheetId="2" state="hidden" r:id="rId2"/>' +
      '<sheet name="Lists" sheetId="3" state="veryHidden" r:id="rId3"/><sheet name="Notes" sheetId="4" state="visible" r:id="rId4"/></sheets></workbook>' },
  ], 'Budget.xlsx');
  ok(hiddenBook?.sheets.join('|') === 'Salaries & bonuses|Lists', `hidden sheets are noticed by name, very hidden ones too (${JSON.stringify(hiddenBook)})`);
  const hiddenDeck = await keptOf([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'ppt/slides/slide1.xml', data: '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>' },
    { name: 'ppt/slides/slide2.xml', data: '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" show="0"/>' },
  ], 'Pitch.pptx');
  ok(hiddenDeck?.hiddenSlides && !hiddenDeck.comments, 'and so are hidden slides');

  // LibreOffice hides by style, by section and by field.
  const odfKept = (mime, content, styles = '<office:document-styles/>') => keptOf([
    { name: 'mimetype', data: `application/vnd.oasis.opendocument.${mime}`, deflate: false },
    { name: 'content.xml', data: `<office:document-content>${content}</office:document-content>` },
    { name: 'styles.xml', data: styles },
  ], `notes.od${mime[0]}`);
  const autoStyles = (...styles) => `<office:automatic-styles>${styles.join('')}</office:automatic-styles>`;
  const textStyle = (name, props, parent = '') =>
    `<style:style style:name="${name}" style:family="text"${parent && ` style:parent-style-name="${parent}"`}>${props && `<style:text-properties ${props}/>`}</style:style>`;
  const odtText = (body) => `<office:body><office:text>${body}</office:text></office:body>`;
  const hiddenSpan = await odfKept('text', autoStyles(textStyle('T1', 'fo:font-weight="bold" text:display="none"')) +
    odtText('<text:p>Meet at six.<text:span text:style-name="T1"> Real budget: 2.4M</text:span></text:p>'));
  ok(hiddenSpan?.hiddenText && !hiddenSpan.comments && hiddenSpan.removable === false,
    `text LibreOffice formats hidden is noticed, and left to the person (${JSON.stringify(hiddenSpan)})`);
  const secretStyle = '<office:document-styles><office:styles>' +
    `${textStyle('Secret', 'text:display="none"')}<style:style style:name="Plain" style:family="paragraph"><style:text-properties text:display="none"/></style:style>` +
    '</office:styles></office:document-styles>';
  ok((await odfKept('text', autoStyles(textStyle('T2', 'fo:color="#000000"', 'Secret')) +
    odtText('<text:p>Meet at six.<text:span text:style-name="T2">2.4M</text:span></text:p>'), secretStyle))?.hiddenText,
    'so is text whose style inherits hidden from a named one');
  ok((await odfKept('text', autoStyles(textStyle('T3', 'text:display="true"', 'Secret')) +
    odtText('<text:p>Meet <text:span text:style-name="T3">at six.</text:span><text:span text:style-name="Secret"> </text:span></text:p>' +
      '<text:p text:style-name="Other">Shown</text:p><text:p text:style-name="Plain"/>'), secretStyle)) === null,
    'but not text a nearer style shows, a hidden space, or a hidden paragraph with nothing in it');
  ok((await odfKept('text', autoStyles(textStyle('T1', 'text:display="none"')) +
    odtText('<text:p><text:span text:style-name="Bold">Meet <text:span text:style-name="T1">secretly</text:span> at six.</text:span></text:p>')))?.hiddenText,
    'hidden text inside a span that is not is noticed');
  ok((await odfKept('text', odtText('<text:section text:name="Old" text:display="none"><text:p>Last year’s offer</text:p></text:section>')))?.hiddenText
    && (await odfKept('text', odtText('<text:section text:name="Draft" text:display="condition" text:condition="ooow:1"><text:p>Draft terms</text:p></text:section>')))?.hiddenText,
    'so is a hidden section, and one shown only on a condition');
  ok((await odfKept('text', odtText('<text:p><text:hidden-paragraph text:condition="ooow:1"/>Internal only</text:p>')))?.hiddenText
    && (await odfKept('text', odtText('<text:p>Price: <text:hidden-text text:condition="ooow:1" text:string-value="cost 40, margin 60"/></text:p>')))?.hiddenText,
    'and a paragraph or text a field hides');
  ok(await odfKept('text', odtText('<text:section text:name="Empty" text:display="none"><text:p/></text:section>' +
    '<text:p><text:hidden-paragraph text:condition="ooow:0" text:is-hidden="false"/>Shown</text:p>' +
    '<text:p><text:hidden-text text:condition="ooow:0" text:string-value="shown" text:is-hidden="false"/></text:p>')) === null,
    'but not an empty hidden section, or a field that shows what it holds');
  const odsHidden = await odfKept('spreadsheet', autoStyles(
    '<style:style style:name="ta1" style:family="table"><style:table-properties table:display="true"/></style:style>',
    '<style:style style:name="ta2" style:family="table"><style:table-properties table:display="false"/></style:style>') +
    '<office:body><office:spreadsheet><table:table table:name="Budget" table:style-name="ta1"><table:table-row table:style-name="ta2"/></table:table>' +
    '<table:table table:name="Salaries &amp; bonuses" table:style-name="ta2"/></office:spreadsheet></office:body>');
  ok(odsHidden?.sheets.join('|') === 'Salaries & bonuses' && odsHidden.removable === false,
    `a hidden sheet in LibreOffice is noticed by name (${JSON.stringify(odsHidden)})`);
  const odpHidden = await odfKept('presentation', autoStyles(
    '<style:style style:family="drawing-page" style:name="dp1"><style:drawing-page-properties presentation:visibility="visible"/></style:style>',
    '<style:style style:family="drawing-page" style:name="dp2"><style:drawing-page-properties presentation:visibility="hidden"/></style:style>') +
    '<office:body><office:presentation><draw:page draw:name="page1" draw:style-name="dp1"/><draw:page draw:name="page2" draw:style-name="dp2"/></office:presentation></office:body>');
  ok(odpHidden?.hiddenSlides && odpHidden.removable === false, `and so is a hidden slide (${JSON.stringify(odpHidden)})`);
  const odsChanges = await odfKept('spreadsheet', '<office:body><office:spreadsheet><table:tracked-changes><table:cell-content-change table:id="ct1">' +
    '<table:cell-address table:column="0" table:row="0" table:table="0"/><office:change-info><dc:creator>Liam Accounts</dc:creator><dc:date>2026-10-27T14:32:00</dc:date></office:change-info>' +
    '<table:previous><table:change-track-table-cell office:value-type="float" office:value="40"/></table:previous></table:cell-content-change></table:tracked-changes>' +
    '<table:table table:name="Budget"/></office:spreadsheet></office:body>');
  ok(odsChanges?.changes && odsChanges.people.join('|') === 'Liam Accounts' && odsChanges.removable === false,
    `Calc's tracked changes are noticed, named, and left to the person (${JSON.stringify(odsChanges)})`);
  const impressNote = '<office:body><office:presentation><draw:page draw:name="page1">' +
    '<officeooo:annotation svg:x="1cm" svg:y="1cm"><dc:creator>Mona Speaker</dc:creator><dc:date>2026-10-27T14:32:00</dc:date><text:p>Cut this?</text:p></officeooo:annotation>' +
    '</draw:page></office:presentation></office:body>';
  const odpNote = await odfKept('presentation', impressNote);
  ok(odpNote?.comments && odpNote.people.join('|') === 'Mona Speaker' && odpNote.removable === true,
    `Impress's comments, in their own namespace, are noticed (${JSON.stringify(odpNote)})`);

  // Asked to, it takes them out: changes accepted, comments and hidden text gone.
  const removed = async (entries, name) => {
    const out = await scrubFile(new File([zip(entries)], name, { type: '' }), { removeKept: true });
    return { kept: out.kept ?? null, seen: inspect(Buffer.from(await out.arrayBuffer())) };
  };
  const reviewBody = `<w:document ${W}><w:body>` +
    '<w:p><w:pPr><w:rPr><w:ins w:id="9" w:author="Carol"/></w:rPr></w:pPr>' +
    '<w:commentRangeStart w:id="0"/><w:r><w:t xml:space="preserve">Meet at </w:t></w:r>' +
    '<w:ins w:id="1" w:author="Carol"><w:r><w:t>six</w:t></w:r></w:ins>' +
    '<w:del w:id="2" w:author="Carol"><w:r><w:delText>five</w:delText></w:r></w:del>' +
    '<w:r><w:rPr><w:b/><w:rPrChange w:id="3" w:author="Carol"><w:rPr/></w:rPrChange></w:rPr><w:t>.</w:t></w:r>' +
    '<w:commentRangeEnd w:id="0"/><w:r><w:rPr><w:rStyle w:val="CommentReference"/></w:rPr><w:commentReference w:id="0"/></w:r>' +
    '<w:r><w:rPr><w:vanish/></w:rPr><w:t xml:space="preserve"> Real budget: 2.4M</w:t></w:r></w:p>' +
    '<w:moveFromRangeStart w:id="4" w:name="m1"/><w:p><w:moveFrom w:id="5" w:author="Carol"><w:r><w:t>Moved line</w:t></w:r></w:moveFrom></w:p><w:moveFromRangeEnd w:id="4"/>' +
    '<w:moveToRangeStart w:id="6" w:name="m1"/><w:p><w:moveTo w:id="7" w:author="Carol"><w:r><w:t>Moved line</w:t></w:r></w:moveTo></w:p><w:moveToRangeEnd w:id="6"/>' +
    '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>kept row</w:t></w:r></w:p></w:tc></w:tr>' +
    '<w:tr><w:trPr><w:del w:id="8" w:author="Carol"/></w:trPr><w:tc><w:p><w:del w:id="10" w:author="Carol"><w:r><w:delText>gone row</w:delText></w:r></w:del></w:p></w:tc></w:tr></w:tbl>' +
    '<w:p><w:r><w:drawing><wps:txbx><w:txbxContent><w:p><w:r><w:t>In a box</w:t></w:r></w:p></w:txbxContent></wps:txbx></w:drawing></w:r></w:p>' +
    '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr></w:body></w:document>';
  const wordOut = await removed([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: reviewBody },
    { name: 'word/comments.xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<w:comments ${W}><w:comment w:id="0" w:author="Bob Jones"><w:p><w:r><w:t>Check this</w:t></w:r></w:p></w:comment></w:comments>` },
    { name: 'word/people.xml', data: `<w15:people ${W}><w15:person w15:author="Bob Jones"/></w15:people>` },
  ], 'Plan.docx');
  const wordBody = wordOut.seen.parts['word/document.xml'];
  const wordText = [...wordBody.matchAll(/<w:t\b[^>]*>([^<]*)<\/w:t>/g)].map((m) => m[1]).join('|');
  ok(wordOut.kept === null && wordOut.seen.bad === null && wordOut.seen.malformed.length === 0,
    `asked to, it takes a Word document's comments, changes and hidden text out, and says nothing is left (${JSON.stringify(wordOut.kept)})`);
  ok(wordText === 'Meet at |six|.|Moved line|kept row|In a box',
    `inserted text stays, deleted and moved-away text goes, a deleted row goes, a text box stays (${wordText})`);
  ok(!/w:ins\b|w:del\b|w:moveFrom|w:moveTo|rPrChange|commentR|Real budget|Carol/.test(wordBody) && wordBody.includes('<w:rPr><w:b/></w:rPr>')
    && wordBody.includes('<w:sectPr>'),
    'with no mark of who changed what, the new formatting kept, the layout left');
  ok(!/Bob Jones|Check this/.test(JSON.stringify(wordOut.seen.parts)) && /<w:comments [^>]*\/>$/.test(wordOut.seen.parts['word/comments.xml']),
    "and the comments' own parts are emptied, their names with them");

  const odtRemoved = await removed([
    { name: 'mimetype', data: 'application/vnd.oasis.opendocument.text', deflate: false },
    { name: 'content.xml', data: '<office:document-content><office:body><office:text><text:tracked-changes text:track-changes="true">' +
      '<text:changed-region text:id="ct1"><text:insertion><office:change-info><dc:creator>Judy Editor</dc:creator></office:change-info></text:insertion></text:changed-region>' +
      '<text:changed-region text:id="ct2"><text:deletion><office:change-info><dc:creator>Judy Editor</dc:creator></office:change-info><text:p>old words</text:p></text:deletion></text:changed-region></text:tracked-changes>' +
      '<text:p>Meet at <text:change-start text:change-id="ct1"/>six<text:change-end text:change-id="ct1"/><text:change text:change-id="ct2"/>.' +
      '<office:annotation office:name="n1"><dc:creator>Ivan Lector</dc:creator><text:p>Source?</text:p></office:annotation>!<office:annotation-end office:name="n1"/></text:p>' +
      '</office:text></office:body></office:document-content>' },
  ], 'notes.odt');
  const odtContent = odtRemoved.seen.parts['content.xml'];
  ok(odtRemoved.kept === null && odtRemoved.seen.malformed.length === 0 && !/Judy|Ivan|old words|Source\?|text:change/.test(odtContent)
    && odtContent.includes('<text:tracked-changes text:track-changes="true"/>') && odtContent.includes('<text:p>Meet at six.!</text:p>'),
    `and LibreOffice's: changes accepted, comments gone, whether changes are recorded kept`);
  const odpRemoved = await removed([
    { name: 'mimetype', data: 'application/vnd.oasis.opendocument.presentation', deflate: false },
    { name: 'content.xml', data: `<office:document-content>${impressNote}</office:document-content>` },
  ], 'talk.odp');
  ok(odpRemoved.kept === null && odpRemoved.seen.malformed.length === 0 && !/Mona|Cut this|annotation/.test(odpRemoved.seen.parts['content.xml'])
    && odpRemoved.seen.parts['content.xml'].includes('<draw:page draw:name="page1"></draw:page>'),
    "and Impress's");

  const deckOut = await removed([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'ppt/comments/modernComment_100_1.xml', data: '<p188:cmLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main"><p188:cm id="{CCCCCCCC-0000-4000-8000-000000000001}" authorId="{DDDDDDDD-0000-4000-8000-000000000001}"><p188:txBody/></p188:cm></p188:cmLst>' },
    { name: 'ppt/authors.xml', data: '<p188:authorLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main"><p188:author id="{DDDDDDDD-0000-4000-8000-000000000001}" name="Grace Designer" initials="GD" userId="Grace Designer" providerId="None"/></p188:authorLst>' },
  ], 'Pitch.pptx');
  ok(deckOut.kept === null && !JSON.stringify(deckOut.seen.parts).includes('Grace') && deckOut.seen.malformed.length === 0,
    "and PowerPoint's comments, with their authors");
  ok(sheetNotes.removable === false && hiddenBook.removable === false && hiddenDeck.removable === false && reviewed.removable === true,
    "Excel's comments, hidden sheets and hidden slides are left to the person: removing them could break the file");

  const untraced = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'xl/workbook.xml', data: '<workbook><sheets/></workbook>' },
  ]);
  ok(Buffer.from(await (await scrubFile(new File([untraced], 'b.xlsx', { type: '' }))).arrayBuffer()).includes(deflateRawSync(Buffer.from('<workbook><sheets/></workbook>'))),
    'a part with nothing to remove is still carried as it was compressed');
} finally {
  rmSync(dir, { recursive: true, force: true });
}

// What cannot be read is put to the person, never sent as if it were clean.
const asked = async (bytes, name = 'x.docx') => {
  try { await scrubFile(new File([bytes], name, { type: '' })); return 'sent'; } catch (e) { return e.undecodable && e.prompt; }
};
ok(await asked(Buffer.concat([Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), Buffer.alloc(512)])) === 'scrub.cannotReadDoc',
  'a password-protected document (not a ZIP at all) is put to the person');
ok(await asked(zip([{ name: 'readme.txt', data: 'hi' }])) === 'scrub.cannotReadDoc',
  'so is a ZIP that is not an office document');
const encrypted = Buffer.from(docx);
encrypted.writeUInt16LE(encrypted.readUInt16LE(encrypted.indexOf(Buffer.from([0x50, 0x4b, 1, 2])) + 8) | 1,
  encrypted.indexOf(Buffer.from([0x50, 0x4b, 1, 2])) + 8);
ok(await asked(encrypted) === 'scrub.cannotReadDoc', 'and one with an encrypted part');
ok(await asked(zip([{ name: '[Content_Types].xml', data: '<Types/>' }, { name: 'xl/workbook.xml', data: Buffer.from('\ufeff<workbook/>', 'utf16le') }]), 'b.xlsx') === 'scrub.cannotReadDoc',
  'and one whose part to clean is not in UTF-8');
const truncated = docx.subarray(0, docx.length - 40);
ok(await asked(truncated) === 'scrub.cannotReadDoc', 'and a truncated one');
const tricky = zip([
  { name: '[Content_Types].xml', data: '<Types/>' },
  { name: 'constructor', data: 'kept' },
]);
const trickySeen = Buffer.from(await (await scrubFile(new File([tricky], 't.xlsx', { type: '' }))).arrayBuffer());
ok(trickySeen.includes(deflateRawSync(Buffer.from('kept'))), 'a part named like an object property is copied, not mistaken');

// ── Photos inside documents ──

// A JPEG as a phone writes it: JFIF, EXIF with the orientation and a GPS
// position, XMP naming the author, a colour profile, IPTC, Adobe's flag and a
// comment — then the picture itself.
const GPS_TEXT = '44.4268N 26.1025E';
const seg = (marker, body) => {
  const b = Buffer.from(body, 'latin1');
  return Buffer.concat([Buffer.from([0xff, marker, (b.length + 2) >> 8, (b.length + 2) & 255]), b]);
};
const exifBody = (orientation) => {
  // Big-endian TIFF, IFD0 with Orientation and a pointer-free ASCII tag.
  const ifd = Buffer.alloc(2 + 2 * 12 + 4);
  ifd.writeUInt16BE(2, 0);
  ifd.writeUInt16BE(0x0112, 2); ifd.writeUInt16BE(3, 4); ifd.writeUInt32BE(1, 6); ifd.writeUInt16BE(orientation, 10);
  ifd.writeUInt16BE(0x010f, 14); ifd.writeUInt16BE(2, 16); ifd.writeUInt32BE(GPS_TEXT.length + 1, 18); ifd.writeUInt32BE(8 + ifd.length, 22);
  return 'Exif\0\0' + Buffer.concat([Buffer.from('MM\0\x2a\0\0\0\x08', 'latin1'), ifd, Buffer.from(GPS_TEXT + '\0')]).toString('latin1');
};
const SCAN = Buffer.from([0xff, 0xda, 0, 8, 1, 1, 0, 0, 0x3f, 0, 0x12, 0x34, 0x56, 0xff, 0xd9]);
const ICC = 'ICC_PROFILE\0\x01\x01colour-profile-bytes';
const jpeg = (orientation = 6) => Buffer.concat([
  Buffer.from([0xff, 0xd8]),
  seg(0xe0, 'JFIF\0\x01\x01\0\0\x01\0\x01\0\0'),
  seg(0xe1, exifBody(orientation)),
  seg(0xe1, `http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><dc:creator>${AUTHOR}</dc:creator></x:xmpmeta>`),
  seg(0xe2, ICC),
  seg(0xed, `Photoshop 3.0\x008BIM IPTC by-line ${AUTHOR}`),
  seg(0xee, 'Adobe\0\x64\0\0\0\0\x01'),
  seg(0xfe, 'Shot on Alice-Phone'),
  SCAN,
]);
const photo = jpeg();
const cleaned = Buffer.from(photo);
ok(blankJpegMeta(cleaned) && cleaned.length === photo.length, 'a JPEG is cleaned in place, keeping its length');
const cleanedText = cleaned.toString('latin1');
ok(!cleanedText.includes(GPS_TEXT) && !cleanedText.includes(AUTHOR) && !cleanedText.includes('Alice-Phone') && !cleanedText.includes('xmpmeta'),
  'its EXIF position, XMP author, IPTC and comment are gone');
ok(cleanedText.includes('JFIF') && cleanedText.includes(ICC) && cleanedText.includes('Adobe\0') && cleaned.subarray(-SCAN.length).equals(SCAN),
  'what a decoder needs is kept: JFIF, the colour profile, Adobe’s flag, the picture');
// The orientation survives in a minimal EXIF of its own, read independently.
const exifAt = cleaned.indexOf('Exif\0\0MM', 0, 'latin1');
ok(exifAt > 0 && cleaned.readUInt16BE(exifAt + 16) === 0x0112 && cleaned.readUInt16BE(exifAt + 24) === 6,
  'and a portrait photo keeps its orientation, alone');
const unrotated = Buffer.from(jpeg(1));
blankJpegMeta(unrotated);
ok(unrotated.indexOf('Exif', 0, 'latin1') < 0, 'an upright one keeps no EXIF at all');
const inPdf = Buffer.from(photo);
blankJpegMeta(inPdf, 0, inPdf.length, { keepOrientation: false });
ok(inPdf.indexOf('Exif', 0, 'latin1') < 0, 'and inside a PDF, which ignores orientation, none either');
ok(!blankJpegMeta(Buffer.from('not a jpeg at all')), 'something that is not a JPEG is left alone');
const cut = Buffer.from(photo.subarray(0, 40));
ok((() => { try { blankJpegMeta(cut); return true; } catch { return false; } })(), 'a truncated JPEG does not throw');

const chunk = (type, data) => {
  const body = Buffer.concat([Buffer.from(type, 'latin1'), Buffer.from(data, 'latin1')]);
  const len = Buffer.alloc(4); len.writeUInt32BE(body.length - 4);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
};
const IHDR = chunk('IHDR', '\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0');
const IDAT = chunk('IDAT', 'pixels');
const IEND = chunk('IEND', '');
const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), IHDR,
  chunk('tEXt', `Author\0${AUTHOR}`), chunk('eXIf', exifBody(1)), chunk('iTXt', 'XML:com.adobe.xmp\0\0\0\0\0<x/>'),
  chunk('tIME', '\x07\xea\x0a\x1b\x0e\x20\0'), IDAT, IEND]);
const pngOut = Buffer.from(stripPngMeta(png));
ok(!pngOut.includes(AUTHOR) && !pngOut.includes('eXIf') && !pngOut.includes('iTXt') && !pngOut.includes('tIME'),
  'a PNG loses its text, EXIF and time chunks');
ok(pngOut.equals(Buffer.concat([png.subarray(0, 8), IHDR, IDAT, IEND])), 'and keeps every other chunk byte for byte');
ok(stripPngMeta(Buffer.concat([png.subarray(0, 8), IHDR, IDAT, IEND])) === null, 'a clean PNG is left as it is');

// Sent on its own, a PNG keeps only what it takes to draw it: an animated
// one keeps its frames, a colour profile stays, a maker's private chunk and
// anything after the end go. One turned on its side is left to the canvas.
const ICCP = chunk('iCCP', 'Display P3\0\0profile');
const apng = Buffer.concat([png.subarray(0, 8), IHDR, chunk('acTL', '\0\0\0\x02\0\0\0\0'), ICCP,
  chunk('fcTL', 'frame-one-control-26b'), IDAT, chunk('prVt', `device ${AUTHOR}`), chunk('fcTL', 'frame-two-control-26b'),
  chunk('fdAT', 'frame-two'), chunk('tEXt', `Author\0${AUTHOR}`), IEND, Buffer.from('appended after the end')]);
const apngOut = Buffer.from(cleanPng(apng));
ok(!apngOut.includes(AUTHOR) && !apngOut.includes('prVt') && !apngOut.includes('appended'),
  "a PNG sent on its own loses text, a maker's private chunk and anything after its end");
ok(['acTL', 'fcTL', 'fdAT', 'iCCP'].every((t) => apngOut.includes(t)) && apngOut.subarray(-IEND.length).equals(IEND),
  'and keeps its animation frames and colour profile');
const rotatedPng = Buffer.concat([png.subarray(0, 8), IHDR, chunk('eXIf', exifBody(6).slice(6)), IDAT, IEND]);
ok(cleanPng(rotatedPng) === null, 'a PNG whose EXIF turns it is left to be re-encoded upright');

const riffChunk = (type, data) => {
  const b = Buffer.from(data, 'latin1');
  const len = Buffer.alloc(4); len.writeUInt32LE(b.length);
  return Buffer.concat([Buffer.from(type, 'latin1'), len, b, b.length & 1 ? Buffer.from([0]) : Buffer.alloc(0)]);
};
const riff = (...chunks) => {
  const body = Buffer.concat([Buffer.from('WEBP'), ...chunks]);
  const len = Buffer.alloc(4); len.writeUInt32LE(body.length);
  return Buffer.concat([Buffer.from('RIFF'), len, body]);
};
const VP8X = riffChunk('VP8X', '\x3e\0\0\0\x09\0\0\x09\0\0'); // ICC, alpha, EXIF, XMP, animation
const ANIM = riffChunk('ANIM', '\0\0\0\0\0\0');
const ANMF = riffChunk('ANMF', 'frame data, odd'); // odd length: padded
const webp = riff(VP8X, riffChunk('ICCP', 'profile'), ANIM, ANMF, ANMF,
  riffChunk('EXIF', exifBody(1).slice(6)), riffChunk('XMP ', `<x:xmpmeta>${AUTHOR}</x:xmpmeta>`), riffChunk('ABCD', 'Alice-Phone private'));
const webpOut = Buffer.from(cleanWebp(webp));
ok(!webpOut.includes(AUTHOR) && !webpOut.includes('Alice-Phone') && !webpOut.includes('EXIF') && !webpOut.includes(GPS_TEXT),
  'a WebP loses its EXIF, XMP and unknown chunks');
ok(webpOut.readUInt32LE(4) === webpOut.length - 8 && webpOut[20] === 0x32 && webpOut.includes(ANMF) && webpOut.indexOf(ANMF) !== webpOut.lastIndexOf(ANMF),
  'its header says so — size and flags — and its animation frames stay');
ok(cleanWebp(riff(VP8X, riffChunk('EXIF', exifBody(8)))) === null, 'one whose EXIF turns it is left to be re-encoded');
ok(cleanWebp(Buffer.from('RIFF\x10\0\0\0WEBPVP8 \xff\xff\0\0')) === null, 'a WebP that overruns itself is not walked');

// A GIF: two frames with their timing, a loop count and a colour profile —
// and a comment, XMP (with the trailer that lets a GIF reader skip it),
// Photoshop's IPTC block, an unknown extension, and bytes after the end.
const subBlocks = (data) => {
  const parts = [];
  for (let i = 0; i < data.length; i += 255) {
    const piece = data.subarray(i, i + 255);
    parts.push(Buffer.from([piece.length]), piece);
  }
  return Buffer.concat([...parts, Buffer.from([0])]);
};
const gifApp = (id, data) => Buffer.concat([Buffer.from([0x21, 0xff, 11]), Buffer.from(id, 'latin1'), subBlocks(Buffer.from(data, 'latin1'))]);
const GIF_HEAD = Buffer.from('47494638396102000200800000000000ffffff', 'hex'); // 2x2, two-colour table
const gifFrame = (delay) => Buffer.concat([
  Buffer.from([0x21, 0xf9, 4, 0, delay, 0, 0, 0]), // graphic control: delay
  Buffer.from('2c000000000200020000', 'hex'), Buffer.from([2]), subBlocks(Buffer.from([0x84, 0x1d, 0x05])),
]);
const LOOP = gifApp('NETSCAPE2.0', '\x01\x00\x00');
const GIF_ICC = gifApp('ICCRGBG1012', 'colour profile bytes');
const magic = Buffer.from([1, ...Array.from({ length: 256 }, (_, i) => 255 - i)]); // XMP's skip trailer
const XMP_BLOCK = Buffer.concat([Buffer.from([0x21, 0xff, 11]), Buffer.from('XMP DataXMP'),
  Buffer.from(`<x:xmpmeta><dc:creator>${AUTHOR}</dc:creator><photoshop:City>Bucharest</photoshop:City></x:xmpmeta>`), magic, Buffer.from([0])]);
const gif = Buffer.concat([
  GIF_HEAD, LOOP,
  Buffer.concat([Buffer.from([0x21, 0xfe]), subBlocks(Buffer.from(`made by ${AUTHOR}`))]),
  XMP_BLOCK, gifApp('MGK8BIM0000', `8BIM IPTC ${AUTHOR}`), GIF_ICC,
  Buffer.concat([Buffer.from([0x21, 0x99]), subBlocks(Buffer.from(AUTHOR))]),
  gifFrame(10), gifFrame(20), Buffer.from([0x3b]), Buffer.from(`trailing ${AUTHOR}`),
]);
const gifOut = Buffer.from(cleanGif(gif));
ok(!gifOut.includes(AUTHOR) && !gifOut.includes('Bucharest') && !gifOut.includes('XMP DataXMP') && !gifOut.includes('MGK8BIM'),
  'a GIF loses its comment, XMP, IPTC, unknown extensions and what follows its end');
ok(gifOut.equals(Buffer.concat([GIF_HEAD, LOOP, GIF_ICC, gifFrame(10), gifFrame(20), Buffer.from([0x3b])])),
  'and keeps its frames, their timing, its loop count and colour profile, byte for byte');
ok(Buffer.from(cleanGif(Buffer.concat([GIF_HEAD, gifFrame(10)]))).equals(Buffer.concat([GIF_HEAD, gifFrame(10), Buffer.from([0x3b])])),
  'one that stops short of its trailer is given one');
ok(cleanGif(Buffer.concat([GIF_HEAD, gifFrame(10)]).subarray(0, -3)) === null && cleanGif(Buffer.from('GIF89a\x01\x00\x01\x00\xf7\0\0')) === null,
  'a GIF cut inside a frame, or its colour table, is not walked');
const gifFile = await scrubFile(new File([gif], 'IMG_20261027_143200.gif', { type: 'image/gif' }));
ok(isScrubbable(gifFile) && gifFile.type === 'image/gif' && gifFile.name === 'photo.gif'
  && Buffer.from(await gifFile.arrayBuffer()).equals(gifOut), 'it goes out as a GIF, under a name without the time');
let gifPrompt = null;
try { await scrubFile(new File([Buffer.from('GIF89a\x01\x00')], 'x.gif', { type: 'image/gif' })); } catch (e) { gifPrompt = e.undecodable; }
ok(gifPrompt === true, 'and one that cannot be walked is put to the person, not flattened to a still');

// Pasted into a Word document, then into a PDF.
const withPhoto = zip([
  { name: '[Content_Types].xml', data: '<Types/>' },
  { name: 'word/document.xml', data: BODY },
  { name: 'word/media/image1.jpeg', data: photo },
  { name: 'word/media/image2.png', data: png, deflate: false },
]);
const withPhotoOut = Buffer.from(await (await scrubFile(new File([withPhoto], 'Trip.docx', { type: '' }))).arrayBuffer());
const dir2 = mkdtempSync(join(tmpdir(), 'dd-scrub-'));
try {
  writeFileSync(join(dir2, 'd.zip'), withPhotoOut);
  const seen = JSON.parse(execFileSync('python3', ['-I', '-c', `
import json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
print(json.dumps({"bad": z.testzip(), "jpeg": z.read("word/media/image1.jpeg").hex(), "png": z.read("word/media/image2.png").hex()}))`,
  join(dir2, 'd.zip')], { encoding: 'utf8' }));
  const inDocJpeg = Buffer.from(seen.jpeg, 'hex');
  ok(seen.bad === null && inDocJpeg.equals(cleaned), 'a photo inside a Word document is cleaned the same way');
  ok(Buffer.from(seen.png, 'hex').equals(pngOut), 'and a PNG inside it too');
} finally {
  rmSync(dir2, { recursive: true, force: true });
}
const pdfWithPhoto = Buffer.concat([Buffer.from('%PDF-1.7\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /Filter /DCTDecode /Length ' + photo.length + ' >>\nstream\n', 'latin1'),
  photo, Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1')]);
const pdfPhotoOut = Buffer.from(await (await scrubFile(new File([pdfWithPhoto], 'trip.pdf', { type: '' }))).arrayBuffer());
ok(pdfPhotoOut.length === pdfWithPhoto.length && !pdfPhotoOut.includes(GPS_TEXT) && !pdfPhotoOut.includes(AUTHOR)
  && pdfPhotoOut.includes(ICC, 0, 'latin1'), 'and a photo inside a PDF, in place');

// What a phone puts after the picture: a motion photo's video, Samsung's
// capture times. The end is found through a progressive file's several scans,
// stuffed bytes and restart markers.
const progressive = Buffer.concat([
  Buffer.from([0xff, 0xd8]), seg(0xe0, 'JFIF\0\x01\x01\0\0\x01\0\x01\0\0'),
  Buffer.from([0xff, 0xda, 0, 8, 1, 1, 0, 0, 0x3f, 0, 0x11, 0xff, 0x00, 0x22, 0xff, 0xd0, 0x33]),
  seg(0xc4, '\0huffman'),
  Buffer.from([0xff, 0xda, 0, 8, 1, 1, 0, 1, 0x3f, 0, 0x44, 0xff, 0x00, 0xff, 0xd9]),
]);
ok(jpegEnd(progressive) === progressive.length, 'the end of a progressive JPEG is found past every scan');
const MOTION = 'ftypmp42 ... ©xyz+44.4268+026.1025/ ... MotionPhoto_Data SEFT Image_UTC_Data1761576000000';
const trailed = Buffer.concat([photo, Buffer.from(MOTION, 'latin1')]);
const trailedDoc = Buffer.from(await (await scrubFile(new File([zip([
  { name: '[Content_Types].xml', data: '<Types/>' },
  { name: 'ppt/media/image1.jpg', data: trailed },
])], 'Deck.pptx', { type: '' }))).arrayBuffer());
ok(!trailedDoc.includes('MotionPhoto') && !trailedDoc.includes('44.4268') && trailedDoc.includes(cleaned),
  'in a document, what follows the picture is cut off');
const trailedPdf = Buffer.concat([Buffer.from('%PDF-1.7\n1 0 obj\n<< /Subtype /Image /Filter /DCTDecode /Length ' + trailed.length + ' >>\nstream\n', 'latin1'),
  trailed, Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1')]);
const trailedPdfOut = Buffer.from(await (await scrubFile(new File([trailedPdf], 't.pdf', { type: '' }))).arrayBuffer());
ok(trailedPdfOut.length === trailedPdf.length && !trailedPdfOut.includes('MotionPhoto') && !trailedPdfOut.includes('44.4268'),
  'in a PDF it is zeroed, keeping the length');

// ReportLab writes JPEGs out in ASCII85: cleaned through it, in place, with
// line breaks and 'z' groups kept, and checked by Python's own decoder.
const a85 = (buf) => {
  let out = '';
  for (let i = 0; i < buf.length; i += 4) {
    const chunk = buf.subarray(i, i + 4);
    const padded = Buffer.concat([chunk, Buffer.alloc(4 - chunk.length)]);
    let v = padded.readUInt32BE(0);
    if (v === 0 && chunk.length === 4) { out += 'z'; continue; }
    const d = [];
    for (let k = 0; k < 5; k++) { d.unshift(String.fromCharCode(33 + (v % 85))); v = Math.floor(v / 85); }
    out += d.slice(0, chunk.length + 1).join('');
  }
  return out.replace(/(.{64})/g, '$1\n') + '~>';
};
const photoA85 = a85(photo);
const pdfA85 = Buffer.from('%PDF-1.3\n3 0 obj\n<< /Subtype /Image /Filter [ /ASCII85Decode /DCTDecode ] /Length ' + photoA85.length +
  ' >>\nstream\n' + photoA85 + '\nendstream\nendobj\n%%EOF\n', 'latin1');
const pdfA85Out = Buffer.from(await (await scrubFile(new File([pdfA85], 'rl.pdf', { type: '' }))).arrayBuffer()).toString('latin1');
const a85Data = pdfA85Out.slice(pdfA85Out.indexOf('stream\n') + 7, pdfA85Out.indexOf('~>'));
const a85Decoded = Buffer.from(execFileSync('python3', ['-I', '-c',
  'import base64, sys; sys.stdout.write(base64.a85decode(sys.stdin.read().encode(), ignorechars=b" \\n").hex())'],
{ input: a85Data, encoding: 'utf8' }), 'hex');
const cleanedFlat = Buffer.from(photo);
blankJpegMeta(cleanedFlat, 0, cleanedFlat.length, { keepOrientation: false });
ok(pdfA85Out.length === pdfA85.length && a85Decoded.equals(cleanedFlat) && a85Data.split('\n').every((l, i, all) => l.length === 64 || i === all.length - 1),
  'a photo written in ASCII85 inside a PDF is cleaned through it, every line where it was');

// ── PDF ──

// A PDF built object by object with a real cross-reference table, then saved
// again incrementally, as an editor does: the first revision's information
// dictionary stays in the file.
function pdf(objects, { info = 5, update = null, extraTrailer = '' } = {}) {
  let out = '%PDF-1.7\n%\xe2\xe3\xcf\xd3\n';
  const offsets = {};
  for (const [num, body] of objects) { offsets[num] = out.length; out += `${num} 0 obj\n${body}\nendobj\n`; }
  const xref = (offs, prev) => {
    const at = out.length;
    out += 'xref\n';
    for (const [num, off] of Object.entries(offs)) out += `${num} 1\n${String(off).padStart(10, '0')} 00000 n \n`;
    out += `trailer\n<< /Size 20 /Root 1 0 R /Info ${info} 0 R ${extraTrailer}${prev == null ? '' : `/Prev ${prev}`} >>\nstartxref\n${at}\n%%EOF\n`;
    return at;
  };
  const first = xref(offsets, null);
  if (update) {
    const offs = {};
    for (const [num, body] of update) { offs[num] = out.length; out += `${num} 0 obj\n${body}\nendobj\n`; }
    xref(offs, first);
  }
  return Buffer.from(out, 'latin1');
}
const XMP = `<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description><dc:creator>${AUTHOR}</dc:creator><xmp:CreatorTool>Microsoft Word for Microsoft 365</xmp:CreatorTool></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`;
const xmpPacked = deflateRawSync(Buffer.from(`<x:xmpmeta>${AUTHOR}</x:xmpmeta>`));
const CONTENT = 'BT /F1 12 Tf 72 720 Td (The quarterly numbers are attached.) Tj ET';
const hexAuthor = Buffer.from('\ufeff' + AUTHOR, 'utf16le').swap16().toString('hex').toUpperCase();
const report = pdf([
  [1, '<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >>'],
  [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
  [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Metadata 7 0 R >>'],
  [4, `<< /Length ${CONTENT.length} >>\nstream\n${CONTENT}\nendstream`],
  [5, `<< /Title (Microsoft Word - Quarterly \\(draft\\) final3.docx) /Author <${hexAuthor}> /Creator (Microsoft Word for Microsoft 365) /Producer (Microsoft Word for Microsoft 365) /CreationDate (D:20261027143200+02'00') /ModDate (D:20261027150000+02'00') /Company (${COMPANY}) /Manager 9 0 R /Trapped /False >>`],
  [6, `<< /Type /Metadata /Subtype /XML /Length ${Buffer.byteLength(XMP, 'latin1')} >>\nstream\n${XMP}\nendstream`],
  [7, `<< /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length ${xmpPacked.length} >>\nstream\n${xmpPacked.toString('latin1')}\nendstream`],
  [9, '(Bob Manager)'],
], { update: [[5, `<< /Author (${AUTHOR}) /Producer (Adobe Acrobat Pro 2026) /ModDate (D:20261028090000Z) >>`]] });

const pdfIn = new File([report], 'report.pdf', { type: '' });
ok(isScrubbable(pdfIn) && typeOf(pdfIn) === 'application/pdf', 'a PDF is recognised, even arriving without a type');
const pdfOut = Buffer.from(await (await scrubFile(pdfIn)).arrayBuffer());
const pdfText = pdfOut.toString('latin1');
ok(pdfOut.length === report.length, 'the PDF keeps its exact length');
ok(!pdfText.includes(AUTHOR) && !pdfText.includes(hexAuthor), 'the author is gone, as text and as UTF-16 hex, in both revisions');
ok(!/Microsoft Word|Acrobat|D:2026|final3|Bob Manager/.test(pdfText) && !pdfText.includes(COMPANY),
  'so are the programs, the dates, the title naming the source file, a value held as its own object, and custom keys');
ok(!pdfText.includes('xpacket') && !pdfOut.includes(xmpPacked), 'both metadata streams are blanked, compressed or not');
ok(!/\/Filter\s*\/FlateDecode/.test(pdfText), 'and the blanked compressed one no longer claims a filter');
ok(pdfText.includes(CONTENT), 'the page content is untouched');
let pdfDiff = 0;
for (let i = 0; i < report.length; i++) if (report[i] !== pdfOut[i] && pdfOut[i] !== 0x20) pdfDiff++;
ok(pdfDiff === 0, 'every changed byte became a space');
const offsetsLand = (t, count = 9) => {
  const offs = [...t.matchAll(/^(\d{10}) 00000 n /gm)].map(([, off]) => Number(off));
  return offs.length === count && offs.every((off) => /^\d+ 0 obj/.test(t.slice(off)));
};
ok(offsetsLand(report.toString('latin1')) && offsetsLand(pdfText), 'every cross-reference offset still lands on its object');
ok(/\/Title \(\s+\)/.test(pdfText) && /\/Author <\s+>/.test(pdfText) && pdfText.includes('/Trapped /False'),
  'strings become spaces inside their own delimiters; names are left');

const pdfAsked = async (bytes) => {
  try { await scrubFile(new File([bytes], 'x.pdf', { type: 'application/pdf' })); return 'sent'; } catch (e) { return e.undecodable && e.prompt; }
};
ok(await pdfAsked(pdf([[1, '<< /Type /Catalog >>'], [5, '<< /Author (A) >>']], { extraTrailer: '/Encrypt 8 0 R ' })) === 'scrub.cannotReadDoc',
  'an encrypted PDF is put to the person');
ok(await pdfAsked(pdf([[1, '<< /Type /Catalog >>'], [5, '<< /Author (A) >>'], [8, '<< /Type /Sig /ByteRange [0 10 20 30] /Contents <00> >>']])) === 'scrub.signedDoc',
  'so is a signed one, which a change would break');

// Ghostscript, qpdf and Acrobat's reduced size keep the information dictionary
// in a compressed object stream. It is inflated, blanked, compressed back into
// the bytes it had, and its length rewritten in place.
const objStm = (objects, lengthRef = null) => {
  let header = '';
  let body = '';
  for (const [num, text] of objects) { header += `${num} ${body.length} `; body += text + '\n'; }
  const packed = deflateSync(Buffer.from(header + body, 'latin1'), { level: 9 });
  const length = lengthRef ?? packed.length;
  return { packed, decoded: header + body, entry: `<< /Type /ObjStm /N ${objects.length} /First ${header.length} /Filter /FlateDecode /Length ${length} >>\nstream\n${packed.toString('latin1')}\nendstream` };
};
const streamOf = (bytes) => {
  const t = bytes.toString('latin1');
  const length = Number(/\/ObjStm[^>]*\/Length (\d+) *>>/.exec(t)?.[1] ?? /17 0 obj\n(\d+)/.exec(t)[1]);
  const start = t.indexOf('stream\n') + 7;
  return { data: inflateSync(bytes.subarray(start, start + length)).toString('latin1'), after: t.slice(start + length, t.indexOf('endstream', start)) };
};
const packedInfo = objStm([
  [5, `<< /Author (${AUTHOR}) /Producer (GPL Ghostscript 10.06.0) /CreationDate (D:20261101163651+02'00') /Title 9 0 R /Trapped /False >>`],
  [9, '(Microsoft Word - final3.docx)'],
]);
const gsLike = pdf([[1, '<< /Type /Catalog >>'], [3, packedInfo.entry]]);
const gsOut = Buffer.from(await (await scrubFile(new File([gsLike], 'gs.pdf', { type: 'application/pdf' }))).arrayBuffer());
const gsSeen = streamOf(gsOut);
ok(gsOut.length === gsLike.length && offsetsLand(gsOut.toString('latin1'), 2),
  'a PDF that keeps its information in a compressed object stream keeps its exact length');
ok(!gsSeen.data.includes(AUTHOR) && !/Ghostscript|D:2026|final3/.test(gsSeen.data),
  'and loses the author, the program, the date and a title held as its own object, inside the stream');
ok(gsSeen.data.length === packedInfo.decoded.length && gsSeen.data.includes('/Trapped /False') && /\/Author \(\s+\)/.test(gsSeen.data),
  'every object in the stream stays where its offset says, strings blanked inside their delimiters');
ok(/^\n */.test(gsSeen.after), "what the smaller stream no longer needs is whitespace before endstream, and its length says so");

const lengthHeld = objStm([[5, `<< /Author (${AUTHOR}) >>`]], '17 0 R');
const heldOut = Buffer.from(await (await scrubFile(new File([pdf([[1, '<< /Type /Catalog >>'], [3, lengthHeld.entry],
  [17, String(lengthHeld.packed.length)]])], 'held.pdf', { type: 'application/pdf' }))).arrayBuffer());
const heldSeen = streamOf(heldOut);
ok(!heldSeen.data.includes(AUTHOR) && /^\n */.test(heldSeen.after) && offsetsLand(heldOut.toString('latin1'), 3),
  'a stream whose length is an object of its own — numbered past 9 — has that object rewritten');

const predicted = objStm([[5, `<< /Author (${AUTHOR}) >>`]]);
ok(await pdfAsked(pdf([[1, '<< /Type /Catalog >>'], [3, predicted.entry.replace('/Filter /FlateDecode', '/Filter /FlateDecode /DecodeParms << /Predictor 12 >>')]])) === 'scrub.cannotReadDoc',
  'one whose object stream could not be written back is put to the person');
ok(await pdfAsked(Buffer.from('just text, not a PDF')) === undefined,
  'a file with no PDF signature is refused before the document cleaner');

// Comments on a PDF stay, but the person is asked first, told the names on
// them; and a redaction never applied leaves its text in the file.
const pdfKept = async (bytes) => (await scrubFile(new File([bytes], 'r.pdf', { type: 'application/pdf' }))).kept ?? null;
ok(pdfOut.kept === undefined, 'a PDF without comments is sent without asking');
const utf16Hex = (text) => 'FEFF' + Buffer.from(text, 'utf16le').swap16().toString('hex').toUpperCase();
const commented = await pdfKept(pdf([[1, '<< /Type /Catalog >>'],
  [3, `<< /Type /Annot /Subtype /Highlight /Rect [0 0 10 10] /T (alice\\(laptop\\)) /Contents (Is this right?) /Popup 4 0 R >>`],
  [4, '<< /Type /Annot /Subtype /Popup /Parent 3 0 R /T (Popup owner) >>'],
  [6, `<< /Subtype /Text /T <${utf16Hex('Ștefan')}> /AP << /N 7 0 R >> >>`],
  [8, '<< /Type /Annot /Subtype /Link /T (Linker) /A << /S /URI /URI (https://example.com) >> >>'],
  [5, '<< >>']]));
ok(commented?.comments && !commented.redactions && [...commented.people].sort().join('|') === 'alice(laptop)|Ștefan',
  `comments are noticed with the names on them, literal or UTF-16; links and pop-ups are not comments (${JSON.stringify(commented)})`);
ok(await pdfKept(pdf([[1, '<< /Type /Catalog >>'], [3, '<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] >>'], [4, '<< /FT /Tx /Subtype /Widget /T (name_field) >>'], [5, '<< >>']])) === null,
  'and a PDF with only links and form fields is not asked about');
const unredacted = await pdfKept(pdf([[1, '<< /Type /Catalog >>'], [3, '<< /Type /Annot /Subtype /Redact /QuadPoints [0 0 1 1 0 1 1 0] /T (Legal) >>'], [5, '<< >>']]));
ok(unredacted?.redactions && !unredacted.comments, 'a redaction marked but never applied is noticed');
const packedNote = objStm([[5, '<< /Producer (x) >>'], [9, '<< /Type /Annot /Subtype /Text /T (Bob Packed) /Contents (secret) >>']]);
const packedKept = await pdfKept(pdf([[1, '<< /Type /Catalog >>'], [3, packedNote.entry]]));
ok(packedKept?.comments && packedKept.people.join('|') === 'Bob Packed', 'and so is a comment kept in a compressed object stream');

// Asked to, the comments go: out of every page's list, their text, author,
// appearance and attached file blanked where they lie. A redaction stays.
const AP_TEXT = 'BT /F1 9 Tf (Real budget 2.4M) Tj ET';
const SECRET = 'salaries.csv: alice 9000';
const reviewedPdf = pdf([
  [1, '<< /Type /Catalog /Pages 2 0 R >>'],
  [2, '<< /Type /Pages /Kids [3 0 R 14 0 R] /Count 2 >>'],
  [3, '<< /Type /Page /Parent 2 0 R /Annots [6 0 R 7 0 R 8 0 R 12 0 R] >>'],
  [5, '<< >>'],
  [6, `<< /Type /Annot /Subtype /FreeText /T (${AUTHOR}) /Contents (Real budget 2.4M) /AP << /N 9 0 R >> /Popup 7 0 R /P 3 0 R >>`],
  [7, '<< /Type /Annot /Subtype /Popup /Parent 6 0 R >>'],
  [8, '<< /Type /Annot /Subtype /Link /A << /S /URI /URI (https://example.com) >> >>'],
  [9, `<< /Type /XObject /Subtype /Form /Length ${AP_TEXT.length} >>\nstream\n${AP_TEXT}\nendstream`],
  [10, '<< /Type /Annot /Subtype /FileAttachment /T (Bob Jones) /FS << /Type /Filespec /F (salaries.csv) /EF << /F 11 0 R >> >> >>'],
  [11, `<< /Type /EmbeddedFile /Length ${SECRET.length} >>\nstream\n${SECRET}\nendstream`],
  [12, '<< /Type /Annot /Subtype /Redact /T (Legal) >>'],
  [13, '[10 0 R]'],
  [14, '<< /Type /Page /Parent 2 0 R /Annots 13 0 R >>'],
]);
const reviewedPdfOut = await scrubFile(new File([reviewedPdf], 'r.pdf', { type: 'application/pdf' }), { removeKept: true });
const reviewedPdfText = Buffer.from(await reviewedPdfOut.arrayBuffer()).toString('latin1');
ok(reviewedPdfText.length === reviewedPdf.length && offsetsLand(reviewedPdfText, 13),
  'asked to, it takes the comments out of a PDF without moving a byte');
ok(!reviewedPdfText.includes(AUTHOR) && !/Real budget|salaries|Bob Jones|alice 9000/.test(reviewedPdfText),
  'their text, author, drawn appearance and attached file are gone');
ok(/\/Annots \[ +8 0 R 12 0 R\]/.test(reviewedPdfText) && /13 0 obj\n\[ +\]/.test(reviewedPdfText) && reviewedPdfText.includes('(https://example.com)'),
  `they leave every page's list, direct or an object of its own; a link and a redaction stay (${/\/Annots \[[^\]]*\]/.exec(reviewedPdfText)?.[0]})`);
ok(reviewedPdfOut.kept?.redactions && !reviewedPdfOut.kept.comments && reviewedPdfOut.kept.removable === false,
  'and what is left — a redaction never applied — is still said, and left to the person');

const bare = pdf([[1, '<< /Type /Catalog >>'], [5, '<< >>']]);
ok(Buffer.from(await (await scrubFile(new File([bare], 'b.pdf', { type: 'application/pdf' }))).arrayBuffer()).equals(bare),
  'a PDF with nothing to remove goes unchanged');

// Office documents can be signed too, and the signature covers their properties.
ok(await asked(zip([{ name: '[Content_Types].xml', data: '<Types/>' }, { name: '_xmlsignatures/sig1.xml', data: '<Signature/>' }])) === 'scrub.signedDoc',
  'a signed Word document is put to the person rather than have its signature broken');

console.log('missing and generic MIME labels cannot bypass metadata removal');
for (const [extension, mime, input, secret] of [
  ['jpg', 'image/jpeg', photo, GPS_TEXT],
  ['jpeg', 'image/jpeg', photo, AUTHOR],
  ['png', 'image/png', png, AUTHOR],
  ['webp', 'image/webp', webp, AUTHOR],
  ['gif', 'image/gif', gif, AUTHOR],
  ['mp4', 'video/mp4', movie, GPS],
  ['mov', 'video/quicktime', movie, GPS],
  ['m4a', 'audio/mp4', movie, GPS],
  ['docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', docx, AUTHOR],
  ['pdf', 'application/pdf', report, AUTHOR],
]) {
  for (const declared of [mime, '', 'application/octet-stream']) {
    const f = new File([input], `IMG_20261111_121212.${extension}`, { type: declared });
    const cleaned = await scrubFile(f);
    const bytes = Buffer.from(await cleaned.arrayBuffer());
    ok(isScrubbable(f) && cleaned.type === mime && !bytes.includes(secret),
      `${extension} with ${declared || 'empty MIME'} is recognised and its private metadata removed`);
  }
}
for (const [extension, mime] of [
  ['heic', 'image/heic'], ['heif', 'image/heif'], ['avif', 'image/avif'],
  ['tif', 'image/tiff'], ['tiff', 'image/tiff'], ['3gp', 'video/3gpp'], ['m4v', 'video/mp4'],
]) {
  for (const type of ['', 'application/octet-stream']) {
    const f = new File(['not an image or movie'], `photo.${extension}`, { type });
    ok(typeOf(f) === mime && isScrubbable(f), `${extension} falls back to its supported type`);
  }
}
for (const [extension, mime] of [['jpg', 'image/jpeg'], ['png', 'image/png'], ['mp4', 'video/mp4'], ['pdf', 'application/pdf'], ['mp3', 'audio/mpeg'], ['wav', 'audio/wav'], ['flac', 'audio/flac']]) {
  let refused = false;
  try { await scrubFile(new File(['private metadata in an unrelated format'], `file.${extension}`, { type: mime })); }
  catch (err) { refused = err.message === 'File content does not match its type'; }
  ok(refused, `a forged ${extension} label cannot report unrelated bytes as cleaned`);
}

console.log('audio files (MP3, WAV, FLAC) and embedded WebP/GIF in documents');
{
  // 1. MP3 with leading ID3v2.3 tag, two MPEG-1 Layer III frames, trailing APEv2 and ID3v1 tags
  const id3Payload = Buffer.from(`TPE1\0\0\0\x10\0\0\0${AUTHOR}COMM\0\0\0\x12\0\0\0eng\0${GPS_TEXT}`);
  const synchsafe = (n) => Buffer.from([(n >> 21) & 0x7f, (n >> 14) & 0x7f, (n >> 7) & 0x7f, n & 0x7f]);
  const id3v2 = Buffer.concat([Buffer.from('ID3\x03\x00\x00'), synchsafe(id3Payload.length), id3Payload]);
  // Valid MPEG-1 Layer III 128kbps 44.1kHz frame header: 0xFF 0xFB 0x90 0x00 + 60 bytes
  const mpegAudio = Buffer.concat([Buffer.from([0xff, 0xfb, 0x90, 0x00]), Buffer.alloc(60, 0x55)]);
  const apeItem = Buffer.from(`\x0b\0\0\0\0\0\0\0Artist\0${AUTHOR}`);
  const apeFooter = Buffer.alloc(32);
  apeFooter.write('APETAGEX', 0, 'ascii');
  apeFooter.writeUInt32LE(2000, 8);
  apeFooter.writeUInt32LE(apeItem.length + 32, 12);
  apeFooter.writeUInt32LE(1, 16);
  const id3v1 = Buffer.alloc(128);
  id3v1.write('TAG', 0, 'ascii');
  id3v1.write('Secret Track', 3, 'ascii');
  id3v1.write(AUTHOR, 33, 'ascii');
  const mp3Bytes = Buffer.concat([id3v2, mpegAudio, apeItem, apeFooter, id3v1]);
  const mp3Clean = await scrubFile(new File([mp3Bytes], 'Voice 001.mp3', { type: 'audio/mpeg' }));
  const mp3Out = Buffer.from(await mp3Clean.arrayBuffer());
  ok(mp3Clean.name === 'recording.mp3' && mp3Out.equals(mpegAudio)
    && !mp3Out.includes(AUTHOR) && !mp3Out.includes(GPS_TEXT),
    'an MP3 loses its ID3v2, APEv2 and ID3v1 tags and device-generated name while keeping its audio frames intact');

  // 2. WAV with fmt, LIST/INFO, bext, id3 and data chunks
  const wavChunk = (id, body) => {
    const pad = body.length & 1 ? Buffer.from([0]) : Buffer.alloc(0);
    const head = Buffer.alloc(8);
    head.write(id, 0, 'ascii');
    head.writeUInt32LE(body.length, 4);
    return Buffer.concat([head, body, pad]);
  };
  const fmtBody = Buffer.from([1, 0, 1, 0, 0x44, 0xac, 0, 0, 0x88, 0x58, 1, 0, 2, 0, 16, 0]);
  const dataBody = Buffer.from([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]);
  const infoChunk = wavChunk('LIST', Buffer.concat([Buffer.from('INFOIART\x10\0\0\0'), Buffer.from(AUTHOR)]));
  const bextChunk = wavChunk('bext', Buffer.from(`Originator:${AUTHOR} GPS:${GPS_TEXT}`));
  const id3Chunk = wavChunk('id3 ', id3v2);
  const wavInner = Buffer.concat([wavChunk('fmt ', fmtBody), infoChunk, bextChunk, id3Chunk, wavChunk('data', dataBody)]);
  const wavHead = Buffer.alloc(12);
  wavHead.write('RIFF', 0, 'ascii');
  wavHead.writeUInt32LE(4 + wavInner.length, 4);
  wavHead.write('WAVE', 8, 'ascii');
  const wavBytes = Buffer.concat([wavHead, wavInner]);
  const wavClean = await scrubFile(new File([wavBytes], 'Recording_20261014.wav', { type: '' }));
  const wavOut = Buffer.from(await wavClean.arrayBuffer());
  const expectedWavInner = Buffer.concat([wavChunk('fmt ', fmtBody), wavChunk('data', dataBody)]);
  ok(wavClean.name === 'recording.wav' && wavOut.length === 12 + expectedWavInner.length
    && wavOut.readUInt32LE(4) === 4 + expectedWavInner.length
    && !wavOut.includes(AUTHOR) && !wavOut.includes(GPS_TEXT) && wavOut.includes(dataBody),
    'a WAV keeps its fmt and data chunks and loses LIST/INFO, bext and embedded ID3');

  // 3. FLAC with prepended ID3v2, STREAMINFO, VORBIS_COMMENT, PICTURE, SEEKTABLE and audio frames
  const flacBlock = (type, isLast, body) => {
    const h = Buffer.from([(isLast ? 0x80 : 0) | type, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff]);
    return Buffer.concat([h, body]);
  };
  const streamInfo = Buffer.alloc(34, 0x11);
  const seekTable = Buffer.alloc(18, 0x22);
  const vorbisComment = Buffer.from(`ARTIST=${AUTHOR}\0LOCATION=${GPS_TEXT}`);
  const pictureBlock = Buffer.from(`COVER=${AUTHOR}`);
  const flacAudio = Buffer.from([0xff, 0xf8, 0x69, 0x18, 0x00, 0x11, 0x22, 0x33]);
  const flacBytes = Buffer.concat([
    id3v2,
    Buffer.from('fLaC', 'ascii'),
    flacBlock(0, false, streamInfo),
    flacBlock(4, false, vorbisComment),
    flacBlock(6, false, pictureBlock),
    flacBlock(3, true, seekTable),
    flacAudio,
  ]);
  const flacClean = await scrubFile(new File([flacBytes], 'take.flac', { type: 'audio/flac' }));
  const flacOut = Buffer.from(await flacClean.arrayBuffer());
  const expectedFlac = Buffer.concat([
    Buffer.from('fLaC', 'ascii'),
    flacBlock(0, false, streamInfo),
    flacBlock(3, true, seekTable),
    flacAudio,
  ]);
  ok(flacClean.name === 'take.flac' && flacOut.equals(expectedFlac)
    && !flacOut.includes(AUTHOR) && !flacOut.includes(GPS_TEXT),
    'a FLAC keeps STREAMINFO, SEEKTABLE and its audio frames while losing VORBIS_COMMENT, PICTURE and prepended ID3v2');

  // 4. Embedded WebP and GIF inside a Word document
  const docWithWebpAndGif = zip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: '<w:document><w:body><w:p>Hello</w:p></w:body></w:document>' },
    { name: 'word/media/image1.webp', data: webp },
    { name: 'word/media/image2.gif', data: gif },
  ]);
  const docCleaned = await scrubFile(new File([docWithWebpAndGif], 'note.docx', {
    type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  }));
  const docBytes = Buffer.from(await docCleaned.arrayBuffer());
  ok(!docBytes.includes(AUTHOR) && !docBytes.includes(GPS_TEXT),
    'embedded WebP and GIF pictures inside an Office document have their EXIF, XMP and comments removed too');
}

console.log(failures === 0 ? '\nALL PASS ✅' : `\n${failures} FAILURE(S) ❌`);
process.exit(failures === 0 ? 0 : 1);
