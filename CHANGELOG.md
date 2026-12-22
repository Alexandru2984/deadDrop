# Changelog

What changed, and whether it matters for your safety. Entries marked
**security** fix something that could have been used against a user; the rest is
everything else worth naming.

To check what you are running: `./deaddrop version` prints the release and the
SHA-256 of the client it serves. The build is reproducible, so the same commit
yields the same binary on any machine with the same Go version — rebuild and
compare rather than take a hash on trust.

## 0.8.6 — 2026-12-22

**If you run your own instance, back up account state before upgrading**
(DEPLOY.md, section 7). On its first start this version adds a private seed
to each account in `users.json`, from which browsers derive where they keep
that account's contacts and offline keys. Earlier versions can drop the seed
when they write an account change. Going back to 0.8.5 after that loses the
contacts saved in every browser.

- Saved identities and offline keys are scoped to the current account and its
  credential slot. A session change clears secrets in the other tabs of the
  same browser. Legacy contact data had no owner and remains unassigned.
- The sign-in page has a responsive layout, visible field labels and a password
  reveal that closes when the window loses focus.
- Visitors can practise comparing two safety codes without signing in.
- Saved contacts can check for offline messages on demand. A concealed message
  can be shown again with a keyboard-accessible button.
- **Security:** collecting an offline message succeeds only after its ciphertext
  has been removed from the server's storage. Pending browser operations are
  cancelled when their screen closes. A verified connection can advertise one
  offline inbox.
- The server waits for active HTTP requests before exiting on shutdown.
- **Security:** built with Go 1.27.5 and golang.org/x/net 0.65.0. They fix
  GO-2026-7038 (memory use when decoding JSON), GO-2026-7049, GO-2026-7051 and
  GO-2026-7052 (net/http and HTTP/2). All four were reachable from the server.
- Calls: the camera and microphone can be previewed and chosen before joining.
  When a verified call loses its network path, it can recover: the two browsers
  renegotiate through the encrypted session instead of the server. If that
  fails, the call ends.
- Optional reactions in verified conversations. They work only when both people
  turn them on, and only the author of a message sees a reaction to it.
- The message timer can be set for the current room on its own, apart from the
  default for new rooms.
- Contacts can be exported to a file encrypted with its own passphrase. The file
  holds only names and fingerprints. Importing adds new contacts and keeps the
  ones already there.
- Collecting an offline message that was interrupted can be resumed after the
  browser is reopened.
- A page of its own for the metadata cleaner, in English and Romanian:
  `/remove-metadata.html`. It cleans in the browser and uploads nothing, as
  the one in the guide does.
- The site links to its public source code from the sign-in page, the menu,
  the Romanian entry page and the security pages.
- Fix: on a screen under 600px tall the message timer was 36px high, smaller
  than every other control.
- `deaddrop doctor` checks the relay by asking it for an allocation with a
  credential the server mints, as a browser would. It catches a relay that is
  down, one that no longer shares `TURN_SECRET`, and one that allocates
  without a credential. Relay failures exit with 2, and a deploy keeps the new
  binary on them, since rolling back would not mend the relay.
- CI rehearses restore and rollback on every push. It restores a backup into
  an empty directory, then runs the previous release on that data and the
  current build again. Each time an account has to log in with its storage
  scope intact.
- Deployment can use the server binary CI built and attested for the commit
  (DEPLOY.md). Production builds now use the same static, cgo-free flags as
  releases.

## 0.8.5 — 2026-12-01

**If you run the install kit with a relay, update it** (`git pull`, then
`docker compose up -d --build` in `install/`): its relay has never started.

- Fix: **the install kit's relay never started.** The coturn image's
  `turnserver` carries a file capability for low ports, and the kernel refuses
  to run such a binary at all when that capability is outside the container's
  bounding set; the kit dropped every capability. The relay restarted in a
  loop, and nobody on the default setting, which connects through the relay,
  could reach anyone. CI never started it, so nothing noticed; it now does,
  and checks that a credential works. The relay still runs with no capability
  at all.
- **Security:** the kit passed the relay's secret on the command line, where
  any account on the host can read it with `ps`; whoever holds it can make
  credentials for the relay. It now goes into a private file in the
  container's memory. The kit's relay is now coturn 4.19.2, up from 4.19.0
  (4.19.1 fixed security issues).
- **Security:** a guest let in through someone's pass is now signed out with
  that person: changing the password, signing out other sessions or deleting
  the account ends the guest sessions they started too, where before those
  ran on until they expired.
- **Security:** the duress password also wipes the contacts and the keys for
  messages left offline that are saved in that browser, before the decoy
  session shows. A decoy session has its own allowance for leaving messages,
  so a coerced login cannot use up the real account's; deleting an account
  drops the messages it left waiting.
- A message left for you, once opened, is hidden again when you switch away
  from the tab, until you tap it; links in it work, and it can be copied.
- MP3, WAV and FLAC files lose their tags and embedded cover art before they
  are sent, without re-encoding the sound; WebP and GIF pictures inside
  documents are cleaned like JPEG and PNG ones already were.
- `||text||` sends hidden text, shown with a tap. **New keys** in the unfolded
  safety-code bar evolves the conversation's keys right away instead of at
  the next ten-minute step. The guide can clean a file's metadata in the page
  itself, without sending it anywhere.
- The public instance's relay moved from Ubuntu's coturn 4.6.1, which gets no
  security updates, to the same pinned 4.19.2 image as the kit (see
  [`DEPLOY.md`](DEPLOY.md) §4). None of the published coturn advisories reached
  its settings.

## 0.8.4 — 2026-11-29

- The WebSocket library is updated past GO-2026-6278 (GHSA-w67g-5rqw-f597),
  which since 23 November also covers the version used here: gorilla/websocket
  1.5.3 made the masking keys of connections it *opens* with a predictable
  generator. This server only
  accepts connections and never opens one, so it never made such a key and
  nothing it sent was affected; the update is to the commit that fixed it,
  which also brings in `golang.org/x/net` for the library's proxy support. The
  daily vulnerability check had failed on it since.
- The check that the vendored cryptography and QR code are upstream's, byte
  for byte, pins each package's published sha512 and verifies the download on
  every run. It kept its copies in a temporary directory, and when the system
  cleared the old files there but left the folders, it compared against
  nothing and refused to deploy; the files themselves still match.

## 0.8.3 — 2026-11-17

- **Built with Go 1.27.4**, the current major release, up from 1.26.11; the
  install kit's image too. Both carry the same security fixes, released the
  same day, so this changes nothing about what is known to be safe — it keeps
  the server on the release line that gets fixes longest. `govulncheck` finds
  nothing, and every test passes on it, through the install kit as well.
- The install guide in Romanian: [`INSTALL.ro.md`](INSTALL.ro.md).

## 0.8.2 — 2026-11-16

- Fix: **messages left for an offline contact could be lost for good.** When
  two saved contacts met, each browser stored two keys for the other at about
  the same moment — the key to its own inbox, which it handed over, and the key
  to the other's — and the second write could undo the first. If the lost key
  was one's own, the contact could leave messages, was told they had been left,
  and nothing could ever open them; if it was the contact's, there was nobody
  to leave a message for. Changes to these keys now happen one at a time,
  across tabs too. Two contacts who met on 0.8.0 or 0.8.1 should meet in a room
  once more: every meeting hands over fresh keys, which puts it right. A
  message already left with a lost key cannot be recovered; it expires on the
  server as usual.

## 0.8.1 — 2026-11-16

- **A light theme.** Privacy options → Theme: dark, as before, light, or like
  the device. It is kept in this browser only, with the other switches, and the
  panic wipe forgets it. Every text colour in it meets WCAG AA on every surface
  it sits on, checked in a browser for both themes; the call screen and the
  photo viewer stay dark, since they frame video and pictures.
- Fix: a room the app said it could not open was joined anyway, in the
  background, once the server could be reached again — the landing page showed
  the error while the tab sat in that room. A room that never opened is now
  forgotten, and only a connection that was actually made is reconnected.
- Fix: some participants' names were drawn in a colour too faint to read
  comfortably, as low as 3.3:1 against the background. Every one of the 360
  possible colours now reads at 4.9:1 or more, in either theme.
- **Release binaries you can check.** Each release's Linux binaries are built
  from the tagged commit by a public workflow, which records a signed statement
  of exactly that in Sigstore's transparency log; `gh attestation verify
  deaddrop-linux-amd64 --repo Alexandru2984/deadDrop` checks a downloaded one.
  Release tags can no longer be moved or deleted, nor the main branch's history
  rewritten.
- On narrow phones the message timer no longer takes half the composer.
- Internal: the app and the server's sign-in code are split into files by
  subject. Nothing they do changed.

## 0.8.0 — 2026-11-16

- **An install kit, for anyone to run their own.** `install/setup.sh
  chat.example.org --turn <IP>` builds the image, starts the app behind Caddy
  with HTTPS certificates that renew themselves, optionally a coturn relay
  with the hardened settings production uses, and prints the first invite.
  The app runs as an unprivileged user on a read-only, shell-less image with
  its port on no network; the web server reaches it over a shared loopback,
  so visitor addresses are still trusted only from loopback, and a forged
  forwarding header is ignored. Variants for Cloudflare in front and for a web
  server already on the machine are included; `INSTALL.md` covers updates,
  backups, and checking the instance serves the published client. CI builds
  the kit and runs a conversation through it.
- `deaddrop health` asks the running service whether it is healthy, for
  container health checks; the startup banner names the configured address
  instead of the public instance's.
- **Messages left for someone offline.** Two people who saved each other as
  contacts can leave each other a message while the other is away; it waits
  up to an hour, a day or a week, and once opened stays on screen until closed
  or for 30 seconds or 5 minutes. The keys are handed over in a verified
  session and never reach the server. Each message has a key and a name of its
  own from a hash chain that only moves forward, so a browser seized later
  cannot open what it already collected, and two messages share nothing the
  server could match. The server keeps the sealed box until it is collected or
  expires, and learns which account left it and which collected it.
- **Files up to 1 GB**, up from 25 MB. A file now travels in 64 KB parts,
  each sealed on its own with its place in the file bound into it, read from
  disk and handed to the browser as it goes, so neither side holds the whole
  of it in memory. Anything over 25 MB is offered first and sent only once the
  receiver accepts. Movies are cleaned of their metadata without being read
  into memory; a picture or document too large to clean in the browser is sent
  only if you agree.
- **Guest links.** From inside a room you can make a link that lets one person
  in without an account: it works once, within 15 minutes, and stops working
  if you sign out. The guest gets that one room for at most two hours and
  nothing else — no rooms of their own, no links to hand on, no settings — and
  the conversation stays locked until you have compared the safety code, the
  same as with anyone.
- **Screen sharing** in calls, on desktop browsers. The screen goes out on the
  call's verified picture channel in place of the camera, which is switched off
  meanwhile; only the person sharing can start it, and they are told for as
  long as it lasts.
- Fix calls failing after several in one conversation. Every call left its two
  channels behind in each later offer, which grew by about seven kilobytes a
  call; the ninth video call crossed the size a peer accepts, was dropped
  unanswered, and never connected. Finished calls now retire their channels.
- `SECURITY.md`, and an operator-set `/.well-known/security.txt`
  (`SECURITY_CONTACT`), say where to report a vulnerability.
- The public verifier refuses a manifest that leaves out any module. Four were
  not on its required list — the page's first script and the three that strip
  location and author data from files — so a manifest omitting them still got a
  green result. The self-test meant to catch this printed its failure and
  exited 0; it now fails the build.

## 0.7.3 — 2026-11-16

**Security update.** Rebuild and redeploy the server, then reload open tabs to
pick up the client fix.

- **Security:** requests that another site makes a browser send are refused
  before rate limiting. Any web page open in another tab could spend a visitor's
  sign-in allowance with forged requests — each refused, each still counted —
  and keep that person, and everyone sharing their address, from signing in. A
  sibling subdomain could do the same to an account's signaling and relay
  allowances. Pages remain linkable from anywhere.
- **Security:** a sign-out or Panic that cannot reach the server is no longer
  forgotten. Only the server can end a session, since the cookie is HttpOnly;
  with no connection both survived, and the next reload was signed in again.
  The app now leaves at once, keeps trying, finishes the sign-out on the next
  load before it believes the cookie, and holds a new sign-in until that is done.
- Browser privacy regressions cover signing out and Panic with the server
  unreachable.

## 0.7.2 — 2026-11-11

**Security update.** Reload open tabs after deployment to pick up the client fixes.

- **Security:** cancel authentication, account actions and room setup when the
  local session is cleared. Delayed SRP challenges, password derivation and room
  responses cannot log back in, reopen signaling or restore an invitation after
  Panic or logout. Pending fetches and WebSocket welcome waits are cancelled;
  late TURN responses cannot repopulate cleared credentials.
- Extend browser privacy regressions to cover delayed authentication, password
  derivation, room creation and ordinary logout.
- Keep the latest message in view when an image finishes loading or the window
  shrinks, even if a delayed programmatic scroll event sees the new layout.
- Allow manual CI runs and wait for the new document in the settings reload test.

## 0.7.1 — 2026-11-11

**Security update.** Rebuild and redeploy the server, then reload open tabs to
pick up the client fixes.

- **Security:** pending SRP proofs are bound to in-memory credential revisions.
  A password change or account deletion now invalidates them, including proofs
  already being processed; account actions re-check session revocation after
  reading the request body. Decoy credential changes preserve primary logins.
- **Security:** “Hide IP from peer” blocks connection when no valid relay is
  available. Direct transport requires an explicit choice; failed or expired
  TURN configuration can no longer disable the privacy policy.
- **Security:** Panic cancels pending file preparation/decryption and clears
  preferences locally. Files and messages cannot reappear after cleanup, and a
  hung logout no longer leaves the conversation visible. Identity/contact
  deletion waits for its transaction to commit.
- **Security:** common photo/video extensions are recognised with empty or
  generic MIME labels, and the file signature is checked before cleaning.
- **Security:** require Go 1.26.11 for the `net/http` fix reported as GO-2026-6859.
- Add browser privacy regressions, credential revocation concurrency tests and
  a MIME/metadata removal matrix. Deployment now runs the scrub self-test too.
- Explain deleted-account retention in backups in both security-page languages.

## 0.7.0 — 2026-11-02

**Update when you can.** Documents now leave without what ties a copy to
its original: the identifiers Word, Excel, PowerPoint and LibreOffice stamp
on every copy, SharePoint's record of where a file lives, and the
properties PDF tools pack into a compressed stream. A document that still
has comments, tracked changes or hidden parts — what LibreOffice hides
included — says so, names whose names they carry, and offers to take them
out before it goes. Search engines can find the site, with a new guide in
English and Romanian to what a file gives away, and the first page shows
sooner on a phone.

No protocol change: a tab still on 0.6.0 talks to one on 0.7.0. Everything
new happens on the sender's device, before encryption; reloading picks it
up.

### Added

- **PDFs made by Ghostscript, qpdf or "Reduce file size" are cleaned too.**
  They pack the author, the programs and the dates into a compressed object
  stream, and were sent only if the person agreed to send them as they were.
  That stream is now inflated, its strings blanked in place, and compressed
  back into the bytes it had; the file keeps its length and every offset,
  and opens as before. One that cannot be written back — a stream with a
  predictor, or one that would not fit — is still put to the person.
- **Office documents no longer carry what matches a copy to its original.**
  Word marks every paragraph with the editing session that wrote it, and
  keeps a list of those sessions and an ID for the document; Excel keeps the
  document's ID and one on every sheet and table; PowerPoint one on every
  slide and shape, and the last client to save. None names the sender, but
  all survive every copy, so a document sent through Dead Drop could be
  matched to the one on the sender's computer, and to others edited in the
  same sitting. The bookkeeping ones go; the ones comments point at are
  replaced by new random IDs, the same wherever they appear, so threads and
  comments stay attached. PowerPoint's change log loses the account behind
  each change, as comment authors already did. LibreOffice keeps editing
  sessions the same way, on its styles and in its settings; they go too.
- **A document from SharePoint or OneDrive no longer says where it came
  from.** The library keeps its columns inside the file: the document's ID,
  the address that finds it — which names the organisation and the site —
  the people it was shared with, and its tags. They are emptied, whether the
  file stores them as UTF-8 or UTF-16; a cover page loses the company's
  address, phone, fax and e-mail. A bibliography and other custom data stay.
- **A document with comments, tracked changes or hidden parts asks before
  it goes.** They are part of what the document says, so they are sent; but
  they are easy to forget, comments and changes carry the name of whoever
  made them, and what is hidden is one click from whoever receives it. A
  Word, Excel, PowerPoint or LibreOffice file with comments or tracked
  changes; hidden text in Word, and in LibreOffice — formatted hidden,
  directly or by a style, or in a hidden section, or behind a field that
  hides a paragraph or a piece of text; hidden sheets in Excel and Calc
  (named) and hidden slides in PowerPoint and Impress; and a PDF with
  comments — notes, highlights,
  drawings, stamps, the name Acrobat puts on each — or with a redaction
  marked but never applied, the text still under it, now says so, and
  asks whether to take them out and send it, send it as it is, or not send
  it. Taking them out removes comments and their authors from Word,
  PowerPoint, LibreOffice and PDF files, accepts tracked changes in Word and
  LibreOffice, and drops Word's hidden text, so the document says what it
  showed on screen with the changes accepted; a PDF's comments are blanked
  and taken off their pages in place, the file keeping its length. A hidden
  sheet or slide, LibreOffice's hidden text, a comment in Excel, a
  spreadsheet's tracked changes and an unapplied redaction are left to the
  program that made them: taking them out would change what the document
  is, so for those only the other two answers are offered.
- **Search engines hear about a new release.** With `INDEXNOW_KEY` set, the
  service answers the key file IndexNow asks for, and a deploy that changes
  a public page tells Bing, Yandex and the others sharing IndexNow, rather
  than leaving them to notice. `deaddrop indexnow` does it by hand. Only the
  public pages' addresses are sent.
- **A guide to what a file gives away**, in English and Romanian
  (`/guide.html`, `/guide.ro.html`): what photos, videos, Office,
  LibreOffice and PDF files carry besides what is seen in them, how to take
  it out by hand in each program, what Dead Drop takes out on its own, and
  what no tool can. The home page and the security pages link to it, and it
  is in the sitemap and open to search engines like them.

### Fixed

- **The first page shows sooner on a phone.** It waited for all of the
  app's code, then asked the server whether the browser was signed in, then
  ran its checks one after another. The question now goes out as the page
  loads, while the code is still arriving; the checks run together; the
  stylesheet is asked for before the code; and the code that cleans a file,
  a sixth of the total, loads when a conversation opens instead of before
  the first page. It is held to its hash like the rest, and a file is never
  sent uncleaned because that code failed to arrive. The encryption code
  still loads, and is checked, before the app starts.
- **Search engines can find the site.** The reverse proxy told them not to
  index any page, so the home page and the about pages never showed up in a
  search, whatever robots.txt and the sitemap said. The app now marks every
  page but those three `noindex`, and `doctor` warns when something in front
  of it hides them again. The sitemap names the English and Romanian about
  pages as each other's translation, and the home page says what a file
  leaves behind — to people, and in what it tells a search engine.
- **The latest message stays in view.** A picture takes its height only
  once it is decoded, after the conversation had already scrolled to it, so
  half of every photo was left below the screen. Opening a phone's keyboard
  shrank the conversation from the bottom, and the message being answered
  went behind it. Whoever was reading at the end now stays there; someone
  who scrolled up to read back is left where they are.
- **More of the conversation fits on a phone.** The verified bar was 70px
  tall for one line, because of the size of its ▾ button; it is now 45. On a
  short screen — a phone with the keyboard open, or turned sideways — the
  header, the bar and the composer tighten further.
- **A voice call looks like one.** It said "Waiting for video…" for as long
  as it lasted, in English whatever the language, with an empty camera
  frame in the corner. It now says it is a voice call, with no frame; a
  video call answered with voice only says so, and so does a camera the
  other side switched off.
- **A file's name keeps its extension.** On a phone a long name broke in
  the middle of it — "raport-trimestrial.p" over "df" — and now shortens
  before it instead: "raport-trimestr….pdf". The whole name is one hover
  away, and the file is saved under it.
- **Opening the account panel on a phone no longer brings up the keyboard**
  over it. The panel takes focus there instead of its first password field;
  with a keyboard and mouse, the field still does.

## 0.6.0 — 2026-10-30

**Update when you can.** Files no longer say who sent them: videos, iPhone
HEIC photos, Word, Excel, PowerPoint and LibreOffice documents, PDFs and the
photos inside them leave without their location, author, company or
device. A lost phone can be signed out, and its open conversations closed,
from any other browser. Signing in holds up against floods and guessing
from many addresses, and the panic button always ends the session. Timed
and burn-after-reading messages wait until someone can read them. New:
replies, deleting a message for everyone, delivery ticks, voice calls, and
sending several files at once.

No protocol change: a tab still on 0.5.0 talks to one on 0.6.0, and passes
over what it does not know yet — a reply's quote, a tick, a deletion for
everyone, a refused file. Reloading picks it all up.

### Security

- **Built with Go 1.26.10.** 1.26.9 carries GO-2026-6809 in crypto/x509, which
  govulncheck reports as reachable from the server.
- **Camera and microphone are never left running for something that is
  over.** Media granted after a call had already ended was adopted anyway —
  live, with the call overlay back on screen. A camera granted after the QR
  dialog closed scanned out of sight until the tab closed. Leaving a room, or
  the other side leaving, while recording kept the microphone live for up to
  two minutes, with the stop button disabled; a double tap opened a second
  microphone stream nothing could stop.
- **The panic button always ends the session on the server.** Its logout
  shared the sign-in rate limit; after a burst of sign-ins from the same
  address it was refused, the tab reloaded as if wiped, and the session
  stayed alive. Logout is no longer rate limited, on any listener.
- **One account can no longer lock everyone out of signing in.** The session
  table had only a global bound, and every sign-in adds a session; one account
  signing in again and again could fill it. An account now holds at most 20
  sessions, its least recently used dropped first, real and decoy apart.
- **A flood of sign-in challenges no longer turns everyone away.** The server
  holds at most 4,096 pending challenges and refused every sign-in once they
  were all taken, which anyone with enough addresses could arrange without an
  account: an IPv6 /48 is 65,536 rate-limit sources. A source now holds at most
  eight, a full table sheds the oldest challenge of whichever source holds the
  most, and challenges last a minute rather than two. A real sign-in, answered
  in seconds, finds a slot; what gets pushed out is the flood.
- **Guessing one account's password from many addresses no longer goes
  faster than from one.** The lockout counted failures per account and
  address, so each address had its own allowance. After 100 failures in an
  hour from all sources together, an account now takes a new sign-in from an
  unfamiliar address once every ten seconds. Addresses it signed in from in
  the last day are never held up, so the guessing cannot lock out the owner.
- **The idle lock keeps time while a phone sleeps.** Timers stop with the
  phone, so a five-minute lock was still waiting the next morning; it now
  checks the wall clock whenever the page comes back. It is also armed after
  a reload, and disarmed by signing out — before, it went on to wipe the
  identity and contacts of someone who had already left.
- **Timed messages expire on time after sleep too**, instead of staying on
  screen until the paused timer caught up. So does the copied room link,
  which is taken back out of the clipboard a minute after copying.
- **A received message's timer starts when it can be seen.** With the
  thirty-second default, a message to someone in another tab ran out before
  it was ever read — and the sender's copy expiring took the reader's with
  it. The reader's timer now starts when the message is on screen, or ten
  minutes after it arrived unseen, and each timer removes only its own copy.
- **Burn after reading waits for a reader.** A message that arrived in a
  background tab, or behind the privacy screen, burned two seconds later in
  front of nobody, and its read receipt took the sender's copy at arrival.
  Both now wait until the message can be seen, and the time to read it grows
  with its length; a received file gets fifteen seconds.
- **Videos no longer tell where they were shot.** Metadata stripping covered
  photos only; a phone video went out with its GPS position (©xyz, Apple's
  location key, XMP), the device and the capture time. MP4, MOV and M4A files
  now have those boxes blanked and the header times zeroed in place, so not
  a byte of the media moves and the file plays as before. A camera-generated
  name becomes `video.mp4`.
- **HEIC photos are no longer sent with their location.** Only JPEG, PNG and
  WebP were cleaned; a HEIC photo from an iPhone or a newer Android — or an
  AVIF or TIFF — went out untouched with stripping on. They now leave as a
  clean JPEG, and one the browser cannot read is sent only after asking.
- **Answering a call no longer switches the camera on by itself.** Every
  call was a video call, and Accept turned the callee's camera on. 📞 now
  offers a voice call or a video call, and a video call can be answered with
  voice only; a voice call never asks for the camera.
- **A message that arrives while you read back is not burned out of view.**
  Every new line pulled someone who had scrolled up back to the end, and a
  burning or timed message at the end ran out where it could not be seen.
  The conversation now stays where it is, with a *New messages* button; what
  arrives meanwhile counts as seen once the end is in view.
- **The idle lock no longer wipes the tab in the middle of a call.** Nobody
  touches the screen while they talk, so a five-minute lock ended a call — and
  wiped the identity — five minutes in. A call now counts as someone being
  there, and the clock starts over when it ends.
- **A link with a user name in it is no longer clickable.** In
  `https://bank.example@elsewhere.example` everything before the @ is a user
  name, there to be read as the host; the link goes to elsewhere.example. Such
  addresses are now left as plain text.

### Added

- **Sign out everywhere else**, in the account panel: every other browser
  signed in to the account — one left open on someone else's computer, a lost
  phone — is signed out, and the conversations it has open close within
  seconds; this one stays. It re-checks the password like every account
  action, so a stolen cookie cannot use it to throw the owner out. From a
  decoy session it reaches only other decoy sessions, and answers in the same
  shape.
- **A password change closes the other browsers' conversations too.** It
  ended their sessions, but a conversation already open there is direct and
  carried on — after the owner had changed the password because a device was
  lost. A session its owner ended is now told apart from one that expired: the
  first closes what it has open and says why; the second still keeps a running
  conversation going, as before.
- **Office documents lose their author before they leave.** Word, Excel,
  PowerPoint and OpenDocument files have their property parts emptied on the
  sender's device — author, last editor, company, manager, template path,
  created, saved and printed times, editing time, custom properties (where a
  sensitivity label keeps a company's tenant ID) — and every part's archive
  timestamp, extra fields and comments go too. Every other part is copied
  byte for byte. A document that cannot be opened, such as a
  password-protected one, is sent only if the person agrees.
- **PDFs too.** The information dictionary — author, creator and producer,
  dates, a title like "Microsoft Word - CV_final3.docx", custom keys — and
  every XMP metadata stream become spaces in place, in every revision an
  incremental save left behind. No byte moves, so the cross-reference table
  and linearization stay valid. An encrypted PDF, one whose properties sit in
  a compressed object stream, and a signed one — signed Office files too —
  are put to the person: cleaning would fail, or break the signature.
- **Office documents also lose what names the person out of sight.** Word
  keeps where it found the template — `C:\Users\alice\AppData\…\Normal.dotm`,
  a user name in plain text — and a mail merge's data file the same way;
  each keeps only its file name. Excel notes the folder a workbook was last
  saved in; that goes. Behind every comment author's name Office keeps the
  account they were signed in with — a work e-mail with a directory ID, or a
  Microsoft account's number — which becomes what Office writes for someone
  signed out: the name again, provider "None". The printer a document was
  set up for — on a company network, its office and floor — is zeroed with
  the block its driver keeps, where some keep the user's name for job
  accounting; LibreOffice's copy of it is emptied. A part that cannot be read
  as text is put to the person.
- **Photos inside documents and PDFs** lose their GPS position, time, device,
  XMP and comments. Word, PowerPoint and PDFs keep a pasted phone photo as
  the original JPEG; its descriptive segments are blanked in place, without
  re-encoding, keeping only the orientation so a portrait shot stays upright.
  PNG text, EXIF and time chunks are dropped. JPEGs a PDF writes out in
  ASCII85 are cleaned through it, every character where it was. What a phone
  appends after the picture — a motion photo's video, Samsung's capture
  times, depth maps — is cut off in a document and zeroed in a PDF.
- **Pictures open full screen** at a tap. The view closes by itself when the
  picture's timer runs out, when it burns or is deleted, and when the privacy
  screen comes up — it never keeps showing what the conversation no longer
  has.
- **Copy a message** (📋). As with a room link, the text is taken back out of
  the clipboard a minute later, so a clipboard manager or a synced clipboard
  does not keep it after the message is gone.
- **Stop a file on its way.** ✕ beside the progress of a file being sent
  stops it and withdraws it as a delete for everyone does; each peer drops
  the part that had already arrived and is told the sender stopped it.
  The receiver can refuse a file the same way while it arrives — 25 MB over
  mobile data, say: what came of it is dropped and the sender stops sending
  to them.
- **Switch camera during a call** (🔄, on devices with more than one): the
  front camera to the back and back again, without interrupting the call. The
  self-view of the front camera is mirrored, as in every camera app.
- **Delivered ✓.** A sent message or file is ticked once every recipient's
  client says it arrived. Sending meant only that it had left the tab; on a
  link that dropped a moment later it may have reached nobody. The tick says
  nothing about reading.
- **Reply to a message.** Tap a message, then ↩️; the reply shows which one
  it answers, and tapping the quote goes back to it. Only which message
  travels, never its words: each side quotes its own copy, and the quote is
  wiped when that copy goes — by its timer, a burn or a delete for everyone.
  On a touch screen, swiping a message to the right does the same.
- **Incoming calls ring and vibrate.** A call arrived in silence, so one to a
  tab in the background went unanswered. The tone is generated in the page
  and quiet; *Ring and vibrate for calls* in the privacy options turns it off
  for anyone whose phone must not make a sound.
- **An unanswered call stops ringing.** It used to ring for as long as both
  tabs stayed open. After 45 seconds the caller is told there was no answer,
  and the other side sees a missed call — as it does when the caller hangs up
  first.
- **Delete for everyone.** Tap one of your messages or files, then 🗑️, and it
  is taken off every verified peer's screen as well as yours. The protocol
  could always do this — timers and burn-after-reading use it — but nothing
  let a person withdraw something they had sent. As with every removal here,
  it relies on the other side's client cooperating.

### Changed

- **JPEG photos are cleaned without re-encoding.** They went through a canvas
  at 92% quality: detail was lost, the colour profile dropped — an iPhone's
  Display P3 colours flattened to sRGB — and a panorama over 50 megapixels
  was refused. EXIF, XMP and the rest are now blanked where they lie, the
  orientation kept on its own, and a motion photo's video or Samsung's
  capture times after the picture cut off. Every pixel is the camera's. A
  JPEG too malformed to walk is still re-encoded.
- **An animated WebP sticker or PNG stays animated.** Re-encoding through a
  canvas kept only the first frame. PNG and WebP now keep only the chunks it
  takes to draw them — pixels, colour profile, animation frames — and lose
  text, EXIF, XMP, times and makers' private chunks, without re-encoding.
- **GIFs are cleaned too.** They went out untouched, comment and XMP
  included — an editor's name, a camera's description. A GIF now keeps its
  frames, their timing, its loop count and colour profile, byte for byte,
  and loses comments, XMP, Photoshop's IPTC block and every other
  application block, along with anything after its end. One too malformed
  to walk is sent only if the person agrees, rather than flattened to a
  still.
- **Back no longer ends a conversation at a touch.** A room lives only in
  the page, and the back button — or a phone's edge swipe — left it, keys and
  all. Back now closes what is open over the conversation, then asks for a
  second press within three seconds.
- **The screen stays on through a call or a file transfer.** A phone that
  dimmed and locked suspended the tab: video froze for the other side and a
  transfer stalled until it failed. The lock is let go as soon as nothing
  needs it.
- **Rooms, TURN credentials and connections are limited per account**, not
  per address, so people behind one carrier NAT or office address no longer
  share — and cannot spend — each other's allowance.
- **A message or call that arrives while the tab is away marks the tab
  title**, and a ring is announced on the privacy screen instead of hidden
  under it — that someone is calling, not who.
- **The typing indicator follows each person in a room**, so one member's
  message no longer hides another still typing.
- **Waiting alone in a room survives the phone sleeping.** The server drops
  a tab that stops answering after a minute; on waking it now joins the same
  room again, instead of sitting in a room the server no longer had it in.
- **The invitation and the room status follow a language switch**, instead
  of staying in the language they were first drawn in.
- **A second tap on Create or Join is ignored** while the first is still
  waiting on the network, so a slow connection cannot end up showing one
  room's invitation while connected to another.

- **Tor Browser is told why Dead Drop stops.** It turns WebRTC off on purpose,
  and the refusal used to suggest "a current Firefox" to someone already in one.
  It now says WebRTC is switched off, and that the WebRTC connection would not
  go through Tor in any case.
- **Account actions say what happened, and keep saying it.** Results used to
  flash through the button label for two seconds, unannounced to screen
  readers; a too-short decoy password showed nothing at all, and a failed
  delete that was not a wrong password signed out as if the account were gone.
  Each section now has its own status line.
- **A voice recording can be discarded** — stopping it was the only way out,
  and stopping sent it. Safari's recordings are named `.m4a`, not `.webm`.
- **Each message shows when it reached your screen**, by your own device's
  clock and in its time format. No time travels with a message: a sender's
  timestamp would tell the other side their clock and time zone.
- **The sender sees whether a file left clean.** Under their own copy:
  "Sent without metadata", or a warning when they chose to send one that
  could not be cleaned as it was. Nothing is claimed for a kind of file that
  is not cleaned, and nothing is shown to the receiver, who could not check
  it.
- **Several files can be picked or dropped at once** — up to ten, sent one
  after another so a phone's tab never holds ten files and their ciphertext
  together. Pasted screenshots go the same way, and leaving the room stops the
  rest.
- **Files show their progress to the sender too**, and as a percentage on both
  sides rather than a count of transfer chunks.
- **A refused copy says so**, with the link or code selected for a manual copy,
  instead of looking copied.
- **The decoy password follows the real password's strength rule and cannot
  equal it.** The server only holds verifiers, so the browser is the one place
  the two can be compared.
- The burn badge is translated, the timer menu says "No timer" instead of "No
  TTL", the message field's hint stays on one line on small phones, and the
  language button is a full-size touch target.

### Fixed

- **`/verify.html` showed a mismatch on `robots.txt` to every visitor**, and
  `deaddrop doctor` failed a deploy on it. Cloudflare's managed `robots.txt`
  now puts its content-signal terms and AI-crawler rules in front of the
  file. Both checks let through exactly that block, and only on `robots.txt`;
  the rest must still match byte for byte, and the verifier says the block was
  there. Any other change still fails.

### Development

- govulncheck runs daily and in `deploy.sh`, not only on push. CI actions are
  pinned by commit and off the deprecated Node 20 runtime.

## 0.5.0 — 2026-10-19

**Update when you can.** Your messages no longer tell the other person your
device's clock, photos and voice notes no longer carry the moment they were
made in their names, and the server can no longer end a running conversation.
No protocol change: a tab on 0.4.0 and one on 0.5.0 talk to each other.

### Security

- **Messages no longer carry the sender's clock.** Every encrypted envelope,
  text body and file description held `Date.now()` to the millisecond. The
  receiver never used it, but it handed the other person this device's clock
  skew — enough to recognise the same device in a later room, which sessions
  without saved contacts promise cannot be done.
- **Voice notes and photos no longer name the moment they were made.** Voice
  notes went out as `voice-<milliseconds>.webm`; they are `voice.webm` now and
  shown as a voice message. With photo metadata stripping on, a camera- or
  screenshot-generated name (`IMG_20261014_153212.jpg`, `Screenshot 2026-…`)
  is replaced by `photo.jpg`, since it carried the capture time EXIF did. Names
  a person chose are kept.
- **The server can no longer end a running conversation.** When anyone's
  signaling socket closed, the server's "peer left" made the other side tear
  down a verified, still-open direct session. A server — which the design does
  not trust — could end any conversation by saying so, and one phone switching
  networks ended it for both.

- **Lookalike link hosts are shown for what they are.** Addresses in messages
  became links in this release; one whose host uses another script — `аpple.com`
  with a Cyrillic а — is shown in punycode (`xn--pple-43d.com`) instead of as
  the name it imitates.

### Fixed

- A network change no longer ends a conversation: an interrupted direct
  connection has ten seconds to recover, and the same session and safety code
  carry on if it does.
- Losing the server while alone in a room rejoins it automatically, with
  backoff; during a conversation the room says it continues directly and that
  nobody new can join until the server is back.
- Typing a room code nobody else is in no longer sits on "Joining room…"
  forever: the server confirms a join, and the room shows that it is waiting,
  with the invitation.
- On a phone with the keyboard open the message field was 30px wide.
- With the account panel open, the account and logout buttons were pushed
  above the top of the screen, out of reach.
- Server errors, connection states, tooltips and the call screens are now
  translated; the Romanian ring said "call in progress" for an unanswered call.
- The QR and call dialogs are modal for the keyboard too: Tab past their last
  control used to reach the message field and panic button hidden behind them.
- The notes under the privacy switches were drawn at 3.5:1 contrast; they now
  meet WCAG AA, and the contrast check measures painted opacity on every view.

### Changed

- The safety-code bar folds to one line once everyone is verified, uses icons
  for route and method in groups, and stays within half the screen.
- The side that has not confirmed yet is told when the other has, worded to
  send them back to the code rather than to the button.
- Incoming calls name the caller; a live call shows who it is with and for how
  long; recording a voice note shows a live microphone and a timer.
- The privacy switches fold into one section that turns amber when IP hiding
  is off; the account panel is grouped, with deletion set apart.
- Received files are a compact row with a Save button; a desktop conversation
  keeps to a readable column; the invitation is centred in an empty room and
  can be sent through the phone's share sheet.
- Messages can have more than one line (Shift+Enter, or the return key on a
  phone), never sent mid-IME composition; web addresses become links that open
  without a referrer and are never previewed; a screenshot pasted into the
  message field is sent as an image, while pasted text stays text.
- The client is served gzip-compressed and its module graph is preloaded: the
  first load went from about 436 KB to 157 KB, and startup on a 150 ms link
  from about 1.33 s to 0.95 s. Pages stay no-store, so no visit is cached.
- The security page and the code verifier are published in Romanian, and the
  security page describes protocol v6 and what the other person learns from
  what you send. The 404 page reads in both languages.

## 0.4.0 — 2026-10-13

**Update now.** The emoji safety code could be steered by whoever relays the
handshake, which is the attack the code exists to stop. Protocol v6; a tab
still running 0.3.0 cannot connect to one running 0.4.0 and must reload.

### Security

- **The emoji safety code can no longer be steered by a man in the middle.**
  It was derived from the full key exchange, including the KEM ciphertext — a
  value the encapsulating side picks after seeing everything else. Someone
  relaying the handshake could make itself the encapsulator and keep
  re-encapsulating until both of its sessions showed the same six emoji: 2^36
  attempts, within reach of rented GPUs while two people wait for a code. The
  code is now a hash of the committed values alone. Protocol v6; a tab still
  running v5 is refused and must reload.
- **A removed or reordered message ends the session.** Each envelope was
  authentic on its own, so whoever terminates the DTLS transport could delete a
  message — a burn notice, the last thing someone said — without either side
  seeing a thing. Envelopes now carry their stream position inside the
  encryption.
- **A received file can no longer run as a page on this origin.** The peer's
  declared type was kept, so a file labelled `text/html` or `image/svg+xml`,
  opened from its link in a new tab, was a document at Dead Drop's own address.
  Only raster images and plain audio/video keep their type now; everything else
  is an opaque download. File names lose bidirectional overrides and invisible
  characters, so `invoice‮fdp.exe` cannot pass for a PDF.
- **Rotating IPv6 addresses no longer resets the login lockout.** Limits were
  kept per address, and anyone with IPv6 holds at least 2^64 of them. They are
  now kept per /64, the block a provider actually hands out.
- The unauthenticated endpoints (`/api/health`, `/api/me`, `/api/config`) are
  rate limited; each health probe parks a goroutine on the hub.
- **One onion visitor can no longer lock everyone else out.** All onion
  traffic shared one rate-limit bucket and one login lockout per account. With
  tor's circuit IDs (`ONION_PROXY_PROTOCOL=1`), limits apply per circuit under a
  shared ceiling, and tor's proof-of-work defence is on.
- **Every JavaScript module is hash-checked by the browser**, not just the
  entry script. Before, `crypto.js`, the handshake and the ML-KEM code were
  trusted because they arrived; anything in the path could have replaced them
  while the page's own hashes still held.
- **Session cookies are not held in memory**, only their SHA-256. A memory dump
  holds nothing a browser could present.
- **Built with Go 1.26.9.** 1.26.7 carries eleven standard-library advisories
  (net/http, net/textproto, crypto/tls, os) that govulncheck now reports.

### Added

- **Photos lose their metadata before they leave.** JPEG, PNG and WebP are
  re-encoded on the device, so GPS position, capture time and camera details
  never reach the other person. On by default; if a photo cannot be cleaned it
  is not sent rather than sent as it was.
- **Hiding your IP from the other person is now the default** whenever a relay
  is configured. Without one the app falls back to a direct connection and says
  so in the conversation.

- **Change your password from the account panel.** It re-proves the current
  password and signs out every other session.
- **Copied room codes and links leave the clipboard after a minute**, and at
  once on a panic wipe. Clipboard managers keep history and some systems sync it
  between devices.
- **New passwords need at least 12 characters**, may not contain the handle, and
  may not be one of the shapes every guessing list tries first. Existing
  passwords still log in.

- **The safety-code row says how each person was checked**: QR (all 128
  bits), emoji (36 bits, with a nudge towards the QR), or a saved contact. The
  confirmation prompt recommends the QR too.
- **Each person's row says whether they can see your IP address**, from the
  ICE pair the browser actually selected: through the relay (hidden) or direct
  (visible). It is re-read every fifteen seconds, since ICE can switch.
- **Generate a passphrase**: six words from the EFF short list, about 62 bits,
  drawn without modulo bias, shown so it can be written down, on registration
  and in the password-change panel.
- **Wipe the tab when idle.** After 5, 15, 30 or 60 minutes without a key or
  tap, the tab does what the panic button does; it warns in the conversation
  thirty seconds before. Off by default.
- **Typing notices can be switched off**, so the other person never learns
  when you are composing.
- The disappearing-message timer keeps the last lifetime you chose instead of
  resetting to thirty seconds in every room.
- **Settings are remembered** between visits — only switches, never people or
  rooms, and a damaged entry reads as the protective default rather than off.
  The panic wipe clears them.
- The privacy screen now also covers the conversation when the window loses
  focus, which is when a phone's app switcher takes its snapshot.
- **Tor Browser is offered the onion service.** The clearnet site sends
  `Onion-Location`, derived from the onion origin already in `ALLOWED_ORIGINS`,
  so a Tor user can load the app without Cloudflare in the path.

### Operations

These live on the server, not in the binary; DEPLOY.md describes each.

- The TURN relay keeps no logs, refuses every special-purpose address range,
  and has 840 relay ports instead of 41. journald keeps seven days.
- Onion visitors are limited per Tor circuit, with tor's proof-of-work defence
  on.
- `deaddrop doctor` runs hourly, compares every delivered file rather than
  two, and fails if the relay starts logging again.
- nginx no longer swaps in a host-wide `robots.txt` or names its version.

### Fixed

- **Every message in a two-person room showed the word "null"** above its
  text, since the Trusted Types refactor on 30 August. The DOM's `append()`
  prints a null child instead of skipping it; the tests only ever read the text
  node.
- **`/verify.html` told every visitor not to trust the page.** It refuses
  redirects, and the server answers `/index.html` with one, so the file that
  carries every other hash always showed "fetch failed". A host-wide
  `robots.txt` that nginx swapped in made a second mismatch. Both are fixed, and
  `doctor` now compares every file in the manifest, not two.
- On phones between 420 and 600px wide, the header's call and panic buttons
  were painted over the room code.
- Phone layout: the safety code no longer breaks across lines, the bar shrinks
  once everyone is verified, a phone on its side keeps the composer on one row
  so the conversation has room, and the attach and record buttons get the
  44px touch width the rest already had.
- Voice notes arrived as a generic file instead of a player: the recorder's
  type carries a codec parameter, which the old type check rejected.

## 0.3.0

### Security

- **Call setup no longer trusts a frame that arrives at the wrong moment.** A
  peer whose safety code you had confirmed could start your camera and speaker
  without you accepting — and again seconds after you declined. Media
  negotiation is now reachable from one state per side and no other.
- **A peer can no longer erase your side of a conversation.** Read receipts were
  honoured for any message, so a modified client could fabricate them for
  ordinary messages and wipe the sender's history while keeping its own copy.
  Receipts now only burn what was actually sent to burn.
- **Cooperative delete is limited to two people.** In a room, a member who was
  not the author could withdraw a message from the author's screen while
  everyone else kept it.
- **A renegotiated call must keep the certificate that was attested**, so media
  cannot move to a DTLS session nobody vouched for.
- **The integrity manifest now covers every module.** Its required-path list had
  six entries while the bundle grew to twenty-three, leaving `srp.js` — which
  turns a password into an SRP proof — and the whole post-quantum implementation
  unguarded against a trimmed manifest.
- **Browsers that cannot run the cryptography are refused** rather than handed a
  password box, with the missing primitive named.
- **Escape no longer wipes your session when you meant to close a dialog.**

### Fixed

- **Dead Drop did not work on Firefox at all.** A key-exchange message arriving
  before the data channel's open event was dropped, so no session could be
  established on Gecko. Found by running the client on a second engine for the
  first time.
- Secondary text sat below the WCAG AA contrast threshold.
- Eighteen messages were hardcoded English in a bilingual app, including
  "do not trust this connection".
- A call that failed mid-negotiation left "Connecting…" on screen for good.

### Added

- Opt-in saved contacts: a long-term identity key, presented only if you ask for
  it, so a peer you verified once is recognised later without comparing again.
  It costs unlinkability between sessions, which is why it is off by default.
- Accessible names, live regions and dialog semantics throughout; the app is
  usable without a mouse or sight.
- An introduction on the sign-in page saying what this is — and what it is not.
- Daily backups of account state, verified by restoring each archive.
- `deaddrop doctor`: configuration, the served bundle, hub liveness, whether the
  deploy matches the source, whether the edge delivers it unchanged, and backup
  freshness.
- `deaddrop version`, and this file.

### Verified

- The vendored post-quantum code is byte-for-byte upstream's, checked on every
  push, and its ML-KEM-768 reproduces NIST's published ACVP vectors — sizes and
  round trips only prove an implementation agrees with itself.
- The client runs on Chromium, Gecko and WebKit, with a Safari-to-Chrome session
  in CI.
- Parsers that read attacker-controlled bytes are fuzzed; the signalling hub is
  checked for leaks under two hundred concurrent sessions.

## 0.2.0 and earlier

Protocol v5: hybrid P-256 + ML-KEM-768 handshake with a commit/reveal
transcript, SRP-6a authentication with no password reaching the server, duress
credentials, invite-only registration, Tor onion access, and the embedded,
integrity-manifested browser bundle. Released before this file existed; the git
history is the record.
