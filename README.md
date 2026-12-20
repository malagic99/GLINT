# GLINT

Encrypted personal storage that needs a passphrase **and** a hardware key to
open, splits its recovery key so no single loss is fatal, and depends on no
libraries at all.

Built for the small number of things that would genuinely hurt to lose or to
leak.

## Properties

- **Two factors that both matter.** The security key's secret is mixed into
  the key derivation, so without the key the encryption key does not exist.
  This is not a presence check an attacker skips by not running our code —
  the dry run proves it by showing the correct passphrase alone is refused.
- **Memory-hard derivation.** scrypt at up to N=2²⁰ costs ~1 GB per guess,
  which is what removes the GPU and ASIC advantage against your passphrase.
- **2-of-3 recovery.** The recovery key is Shamir-split; any two shares open
  the file with no passphrase and no hardware key. One share reveals nothing,
  and that is information-theoretic — no amount of compute changes it.
- **Cipher cascade.** ChaCha20 then AES-256-GCM under independent subkeys, so
  a break in one primitive is not a break of the file.
- **Streams to disk.** Files are encrypted a chunk at a time and written
  straight out, so memory stays flat regardless of size — 512 MB streams with
  16 MB of memory growth. The STREAM construction means truncation,
  reordering and chunk removal all fail authentication.
- **Strong passphrases by default.** A built-in generator produces 90-bit
  passphrases with provable entropy, and anything under 40 bits is refused
  outright (60 in image mode, which has no second factor). Passphrases are
  normalised to Unicode NFC first, so "č" typed as one character or as "c"
  plus an accent mark opens the same file on any device; files sealed before
  that still open with either form.
- **Checkable recovery shares.** Each share carries a checksum and a tag
  identifying its file, so a typo is caught immediately rather than at the
  moment you need it.
- **Post-quantum at rest.** Everything stored in a file is symmetric: scrypt,
  HKDF, AES-256-GCM, ChaCha20, and the security key's PRF (HMAC-SHA256, not
  ECDSA). Nothing a quantum computer breaks protects a file on disk. One
  exception in transit: the key's secret travels between key and computer
  encrypted under an ECDH (P-256) exchange, on USB and NFC alike — the FIDO2
  standard requires it. Someone recording that traffic today and holding a
  quantum computer later could recover the key's contribution, though still
  not the passphrase's.
- **No dependencies.** Every primitive is here or in WebCrypto.

## Using it

**Double-click `GLINT.command`.** It serves the folder on localhost and opens
your browser. Close the window to stop it.

macOS strips the executable bit from files downloaded or uploaded through a
browser, so once — and only once — run:

```bash
chmod +x GLINT.command
```

After that it is a double-click forever.

### Then stop needing even that

With GLINT open in Chrome or Edge, choose **Install GLINT** from the address
bar or the ⋮ menu. It becomes an application in your Dock, and — because
everything is cached by a service worker — **it opens and works with the
launcher stopped and the network unplugged**. Verified: with the local server
killed, the app still loads and encrypts.

Two things to know about that:

- The install is pinned to `http://localhost:8710`, so keep using the
  launcher's default port. If 8710 is busy it moves up, and the installed app
  will need the launcher running again.
- To pick up an update, run the launcher once with the new files in place, so
  the service worker can refresh its cache. This works because the cache's
  name is a hash of the app's files: any change to them changes `sw.js`,
  which is what tells the browser to update. After editing any cached file,
  run `node test/offline.js --write` — CI fails if you forget.

### Or as a standalone Mac app

```bash
./build-mac-app.sh
```

builds `dist/GLINT.app` (about 5 MB) with Xcode's command line tools.
It runs on the macOS major version Homebrew built libfido2 for — usually
your own — which the script reads from the libraries and writes into the
app; supporting older Macs means building the libraries from source with
`MACOSX_DEPLOYMENT_TARGET` set. It
needs no browser, no server and no network: the pages are served from inside
the app through a private `glint://` address, which WebKit treats as secure.
Files it saves are marked as downloaded, so macOS checks them before they
run. Drag it to Applications. It is ad-hoc signed, so on another Mac the first
launch needs right-click → Open.

**Security keys work in the app too.** Its web view cannot reach a key
(macOS keeps that for apps Apple grants a browser entitlement), so the app
talks to the key directly over USB with Yubico's
[libfido2](https://github.com/Yubico/libfido2), which `build-mac-app.sh`
links in (`brew install libfido2` first). It returns exactly what the
browser would — same relying party (`localhost`), same WebAuthn PRF salt
transform, same PIN rule — so a key enrolled in either place works in both,
and files sealed in the browser open in the app. The PIN is asked for in a
native dialog. With several keys plugged in, the app silently asks each one
whether it holds the file's credential and uses that one.

Downloads go straight to `~/Downloads`.

### Why a server at all

Opening `index.html` directly gives the page no secure context, and browsers
switch off WebCrypto and security keys entirely. A local server is the
smallest thing that makes them available.

### One origin, forever

Your security key needs a **PIN**, and GLINT asks for it every time. A
key's secret differs depending on whether its PIN was checked, so leaving
that to chance (as files made before this did) meant that setting a PIN
later — some websites insist — locked the key out of earlier files. New
files record that the PIN is required. Older files still open: if the first
touch does not fit, GLINT asks once more without the PIN check, which
returns the key's original secret.

A security key's credential belongs to the origin it was enrolled on.
`localhost` and a hosted address are different origins, so a key enrolled on
one is invisible to the other, and files sealed with it cannot be opened
there. Recovery shares still work, but the key will not. Pick one address and
stay on it — the launcher always uses `localhost` for exactly this reason,
and never `127.0.0.1`, which counts as different again.

- **http://localhost:8710/** — lock and unlock files
- **http://localhost:8710/selftest.html** — the dry run described below
- **http://localhost:8710/conceal.html** — hide data in a photograph

The interface has four tabs. **Lock** encrypts a file or a typed message and
downloads a `.glintbox`, then shows the three recovery shares as text and as
QR codes (printable). **Unlock** takes a `.glintbox` and opens it with either
your passphrase and key, or any two recovery shares. **Image** hides an encrypted message
in a picture — either as a standalone code or inside a photo you supply.
**Speed** measures key derivation and cipher throughput on your own machine.

The original filename travels inside the encrypted payload, and sealed files
are named only by when they were made (`glint-20261219-143002.glintbox`), so
the name is not visible on the sealed file. In Chrome and Edge, which save
straight to disk, unlocking is two clicks: **Unlock** does the key work and
reads the hidden name, then **Save** offers it. One click cannot do both,
because the browser's permission to open a save dialog lapses within seconds
and key derivation takes longer.

## Try it before you trust it

```bash
python3 -m http.server 8000   # then http://localhost:8000/selftest.html
```

It enrols your key, seals a throwaway payload, and then opens it three ways:
passphrase + key, and each pair of recovery shares. It also checks the
failures: passphrase alone must be refused, and one share must open nothing.

**Run this before storing anything real.** An untested recovery path is
indistinguishable from no recovery path.

## Layers

```
passphrase ─→ scrypt (memory-hard)        kills GPU/ASIC guessing
                  │
security key ─→ PRF(salt) ─→ 32 bytes     key needs the physical token
                  │
            HKDF(both) = K_master         neither factor alone suffices
                  │
            wraps random K_data           re-key without re-encrypting
                  │
      ChaCha20 → AES-256-GCM              cascade under separate subkeys
                  │
            header as AAD                 blocks downgrade attacks
                  │
            Reed-Solomon (image mode)     bit rot ≠ data loss
```

Two details worth knowing:

**Cascade order is deliberate.** AES-GCM seals last, so on the way back
WebCrypto's hardware AES verifies the tag *before* any hand-written
JavaScript touches the bytes. The JS layer never processes unauthenticated
input.

**The header is authenticated.** Every byte of it: cost parameters, chunk
size, flags, nonce prefix and length are fed as AAD to both the key wrapping
and every chunk, and a file whose header does not match a known profile is
refused before any key work. (Until an outside review caught it, the
chunk-size byte was the exception: altering it failed later than it should,
and one value overflowed the streaming reader.) Without this,
an attacker rewrites `N=2²⁰` to `N=2` and your own tool opens the file with a
trivially crackable key.

## Files

| File | Purpose |
| --- | --- |
| `container.js` | The `.glintbox` format: key slots, streaming cascade |
| `crypto.js` | scrypt and ChaCha20-Poly1305 (what WebCrypto lacks) |
| `scrypt-worker.js` | Runs scrypt off the main thread, so the page stays responsive |
| `shamir.js` | Secret sharing over GF(256), plus share encoding |
| `passphrase.js` | Passphrase generation and strength estimation |
| `webauthn.js` | Hardware key material via the PRF extension |
| `glint.js` | Image transport: data in DCT blocks, Reed-Solomon protected |
| `selftest.html`, `selftest.js`, `selftest.css` | End-to-end dry run against a real key |
| `conceal.html`, `conceal.js`, `conceal.css` | Hide encrypted data inside a photograph |
| `index.html`, `app.js`, `app.css`, `sw-register.js` | The interface |
| `qrcode.js` | QR encoder, for printing recovery shares |
| `GLINT.command` | Double-click launcher for macOS |
| `mac/`, `build-mac-app.sh` | Standalone macOS app; `mac/SecurityKey.swift` talks to keys via libfido2 |
| `sw.js`, `manifest.webmanifest`, `icon.svg` | Offline app install |

## Testing

```bash
node test/vectors.js     # RFC 7914 + RFC 8439 test vectors
node test/shamir.js      # secret sharing
node test/container.js   # round-trip, tamper, recovery
node test/bench.js       # throughput on your hardware
```

```bash
node test/image.js       # image codec round-trip
node test/shares.js      # share checksums and file tags
node test/passphrase.js  # generator entropy and distribution
node test/stream.js      # streaming, format compatibility, memory
node test/coverage.js    # every suite is actually wired into CI
node test/offline.js     # the offline cache version matches the files
```

That last one exists because of a real failure: for two commits the workflow
ran four suites while seven were present, so CI was green while enforcing
2147 of 2188 checks. A missing test cannot fail, which makes it invisible in
a pass/fail signal. The guard turns an unwired suite into a build failure,
and it runs first.

The interface itself is driven end to end in a real browser with a virtual
authenticator: enrol, lock a file, unlock it with passphrase and key, unlock
it again with two recovery shares alone, and confirm a wrong passphrase is
refused — checking each time that the recovered bytes are identical to the
original.

Image mode is exercised in the browser too: a code is made, round-tripped
through canvas JPEG encoding at quality 90/70/50/30, and decoded back — plus
the same for a payload hidden in a carrier photo at quality 80.

Current status: **2234 checks passing** — 10 official RFC vectors, 2111
Shamir checks, 43 container tests, 14 image tests, 9 share tests, 28
passphrase tests, 18 streaming tests, 1 offline-cache check. The PRF path is verified
against a Chrome virtual authenticator with `hasPrf` and confirmed on real
hardware (YubiKey 5), covering enrolment, determinism, salt separation,
seal, open, and both refusal cases.

Four bugs found this way, none of which a round-trip test would have caught,
because in each case the code agreed with itself:

- **Poly1305 with 26-bit limbs** overflows JavaScript's 53-bit floats and
  produces plausible but wrong tags. Only the RFC vectors caught it.
- **The header binding was documented but not implemented.** The downgrade
  test passed only because the edited profile was not on a whitelist.
- **The image encoder and decoder disagreed on framing.** The encoder wrote
  one continuous Reed-Solomon stream; the decoder read the header as a
  standalone codeword. Nothing decoded until the header got its own codeword.
- **Correction counts only reported the body.** Damage to the header was
  repaired silently, so a badly degraded image looked like a clean read.

A note on the hardware run: real YubiKey credential ids are 48 bytes, while
the virtual authenticator issued 32. The slot field is length-prefixed, so
this passed unnoticed — a hard-coded 32 would have worked perfectly in
emulation and corrupted every real file.

## Image transport, measured

`glint.js` hides the payload in mid-frequency DCT coefficients on JPEG's own
8×8 block grid, so quantisation blurs the signal instead of erasing it.
Measured with a real JPEG codec at 224×224 (parity 64, so 32 correctable
bytes per codeword):

| Channel | Result |
| --- | --- |
| JPEG quality 90 → 20 | recovered, **zero** corrections needed |
| Saved twice (q85 then q75) | recovered, zero corrections |
| Downscaled 50% and back | recovered, zero corrections |
| Top 18% blacked out | recovered, 30 corrections |
| 0.5% of pixels blown white | recovered, 37 corrections |
| JPEG quality 15 | lost |
| Top 36% blacked out | lost |
| 2% of pixels blown white | lost |
| Shifted by 3px | lost — the block grid must line up |

### Hiding data in a photograph

`conceal.html` is the focused tool for this: drop a photo, hide an encrypted
message or file inside it, and see exactly what changed before you save.

Masking applies **only when there is a carrier**. A standalone code is a
uniform field, so every block reads as flat and masking would quietly halve
the amplitude — protecting an eye that has nothing to look at. Measured: it
moved the standalone JPEG limit from q20 to q40 and lost the scattered-noise
case entirely, so it is now off by default without a carrier photo.

Two things keep it clean. **Perceptual masking** sets the amplitude per block
from how busy that block is — quiet in flat sky where the eye would notice,
louder in texture that hides it. And because the decoder only reads the *sign*
of each coefficient, any block that already has the right sign with enough
magnitude is **left completely untouched**, which is roughly half of them.

Measured on a 1024×768 image with a large flat sky, at the balanced setting:

| | Fixed amplitude | Masked + leave-alone |
| --- | --- | --- |
| Flat areas | mean 2.6, worst 8 | **mean 1.3, worst 5** |
| Textured areas | mean 4.2 | mean 4.8 (more signal where it hides) |
| PSNR | 35.5 dB | **39.2 dB** |
| Survives | JPEG q50 | **JPEG q40** |

Cleaner and more robust at once — the masking moves signal out of the places
that betray it and into places that both hide it better and compress better.

One honest limit: the worst single change in a nominally flat block was 16 of
255 on a dithered gradient. Flipping a coefficient that already leans the wrong
way means crossing zero, which costs its full magnitude plus the amplitude.
That is a property of sign-based encoding, not something tuning fixes. The
"Subtle" setting lowers it at the cost of needing a higher-quality save.

Capacity scales with the picture: about 2.2 KB in a 1024×768 image, about
35 KB in a 4000×3000 phone photo.

### The passphrase is the only factor here

Image mode has no security key slot and no recovery shares. That makes the
passphrase the whole of the defence, so it carries a higher floor than the
container — 60 bits, against the container's 40 — and both pages offer the
generator, which gives 90.

It also now derives with **scrypt** rather than PBKDF2. PBKDF2 is not
memory-hard, so a GPU farm is on the order of a hundred times more effective
per pound against it. Concretely, against 600k-iteration PBKDF2 a rented
thousand-GPU cluster manages roughly 10⁷ guesses a second — which cracks a
40-bit passphrase in about **31 hours**, and a 90-bit generated one never.
Images written before this change record PBKDF2 in their header flag and
still open; new ones are scrypt.

**This is concealment, not undetectability.** The payload is encrypted with
AES-256-GCM regardless, so the content is safe either way — but someone who
suspects a payload and runs statistics over the DCT coefficients will see the
modulation. It hides from a person looking at a photo, not from an analyst
looking for a payload.

Two things worth knowing. **Contiguous damage is survivable; sprinkled damage
is worse than it looks** — a blown pixel perturbs its whole block, so noise
scattered at 2% touches nearly every codeword at once, which no amount of
interleaving fixes. And **the grid must be aligned**: a crop that is not a
multiple of 8 pixels destroys the payload, so this rides through
recompression but not through arbitrary cropping.

## Speed

Measured with `test/bench.js`; the KDF is a fixed cost per file, the ciphers
scale with size.

| Profile | scrypt | Memory | Cascade |
| --- | --- | --- | --- |
| `fast` | N=2¹⁴ | 16 MB | no |
| `strong` | N=2¹⁷ | 128 MB | yes |
| `paranoid` | N=2²⁰ | 1 GB | yes |

For small files the derivation dominates — a one-second unlock is the point,
not a defect. For large archives the cascade dominates: ChaCha20 runs around
275 MB/s here against hardware AES-GCM's 500+ MB/s.

## Passphrases

Every other layer defends a secret a human chose, so the generator matters
more than the cascade does. It builds words from syllables rather than a
dictionary — 16 consonants x 4 vowels = exactly 64 syllables = 6 bits each,
three syllables per word, five words = **90 bits**. Sampling is unbiased
because 64 divides 256 evenly.

A wordlist would be more memorable, but its entropy claim depends on the list
being exactly what it says it is. This claim is provable from the code, and
the tests check it: all 64 syllables appear, the distribution passes a
chi-square test, and 5000 generated passphrases produce no collisions.

The strength meter for typed passphrases is deliberately pessimistic and is
**an estimate, not a promise** — real attackers use dictionaries and leaked
corpora that no client-side function models well. Treat it as a floor.

## Recovery shares

Shares look like `GLINT1:` followed by 55 characters, and carry:

- a **CRC** over the bytes — every single-character typo is caught, verified
  across every position in the encoded string
- a **6-byte file tag** — identifies which file the share belongs to

The Unlock tab has a *Check a single share* tool that validates both. What it
cannot do is confirm a share is cryptographically valid: one share carries no
information about the secret, which is precisely the property that makes
splitting worthwhile. Only assembling two proves that.

Shares issued before checksums existed still decode, and are flagged as
uncheckable.

## Memory and large files

Where the browser can write a file directly (Chrome and Edge, via the File
System Access API), encryption streams: one chunk is held at a time and the
ciphertext goes to disk as it is produced. Measured by watching resident
memory while sealing 512 MB — **peak growth 16 MB**. You are asked where to
save before it starts.

In browsers without that API (Firefox, Safari), the parts are collected into
a Blob, which the browser can page to disk. Better than one contiguous
array, but still memory-hungry; the interface says so above 200 MB.

Both paths produce the same format: a streamed file opens with the buffered
reader and vice versa, which the tests check explicitly.

**Earlier versions of this README claimed "any file size, bounded only by
disk".** That described the format rather than the implementation, and was
untrue until streaming landed. The buffered path — still used by the
fallback — peaks at roughly four times the file size.

## What this does not protect against

Stated plainly, because the layers above can create false confidence:

- **The browser is the weakest link.** Every guarantee assumes the code
  running is the code in this repo. XSS, a malicious extension, or a tampered
  page defeats all of it. Each page carries a strict Content-Security-Policy —
  only GLINT's own files may run, and the page may not send anything
  anywhere — which narrows this, but an extension is not bound by it. For genuinely irreplaceable material, use this
  alongside something with a smaller trusted base (age, VeraCrypt), not
  instead of it.
- **JavaScript cannot promise constant time.** The scrypt and ChaCha here are
  timing-observable in principle. AES-256-GCM from WebCrypto — hardware-backed
  and constant-time — is therefore always in the chain, so this code only ever
  adds protection.
- **Losing enough factors is final.** Passphrase plus key, or two shares.
  Below that the data is gone, and nobody can recover it. That is the intended
  behaviour.
- **Any local web server can ask your security key.** A key ties a credential
  to the host name `localhost`, not to a port, so a page served on any
  localhost port — a dev server, a hostile local tool — can ask your key for
  a file's secret: the credential ID and salt are in the file's header. It
  still needs your touch and your PIN, so it is phishing, not silent theft:
  only touch your key when you started the action in GLINT.
- **A security key's secret is classical in transit.** Files at rest are
  post-quantum, but the key's secret crosses USB or NFC under an ECDH
  exchange (see Properties). A recording of that traffic plus a future
  quantum computer would expose the key's half of a file's key.
- **The size of the file is visible.** The payload length is stored in the
  header, unencrypted (it is authenticated, so it cannot be altered). A
  sealed file reveals roughly how big its contents are.
- **Not formally audited.** Standard primitives, verified against their
  published vectors, assembled carefully, and reviewed once from outside —
  but one author and no formal audit.

## Storing the shares

Put the three shares in three different failure domains. If two of them can
be destroyed by one fire, one theft, or one clear-out, the threshold is
decorative: keep them apart, and keep at least one away from the machine
holding the encrypted files.

## Licence

MIT — see [LICENSE](LICENSE).
