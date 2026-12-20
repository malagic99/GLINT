# GLINT formats

**Status:** Part 1 (current formats) describes what the code writes and reads
today and is normative: any implementation, including the Swift port, MUST
read these byte for byte. Part 2 (container v3, photo v2) is a **draft** for
review; nothing writes it yet.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## Contents

- [0. Conventions and primitives](#0-conventions-and-primitives)
- **Part 1 — current formats**
  - [1. Passphrases](#1-passphrases)
  - [2. Security keys](#2-security-keys)
  - [3. Container v2 (`.glintbox`, format byte 2)](#3-container-v2)
  - [4. Payload envelope](#4-payload-envelope)
  - [5. Recovery shares](#5-recovery-shares)
  - [6. Photo v1](#6-photo-v1)
- **Part 2 — drafts**
  - [7. Container v3](#7-container-v3-draft)
  - [8. Photo v2](#8-photo-v2-draft)
  - [9. Open decisions](#9-open-decisions)
  - [10. Test vectors](#10-test-vectors)

---

## 0. Conventions and primitives

- All multi-byte integers are **big-endian** unless stated otherwise.
- `||` is concatenation. `[a:b]` is bytes a (inclusive) to b (exclusive).
- `u8`, `u16`, `u32`, `u64` are unsigned integers of that many bits.
- Strings are UTF-8 with no terminator. `"x"` means its UTF-8 bytes.

| Name | Definition |
| --- | --- |
| `SHA256(m)` | FIPS 180-4 |
| `HKDF(ikm, salt, info, L)` | RFC 5869, SHA-256, output L bytes |
| `scrypt(P, S, N, r, p, L)` | RFC 7914 |
| `PBKDF2(P, S, c, L)` | RFC 8018, HMAC-SHA256 (photo v1 only) |
| `AES-GCM(K, iv, aad, m)` | AES-256-GCM, 12-byte IV, 16-byte tag appended to the ciphertext |
| `ChaCha20(K, nonce, ctr, m)` | RFC 8439 §2.4 keystream XOR, 32-bit block counter starting at `ctr`. **No Poly1305**: in the cascade, integrity comes from AES-GCM. |
| `deflate-raw` | RFC 1951 with no zlib or gzip wrapper |
| GF(256) | Polynomial `x^8 + x^4 + x^3 + x^2 + 1` (0x11d), generator α = 2 |

`ChaCha20(K, n, 1, m)` equals the ciphertext part of ChaCha20-Poly1305
(RFC 8439 §2.8) for the same key and nonce, which lets implementations use a
library AEAD and discard the tag.

---

# Part 1 — current formats

## 1. Passphrases

**Normalisation.** Before key derivation a writer MUST convert the passphrase
to Unicode **NFC** and encode it as UTF-8. Each format records that it did so
(container flag `0x08`, photo flag `0x02`).

**Older files without the flag** were derived from the bytes as typed. A
reader MUST try, in this order and skipping duplicates:

1. the passphrase exactly as entered
2. its NFC form
3. its NFD form

The first form that authenticates wins. Each form costs one key derivation,
so plain ASCII passphrases (where all three are identical) cost nothing extra.

**Strength floors** are enforced by the writer's interface, not the format:
40 estimated bits for containers and 60 for photos. A reader MUST NOT reject a
file for having a weak passphrase.

## 2. Security keys

A security key contributes 32 bytes through **CTAP2 hmac-secret**, which
WebAuthn exposes as the **PRF extension**.

- **Relying party ID:** `"localhost"`, for every key slot written so far. A
  native client talking CTAP2 directly MUST use the same ID.
- **GLINT salt** for a slot with salt `S`: `prfInput = SHA256("glintbox/prf/v1" || S)`.
- **WebAuthn PRF transform.** The browser does not send `prfInput` to the key.
  It sends `SHA256("WebAuthn PRF" || 0x00 || prfInput)` (WebAuthn Level 3
  §10.1.4) as the hmac-secret salt. A native CTAP2 client MUST apply the same
  transform. The key's 32-byte response is the token secret `T`.
- **User verification.** hmac-secret returns **different** outputs with and
  without user verification (PIN). The container records which applies:
  - flag `0x04` set → the key MUST be used with user verification (PIN).
  - flag clear (older files) → written under WebAuthn `"preferred"`. A reader
    tries user verification if the key has a PIN, and on failure retries once
    without it (WebAuthn `"discouraged"`, or no PIN in CTAP2).
- **Credential ID.** Written in clear in the slot (§3.3) so the client knows
  which credential to ask for.

## 3. Container v2

The `.glintbox` format written today. Format byte `2`.

### 3.1 Layout

```
header:
  fixed fields (29 bytes)
  slot[0] meta || slot[0] wrapped key
  slot[1] meta || slot[1] wrapped key
  ...
body:
  chunk[0] || chunk[1] || ... || chunk[n-1]
```

**Fixed fields**

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 7 | magic | `"GLNTBOX"` (47 4c 4e 54 42 4f 58) |
| 7 | 1 | format | `2` |
| 8 | 1 | logN | scrypt cost: `N = 2^logN` |
| 9 | 1 | r | scrypt block size |
| 10 | 1 | p | scrypt parallelism |
| 11 | 1 | chunkLog | chunk size `2^chunkLog` |
| 12 | 1 | flags | see 3.2 |
| 13 | 7 | prefix | random, per file: nonce prefix |
| 20 | 8 | payloadLength | u64 (written as two u32 halves, high first) |
| 28 | 1 | slotCount | number of slots |

**Profiles.** `(logN, r, p, cascade)` MUST be one of the following; anything
else MUST be rejected before any key derivation. `chunkLog` MUST be 20.

| Profile | logN | r | p | cascade (flag `0x01`) | scrypt memory |
| --- | --- | --- | --- | --- | --- |
| fast | 14 | 8 | 1 | no | 16 MB |
| strong | 17 | 8 | 1 | yes | 128 MB |
| paranoid | 20 | 8 | 1 | yes | 1 GB |

### 3.2 Flags

| Bit | Name | Meaning |
| --- | --- | --- |
| `0x01` | CASCADE | ChaCha20 layer under AES-GCM (3.6) |
| `0x02` | TOKEN | the passphrase slot also needs a security key |
| `0x04` | TOKEN_UV | the key must be used with user verification (§2) |
| `0x08` | NFC | the passphrase was NFC-normalised (§1) |

Other bits are reserved and SHOULD be zero.

### 3.3 Slots

**Slot meta**

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | type: `1` passphrase (± key), `2` recovery |
| 1 | 16 | salt `S` |
| 17 | 12 | nonce |
| 29 | 2 | idLength (u16) |
| 31 | idLength | credential ID (empty if no key) |

It is followed by **wrapped key**: 48 bytes, `AES-GCM(slotKey, nonce, core, dataKey)`.

Writers produce exactly two slots: one passphrase slot (type 1), then one
recovery slot (type 2).

### 3.4 The core and authentication

```
core = fixed fields || slot[0] meta || slot[1] meta || ...   (wrapped keys excluded)
```

`core` is the AAD for **every** slot wrap and **every** chunk. Any edit to the
cost, flags, prefix, length or any slot meta therefore fails authentication.
A reader MUST rebuild `core` from the validated values. Since every field is
checked against a profile, the rebuilt bytes equal the file's.

### 3.5 Keys

```
dataKey      = 32 random bytes, per file
recoveryKey  = 32 random bytes, per file (split into shares, §5)

passphrase slot:
  stretched  = scrypt(NFC(passphrase), S, 2^logN, r, p, 32)
  ikm        = stretched || T        if TOKEN, else stretched
  slotKey    = HKDF(ikm, S, "glintbox/slot", 32)

recovery slot:
  slotKey    = HKDF(recoveryKey, S, "glintbox/recovery", 32)

aesKey       = HKDF(dataKey, empty, "glintbox/aes", 32)
chachaKey    = HKDF(dataKey, empty, "glintbox/chacha", 32)     (CASCADE only)
```

### 3.6 Chunks

The payload is cut into chunks of `2^chunkLog` bytes. The last chunk may be
shorter, and an empty payload has one empty chunk.

```
nonce(i)   = prefix (7) || u32(i) || u8(final ? 1 : 0)
staged     = CASCADE ? ChaCha20(chachaKey, nonce(i), 1, plain) : plain
chunk(i)   = AES-GCM(aesKey, nonce(i), core, staged)          (+16 bytes)
```

**Reading:**
- Every chunk except the last is exactly `2^chunkLog + 16` bytes. The last is
  the remainder.
- The final flag means truncation, reordering, dropping or appending chunks
  all fail authentication.
- The decrypted total MUST equal `payloadLength`.
- AES-GCM is checked **before** ChaCha20 is applied, so the ChaCha20 code
  never processes unauthenticated input.

**Streaming writers** MUST refuse to finish if the source delivered a
different number of bytes than `payloadLength`.

## 4. Payload envelope

The interface wraps what it seals. The container itself stores opaque bytes.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `0x47463101` (`"GF1"` + 0x01) |
| 4 | 2 | nameLength (u16) |
| 6 | nameLength | original filename, UTF-8 |
| 6 + nameLength | … | file contents |

A payload without the magic is treated as raw bytes named `recovered.bin`.
The filename exists only inside the encryption. Sealed files MUST NOT be named
after it.

## 5. Recovery shares

**Splitting.**
- Shamir over GF(256) (§0), separately for each byte of the 32-byte `recoveryKey`.
- Threshold 2, three shares, at x = 1, 2, 3.
- A share is `x (1 byte) || y (32 bytes)`.
- Combining uses Lagrange interpolation at x = 0. Duplicate x values MUST be rejected.

**Text form**

```
"GLINT1:" || base64url-no-padding( share (33) || tag (6) || crc (2) )
```

- `tag = SHA256(core)[0:6]`: identifies the file without revealing anything.
- `crc` = CRC-16/CCITT-FALSE over `share || tag`: polynomial 0x1021, initial
  value 0xFFFF, no reflection, no final XOR, stored big-endian.
- Whitespace anywhere MUST be ignored, and the `GLINT1:` prefix is optional on input.
- **Legacy:** a 33-byte body (no tag or CRC) is a share from before checksums.

## 6. Photo v1

Encrypted data in the mid-frequency DCT coefficients of an image's 8×8 blocks.

### 6.1 Encryption

```
compressed = deflate-raw(message)
key        = FLAG_SCRYPT ? scrypt(pass, salt, 2^17, 8, 1, 32)
                         : PBKDF2(pass, salt, 600000, 32)
cipher     = AES-GCM(key, iv, no AAD, compressed)
pass       = NFC(passphrase) if FLAG_NFC, else as typed (§1)
```

**Header** (40 bytes):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `"GLNT"` |
| 4 | 1 | version `1` |
| 5 | 1 | flags: `0x01` SCRYPT, `0x02` NFC |
| 6 | 4 | cipher length (u32) |
| 10 | 16 | salt |
| 26 | 12 | iv |
| 38 | 2 | reserved, zero |

The header is **not** authenticated, and its magic makes the presence of data
detectable without the passphrase. Photo v2 fixes both.

**Known issue:** a writer without `CompressionStream` stores the message
uncompressed, but a reader always inflates. New writers MUST compress.

### 6.2 Error correction

- Reed–Solomon over GF(256).
- The generator has roots α^0 … α^(parity−1), and parity is 64.
- Data is cut into pieces of at most 191 bytes. Each becomes
  `piece || parity(piece)`, with shortened codewords for the tail.
- The header is coded as its **own** codeword (104 bytes), followed by the
  cipher's codewords:
  `coded = RS(header) || RS(cipher)`

### 6.3 Embedding

- Luma is BT.601: `Y = 0.299R + 0.587G + 0.114B`. Chroma is kept, and pixels
  are rebuilt from the modified luma.
- **Grid:** `cols = floor(w/8)`, `rows = floor(h/8)`. Cells are numbered
  row-major from the top left.
- **Carriers:** each cell carries 2 bits, in the DCT basis functions (u,v) =
  (1,2) then (2,1):
  `pattern(x,y) = ¼·c(u)c(v)·cos((2x+1)uπ/16)·cos((2y+1)vπ/16)`, where c(0) = 1/√2 and c(k>0) = 1.
- **Bit order:** bit `k` goes in cell `floor(k/2)`, carrier `k mod 2`. Bytes
  are written most significant bit first.
- **Value:** a bit is the **sign** of the block's projection onto the
  carrier: positive means 1. A writer moves the coefficient to ±amplitude only
  if it doesn't already have the right sign with enough magnitude.
- **Spare capacity** after `coded` is filled with `bitIndex mod 2`, an
  alternating pattern (a detectable fingerprint).
- **Standalone codes** are a square, mid-grey image just large enough.
- Amplitude and the adaptive masking are writer choices. A reader reads only
  signs and needs neither.

---

# Part 2 — drafts

## 7. Container v3 (draft)

### 7.1 Goals

1. **Slots can change without re-encrypting.** Chunks are bound to the file,
   not to the slots, so slots can be added, removed or re-issued, and recovery
   shares re-issued.
2. **Nothing in the header identifies the security key.**
3. **Optional size padding.**
4. **Every header field is bounded.** Anything out of range is rejected
   before memory is allocated or any key is derived.
5. **Several slot types.** Each slot records its own cost and PIN rule.
6. **Normalisation is always on.** NFC is part of the format, not a flag.

### 7.2 Layout

```
fileHeader (64 bytes) || slotTable || body
```

**File header**

| Offset | Size | Field | Rule |
| --- | --- | --- | --- |
| 0 | 7 | magic `"GLNTBOX"` | |
| 7 | 1 | format `3` | |
| 8 | 1 | suite | `1` AES-GCM; `2` ChaCha20 then AES-GCM (cascade) |
| 9 | 1 | chunkLog | MUST be 20 |
| 10 | 1 | flags | `0x01` PADDED; others MUST be zero |
| 11 | 1 | slotCount | 1 to 8 |
| 12 | 2 | slotTableLength | u16, at most 4096 |
| 14 | 2 | reserved | zero |
| 16 | 16 | fileId | random, per file |
| 32 | 8 | bodyLength | u64: plaintext bytes in the body, including padding |
| 40 | 24 | reserved | zero |

`fileCore = fileHeader` (all 64 bytes).

**Body.** As in v2, except:
- `nonce(i) = fileId[0:7] || u32(i) || u8(final)`
- each chunk's AAD is **`fileCore` only**, so slots are not bound into chunks
- `aesKey = HKDF(dataKey, fileId, "glintbox/v3/aes", 32)`
- `chachaKey = HKDF(dataKey, fileId, "glintbox/v3/chacha", 32)`

**Plaintext of the body:**

```
u64 contentLength || envelope (§4) || zero padding
```

- If PADDED, `bodyLength` is rounded up with **Padmé** (Nikitin et al.,
  2019). It reveals at most O(log log n) bits of the length, with at most 12%
  overhead.
- A reader MUST check that `8 + contentLength <= bodyLength` and that every
  padding byte is zero.

### 7.3 Slot table

Each slot in turn:

| Size | Field | Rule |
| --- | --- | --- |
| 1 | type | `1` passphrase, `2` passphrase + security key, `3` passphrase + passkey, `4` recovery |
| 1 | slotFlags | `0x01` UV_REQUIRED; others zero |
| 1 | logN | 14, 17 or 20 (types 1–3); 0 (type 4) |
| 1 | r | 8 (types 1–3); 0 (type 4) |
| 1 | p | 1 (types 1–3); 0 (type 4) |
| 16 | salt `S` | |
| 12 | nonce | |
| 8 | credTag | types 2–3: see 7.5; zero otherwise |
| 1 | rpIdLength | 0 to 253; 0 for types 1 and 4 |
| rpIdLength | rpId | e.g. `"localhost"` |
| 48 | wrapped | `AES-GCM(slotKey, nonce, slotAAD, dataKey)` |

```
slotAAD = fileCore || (this slot's bytes, without `wrapped`)
```

A slot is bound to its own file (through `fileId`) but not to the other
slots. So it can be removed or replaced alone, but can't be moved into another
file. Adding a slot needs `dataKey`, which only someone able to open the file has.

**Slot keys**

```
types 1–3:  stretched = scrypt(NFC(passphrase), S, 2^logN, r, p, 32)
type 1:     slotKey = HKDF(stretched,      S, "glintbox/v3/slot/1", 32)
types 2, 3: slotKey = HKDF(stretched || T, S, "glintbox/v3/slot/" || type, 32)
type 4:     slotKey = HKDF(recoveryKey,    S, "glintbox/v3/slot/4", 32)
```

### 7.4 Bounds

A reader MUST reject the file **before** deriving any key or allocating more
than the header if any of these fail:
- magic or format don't match
- the suite is unknown
- chunkLog ≠ 20
- any reserved field or bit is non-zero
- slotCount is 0 or more than 8
- slotTableLength is more than 4096, or doesn't match the slots it holds
- any slot field is outside its rule in 7.3
- `bodyLength` is more than 2^48, or doesn't match the body's chunk count

### 7.5 Security keys without a credential ID in the file

v2 stores the credential ID in clear, so every file sealed with a key names
that key.

**Rejected alternative: encrypting the ID under a passphrase-derived key.**
Anyone who learns the credential ID (from an old v2 file, which shows it in
clear, or from the key itself) could then test passphrase guesses offline,
with no key needed. Each guess still costs one scrypt. But without that, a
passphrase + key slot gives an attacker no way to check a guess at all.

**Design:**

- **Discoverable credentials.** Enrolment creates a discoverable (resident)
  credential, and the file stores **no ID**. To open, the client asks with an
  empty allow-list, and the key returns the GLINT credential it holds.
- **One PRF input for every key slot in a file:**
  `prfInput = SHA256("glintbox/v3/prf" || fileId)`, transformed as in §2. One
  touch then gives `T` for whichever enrolled key is used.
- **credTag picks the slot:** `credTag = HMAC-SHA256(T, "glintbox/v3/credtag" || fileId)[0:8]`.
  After the touch, the client computes it from `T` and selects the matching
  slot, with no trial decryption.
  - A tag computed from `T` only shows that a given key fits this file. It
    can't help test passphrases.
  - It can't link files together, since `fileId` differs per file.
- **Several GLINT credentials on one key** (CTAP2 returns several
  assertions): the client tries each one's `T` against the credTags.
- **UV_REQUIRED** MUST be set on every type 2 and 3 slot.

### 7.6 Recovery re-issue

- Replace the type 4 slot with a fresh `recoveryKey`, salt and nonce, and
  issue new shares. Old shares stop working.
- **Share tag in v3:** `tag = SHA256("glintbox/v3/share" || fileId || S_recovery)[0:6]`.
  Re-issued shares therefore carry a new tag, and the share checker can say
  "this share is from an earlier issue".

### 7.7 Compatibility

- A v3 reader MUST also read v2 and v1-format shares.
- Re-sealing a v2 file as v3 creates a new `dataKey` and new shares, and the
  interface MUST say that old shares will no longer open it.

## 8. Photo v2 (draft)

### 8.1 Goals

1. **Without the passphrase, a GLINT photo can't be told apart from one with
   noise added.** That means:
   - no magic, version, flags or length in readable form
   - no publicly checkable redundancy
   - **one error message** for every failure
2. **Content is authenticated,** including every structural field.
3. **Low density on request:** a small message changes few blocks, chosen by key.
4. **Passphrases MUST come from the generator** (90 bits). Section 8.6 shows
   why this is a requirement of the design, not just advice.

### 8.2 Why the error correction must be keyed too

Reed–Solomon parity follows fixed public maths. Anyone could pull the bits
out of a photo and check whether they form valid codewords, which confirms
GLINT data without the passphrase. So every bit must be **scrambled and
placed by a key** before anything is readable, including the salt. That key
can't depend on a per-photo salt the reader hasn't read yet.

### 8.3 Keys

```
locator   = scrypt(NFC(passphrase), "GLINT photo v2 locator", 2^17, 8, 1, 32)
permKey   = HKDF(locator, empty, "glint/photo/v2/positions", 32)
whiteKey  = HKDF(locator, empty, "glint/photo/v2/whitening", 32)

contentKey = scrypt(NFC(passphrase), salt, 2^17, 8, 1, 32)    (per-photo salt)
```

Opening costs two scrypts, about a second.

**Fixed-salt locator, by design.** An attacker can precompute `locator` for
candidate passphrases once and test every GLINT photo they find. With a
90-bit generated passphrase that is out of reach; with a weak one it is not.
That is why §8.1 item 4 is a requirement. `contentKey` uses a per-photo salt,
so recovering the *content* still costs a separate scrypt per photo.

### 8.4 Layout

1. **Capacity.** `capacity = 2·floor(w/8)·floor(h/8)` bits. The grid, carriers
   and sign rule are unchanged from §6.3.
2. **Order.** Bit positions are permuted with a Fisher–Yates shuffle driven by
   `ChaCha20(permKey, 0¹², 0, ·)`: 4-byte big-endian words, rejection
   sampling for exact uniformity.
3. **Size buckets.** The writer picks the smallest bucket that fits:
   1/16, 1/8, 1/4, 1/2 or all of the capacity. Only that many positions are
   written, the first ones in permuted order. The rest of the photo is
   untouched.
4. **Stored bytes** `B`, sized for the bucket:

   ```
   B = salt (16) || iv (12) || AES-GCM(contentKey, iv, aad, P)
   P = u8 version(2) || u8 flags || u32 messageLength || deflate-raw(message) || random padding
   aad = "GLINT photo v2" || u32 width || u32 height || u8 bucket
   ```

   `P` is padded with random bytes so that `RS(B)` exactly fills the bucket.
   Binding the size and bucket into the AAD means a cropped or resized photo
   fails authentication instead of half-decoding.
5. **Coded and scrambled.**
   `coded = RS(B)` (parity 64, as in §6.2), then
   `scrambled = coded XOR ChaCha20(whiteKey, 0¹², 0, ·)`.
6. **Embedded** at the bucket's positions.

### 8.5 Reading

1. Derive `locator`, the permutation and the whitening keystream.
2. For each bucket size, smallest first:
   1. read, unscramble and RS-decode the first codeword
   2. take `salt` and `iv` from it
   3. derive `contentKey` once (the salt sits at the same place for every
      bucket, so this happens only once)
   4. decode the bucket's codewords and AES-GCM-open
3. Every failure (RS, AES-GCM, a bucket that doesn't fit, a bad version)
   gives one message: **"No readable data with this passphrase."**
4. **Version 1 fallback:** if nothing opens as v2, try photo v1 (§6). Old
   photos can't be made undetectable, but they still open. The interface
   SHOULD offer to re-hide them.

### 8.6 What this does and doesn't buy

- **Content:** with a generated passphrase, it can't be cracked.
- **Detection by reading the format:** none. Without the passphrase the bits
  are uniformly random, and their positions unknown.
- **Detection by statistics:** still possible. The embedding changes
  coefficients however the bits are arranged, so an analyst with
  steganalysis tools may tell a modified photo from an untouched one,
  especially at high density. Low-density buckets reduce that. Measured
  detection rates (§10) MUST be published before claiming more.
- **Never use a photo whose original exists elsewhere:** comparing the two
  reveals the change regardless of format.

## 9. Open decisions

1. **Relying party for new key slots:**
   - `localhost` keeps today's keys and the browser version working
   - a domain you own (needed for passkeys through Apple's AuthenticationServices)
     means the browser version can only use new key slots if it's served from that domain

   v3 records the rpId per slot, so the format supports both.
2. **Passkeys (type 3).** They need the domain above, and iOS/macOS 18.4 or
   later for the PRF extension. A synced passkey is weaker than a hardware
   key; the interface should show the protection level.
3. **Padding by default:** PADDED on or off for new containers?
4. **Photo buckets:** are the five sizes in 8.4 right, and should the
   writer's default be "smallest that fits" or a fixed small bucket?
5. **Browser version:** does it write v3 and photo v2, or freeze at v2/v1 as a
   reader only?
6. **Re-sealing v2 to v3:** offered in the native app only, or in both?

## 10. Test vectors

To be generated into `test/vectors/` before any implementation is called done:

- one container v2 file per profile, with and without a security key
  (simulated `T`), including the pre-normalisation files already in `test/`
- shares (v1 text form and legacy bare form) for each
- photo v1 with PBKDF2 and with scrypt, NFC and not
- for each draft once accepted: fixed-randomness vectors with every
  intermediate value (stretched, slot keys, nonces, `credTag`, permutation
  prefix, whitening prefix) so a second implementation can find exactly where
  it diverges
- **cross-implementation:** every file the browser writes opens in Swift, and
  every file Swift writes opens in the browser, with non-ASCII passphrases
- **photo v2 detection benchmark:** 20–30 unedited camera photos, reporting
  PSNR, the worst change in flat areas, the JPEG quality it survives, and the
  detection rate of an off-the-shelf steganalysis tool, at each bucket size
