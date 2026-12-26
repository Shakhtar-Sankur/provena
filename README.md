# Provena

Photos that carry proof they have not been changed.

Provena signs a photo on the phone at the moment it is taken. Anyone can then check, with one tap and no
account, that the photo is byte-for-byte what the device signed, at the time and area it states. Edited,
cropped or AI-generated images cannot carry a valid proof.

- **Camera:** `index.html`, take a photo and save it with its proof
- **Check a photo:** `check.html`, runs entirely in the browser; nothing is uploaded

## Status: Phase 1 (December 2026)

| part | status |
|---|---|
| Signing and checking core (`src/provena.js`), same code in browsers and Node | done |
| Device key: ECDSA P-256, private half non-extractable, kept on the device | done |
| Camera web app and check page | done, tested end to end in Chromium |
| Tests (`test/`) | 44 of 44 pass: 17 photo-proof attacks, 6 time-stamp tests, 12 attestation tests, 9 C2PA tests |
| Level 2: RFC 3161 time-stamp from an independent authority (DigiCert), requested by the Android app, checked anywhere offline (`src/timestamp.js`) | done; tested on real DigiCert tokens and live in CI |
| Android app (`android/`): CameraX capture, key in Android Keystore (StrongBox where available), attestation chain in each proof | done; built and tested in CI on an Android 14 emulator |
| Level 3: Android key attestation checked against Google's attestation roots (`src/attestation.js`): hardware security level, key origin, app package, verified boot and lock state, and that the attested key signed the photo | done; tested on real phone chains and synthetic chains |
| iPhone app (Apple App Attest) | later |
| Content Credentials (C2PA): every photo from the web app carries a C2PA manifest with the proof inside, signed by the same device key (`src/c2pa.js`); the check page accepts the photo alone | done; validated by the official C2PA library (c2pa-python, Content Authenticity Initiative) in CI and in a browser end-to-end test |
| C2PA from the Android app, and accepting C2PA photos from phones that already sign | next |
| Feed, accounts, business checking service | later |

## Trust levels

What a proof shows depends on how the photo was signed. Provena says which level every photo has and never
claims more.

| level | what it proves | how |
|---|---|---|
| 1. Signed on a device (this phase) | the photo is unchanged since this device key signed it, with the time and area the device stated | device key in the browser |
| 2. Time-stamped | the proof existed no later than an independent authority's time, within 10 minutes of the stated capture time | RFC 3161 token from DigiCert over the proof's signature, chained to DigiCert Trusted Root G4 |
| 3. Real hardware | the photo key was generated inside the phone's secure hardware (TEE or StrongBox) by the Provena app, on a phone with verified boot and a locked bootloader | Android key attestation chained to Google's attestation root |

At level 1 a determined person could sign a picture of a screen, or feed a fake camera stream, and
could set the device clock. Level 2 closes the clock gap. Level 3 shows the key lives in genuine
hardware inside the genuine app on an unmodified phone, which makes a fake camera stream far harder;
it still cannot stop someone photographing a screen with a real phone.

How the checks are pinned (`src/trust.js`): trust anchors are the SHA-256 of each root's public key, not a
certificate, so re-issued roots keep working. Google's post-quantum attestation root (ML-DSA, 2026) cannot be
verified with browser cryptography yet. Until a release signing key exists, the app's signing digest is shown
but not enforced; the package name is enforced. The attestation challenge is not yet issued by a server, so
it does not prove freshness on its own; the Level 2 time-stamp provides the time. A valid proof never shows that the scene
itself is true: a real photo of a staged scene is still a real photo.

## Content Credentials (C2PA)

Photos saved by the web app carry a [C2PA](https://c2pa.org/) manifest, the industry standard used by
Adobe, Google, Microsoft, Sony, the BBC and others, so any C2PA reader can open them. The manifest is written by
Provena's own code (`src/c2pa.js`, no library) and holds:

- `c2pa.actions.v2`: the photo was created by digital capture, with the capture time;
- `c2pa.hash.data`: SHA-256 of the image (the manifest's own segment excluded);
- `io.github.shakhtarsankur.provena.proof`: the full Provena proof.

The claim is signed with COSE_Sign1 (ES256) by the same device key that signed the Provena proof. Removing the
manifest segment gives back exactly the bytes the proof covers, so the check page needs only the photo.

The official C2PA library reports Provena photos as **valid**: claim signature validated, image hash and every
assertion hash matching. It also reports the signer as **untrusted**, and that is correct: C2PA needs an X.509
certificate, which the browser makes for the device key itself (issued by a one-time key that is discarded at
once). Only a certificate authority on the C2PA trust list can make a signer "trusted"; Provena's own levels
(time-stamp, hardware attestation) are what carry the trust here.

Checked in CI: `node tools/c2pa-sample.mjs in.jpg out.jpg` writes a sealed photo and `python3 tools/c2pa_check.py
out.jpg` validates it with c2pa-python. The tests also catch a changed image byte, an edited embedded proof, a
manifest moved onto another photo, a manifest signed by another key, and an edited signed claim.

## Android

`android/` is a native app built with Gradle. Every push runs `.github/workflows/ci.yml`:

1. JVM unit tests, including a proof signed in Kotlin that the JavaScript checker must accept, and a tampered copy it must reject.
2. A debug APK, kept as a download on the run (`provena-debug-apk`).
3. A test on an Android 14 emulator that signs with a real Android Keystore key; the proof (with its 3-certificate
   attestation chain) is pulled off the emulator and must pass the same JavaScript checker.

Proofs from the Android app use the same `provena/0.1` format, so the web check page verifies them. The attestation
chain rides along as an extra `attestation` field and the time-stamp as `timestamp`. The emulator's attestation
chain is not rooted at Google, so CI requires level 2 there; level 3 needs a real phone.

## Proof format (`provena/0.1`)

A JSON file saved next to the photo (`photo.jpg.proof.json`):

```json
{
  "format": "provena/0.1",
  "image_sha256": "<SHA-256 of the exact image bytes, base64url>",
  "captured_at": "2026-12-26T10:00:00.000Z",
  "place": { "lat": 22.57, "lon": 88.36 },
  "key_id": "<SHA-256 of the canonical public key, base64url>",
  "public_key": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." },
  "signature": "<ECDSA P-256 / SHA-256 over the canonical JSON of the fields above, base64url>"
}
```

- Canonical JSON: keys sorted, no whitespace, so the signed bytes never depend on field order.
- `place` is optional and rounded to 0.01 degree (about 1 km), so a proof never reveals an exact address.
- Fields not listed above are not signed, are ignored by the check, and are never shown as verified.

## Attacks the tests catch

One changed byte in the image · a cropped image · a back-dated time · a moved or added place · a proof
copied onto another image · an attacker's signature presented under someone else's key · a swapped public
key · a damaged or truncated signature · missing fields, unknown formats and invalid dates · for C2PA photos: a changed image byte, an edited embedded proof, a manifest moved onto another photo, a manifest signed by another key, an edited signed claim. The tests also
check that the private key cannot be exported and that field order does not matter.

## Run it

```bash
npm test                      # attack tests (Node 20 or later, no dependencies)
python3 -m http.server 8000   # then open http://localhost:8000 on a phone or laptop
```

The camera needs a secure page (`https://` or `localhost`).

## License

MIT
