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
| Attack tests (`test/attacks.test.mjs`) | 17 of 17 pass |
| Server time-stamp (proves a photo existed by a given time, so it cannot be back-dated) | next |
| Hardware attestation in a native app (Android Key Attestation, Apple App Attest) | next |
| Content Credentials (C2PA) output, and accepting C2PA photos from phones that already sign | next |
| Feed, accounts, business checking service | later |

## Trust levels

What a proof shows depends on how the photo was signed. Provena says which level every photo has and never
claims more.

| level | what it proves | how |
|---|---|---|
| 1. Signed on a device (this phase) | the photo is unchanged since this device key signed it, with the time and area the device stated | device key in the browser |
| 2. Time-stamped | the photo existed no later than the server's time stamp | server counter-signs the fingerprint on upload |
| 3. Real camera | the key lives in the phone's secure hardware and was used by the genuine Provena app | hardware attestation |

At level 1 a determined person could sign a picture of a screen, or feed a fake camera stream, and
could set the device clock. Levels 2 and 3 close those gaps. A valid proof never shows that the scene
itself is true: a real photo of a staged scene is still a real photo.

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
key · a damaged or truncated signature · missing fields, unknown formats and invalid dates. The tests also
check that the private key cannot be exported and that field order does not matter.

## Run it

```bash
npm test                      # attack tests (Node 20 or later, no dependencies)
python3 -m http.server 8000   # then open http://localhost:8000 on a phone or laptop
```

The camera needs a secure page (`https://` or `localhost`).

## License

MIT
