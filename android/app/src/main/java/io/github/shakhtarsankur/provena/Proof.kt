package io.github.shakhtarsankur.provena

import java.math.BigInteger
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64

/**
 * Provena proof format "provena/0.1", byte-compatible with src/provena.js:
 * the same canonical JSON (keys sorted, no whitespace), ECDSA P-256 over SHA-256, and the signature
 * as raw r||s (64 bytes, base64url) as WebCrypto expects. Plain JVM code, no Android APIs, so it can be
 * unit-tested on a desktop JVM.
 */
object Proof {
    const val FORMAT = "provena/0.1"

    data class Place(val lat: Double, val lon: Double)

    fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    /** Same rounding as the web app: Math.round(x * 100) / 100, about 1 km. */
    fun coarsePlace(lat: Double, lon: Double): Place {
        require(kotlin.math.abs(lat) <= 90 && kotlin.math.abs(lon) <= 180) { "place out of range" }
        return Place(Math.round(lat * 100) / 100.0, Math.round(lon * 100) / 100.0)
    }

    /** A JSON number written the way JavaScript's JSON.stringify writes it (88.0 -> 88, -0.0 -> 0). */
    fun jsNumber(d: Double): String {
        require(d.isFinite()) { "non-finite number" }
        if (d == 0.0) return "0"
        if (d == Math.rint(d) && kotlin.math.abs(d) < 1e15) return d.toLong().toString()
        return d.toString()
    }

    /** JSON string escaping matching JSON.stringify for the characters a proof can contain. */
    fun jsString(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) {
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c == '\b' -> sb.append("\\b")
                c == '\u000C' -> sb.append("\\f")
                c < ' ' -> sb.append(String.format("\\u%04x", c.code))
                else -> sb.append(c)
            }
        }
        return sb.append('"').toString()
    }

    /** Unsigned big-endian bytes of fixed length. */
    fun fixed(n: BigInteger, len: Int): ByteArray {
        val raw = n.toByteArray()
        val out = ByteArray(len)
        val start = if (raw.size > len) raw.size - len else 0
        System.arraycopy(raw, start, out, len - (raw.size - start), raw.size - start)
        return out
    }

    data class Jwk(val x: String, val y: String) {
        /** Canonical JSON of the public key: keys crv, kty, x, y in that (sorted) order. */
        fun canonical(): String = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":${jsString(x)},\"y\":${jsString(y)}}"
    }

    fun jwkOf(pub: ECPublicKey): Jwk = Jwk(b64url(fixed(pub.w.affineX, 32)), b64url(fixed(pub.w.affineY, 32)))

    fun keyId(jwk: Jwk): String = b64url(sha256(jwk.canonical().toByteArray(Charsets.UTF_8)))

    /** Canonical JSON of the signed claim. Keys in sorted order: captured_at, format, image_sha256, key_id, place, public_key. */
    fun claimJson(imageSha256: String, capturedAt: String, place: Place?, keyId: String, jwk: Jwk): String {
        val placeJson = if (place == null) "null" else "{\"lat\":${jsNumber(place.lat)},\"lon\":${jsNumber(place.lon)}}"
        return "{\"captured_at\":${jsString(capturedAt)},\"format\":${jsString(FORMAT)},\"image_sha256\":${jsString(imageSha256)}," +
            "\"key_id\":${jsString(keyId)},\"place\":$placeJson,\"public_key\":${jwk.canonical()}}"
    }

    /** DER ECDSA signature (what Java and Android Keystore return) to raw r||s (what WebCrypto expects). */
    fun derToRaw(der: ByteArray): ByteArray {
        var i = 0
        fun len(): Int {
            var l = der[i++].toInt() and 0xff
            if (l and 0x80 != 0) {
                val n = l and 0x7f
                l = 0
                repeat(n) { l = (l shl 8) or (der[i++].toInt() and 0xff) }
            }
            return l
        }
        require(der[i++] == 0x30.toByte()) { "not a DER sequence" }
        len()
        require(der[i++] == 0x02.toByte()) { "missing r" }
        val rl = len(); val r = BigInteger(1, der.copyOfRange(i, i + rl)); i += rl
        require(der[i++] == 0x02.toByte()) { "missing s" }
        val sl = len(); val s = BigInteger(1, der.copyOfRange(i, i + sl)); i += sl
        return fixed(r, 32) + fixed(s, 32)
    }

    /** Raw r||s back to DER, for verifying with java.security in tests. */
    fun rawToDer(raw: ByteArray): ByteArray {
        require(raw.size == 64)
        fun int(b: ByteArray): ByteArray {
            val v = BigInteger(1, b).toByteArray()
            return byteArrayOf(0x02, v.size.toByte()) + v
        }
        val body = int(raw.copyOfRange(0, 32)) + int(raw.copyOfRange(32, 64))
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    data class Signed(val claim: String, val signature: String, val json: String)

    /**
     * Sign a photo. `attestation` = the key's certificate chain (base64 DER), carried as an unsigned extra
     * field: the leaf certificate itself contains the public key, so the chain needs no further signature.
     */
    fun sign(
        image: ByteArray, privateKey: PrivateKey, publicKey: ECPublicKey,
        capturedAt: Instant = Instant.now(), place: Place? = null, attestation: List<String> = emptyList(),
    ): Signed {
        val jwk = jwkOf(publicKey)
        val kid = keyId(jwk)
        val captured = capturedAt.toString()
        val claim = claimJson(b64url(sha256(image)), captured, place, kid, jwk)
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey); update(claim.toByteArray(Charsets.UTF_8)); sign()
        }
        val sigB64 = b64url(derToRaw(sig))
        val att = if (attestation.isEmpty()) "" else ",\n  \"attestation\": [" + attestation.joinToString(", ") { jsString(it) } + "]"
        val placeJson = if (place == null) "null" else "{ \"lat\": ${jsNumber(place.lat)}, \"lon\": ${jsNumber(place.lon)} }"
        val json = """{
  "format": ${jsString(FORMAT)},
  "image_sha256": ${jsString(b64url(sha256(image)))},
  "captured_at": ${jsString(captured)},
  "place": $placeJson,
  "key_id": ${jsString(kid)},
  "public_key": ${jwk.canonical()},
  "signature": ${jsString(sigB64)}$att
}
"""
        return Signed(claim, sigB64, json)
    }

    /** Verify on the JVM (same rules as the web check, minus JSON parsing). */
    fun verify(image: ByteArray, claim: String, signatureB64: String, publicKey: ECPublicKey, imageSha256: String): Boolean {
        if (b64url(sha256(image)) != imageSha256) return false
        val raw = Base64.getUrlDecoder().decode(signatureB64)
        return Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey); update(claim.toByteArray(Charsets.UTF_8)); verify(rawToDer(raw))
        }
    }
}
