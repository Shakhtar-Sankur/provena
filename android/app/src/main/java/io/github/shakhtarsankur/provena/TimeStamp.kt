package io.github.shakhtarsankur.provena

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.util.Base64

/**
 * Level 2: an RFC 3161 time-stamp from an independent authority (DigiCert's public service).
 * The authority signs the SHA-256 of the proof's raw signature together with its own clock, so the
 * photo provably existed no later than that time. Plain JVM code apart from the network call.
 */
object TimeStamp {
    const val DEFAULT_TSA = "http://timestamp.digicert.com"

    private fun len(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }
    private fun tlv(tag: Int, body: ByteArray) = byteArrayOf(tag.toByte()) + len(body.size) + body

    /** DER TimeStampReq: version 1, SHA-256 message imprint, nonce, certReq = true. */
    fun request(imprintSha256: ByteArray, nonce: ByteArray = ByteArray(8).also { SecureRandom().nextBytes(it) }): ByteArray {
        require(imprintSha256.size == 32)
        val sha256Oid = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01)
        val algId = tlv(0x30, sha256Oid + byteArrayOf(0x05, 0x00))
        val imprint = tlv(0x30, algId + tlv(0x04, imprintSha256))
        val nonceInt = tlv(0x02, byteArrayOf(0x00) + nonce)          // leading 0: always positive
        return tlv(0x30, tlv(0x02, byteArrayOf(0x01)) + imprint + nonceInt + byteArrayOf(0x01, 0x01, 0xff.toByte()))
    }

    /** Extract the TimeStampToken from a TimeStampResp; null unless the status is granted (0 or 1). */
    fun tokenFromResponse(resp: ByteArray): ByteArray? {
        var i = 0
        fun readLen(): Int {
            var l = resp[i++].toInt() and 0xff
            if (l and 0x80 != 0) { val n = l and 0x7f; l = 0; repeat(n) { l = (l shl 8) or (resp[i++].toInt() and 0xff) } }
            return l
        }
        if (resp.isEmpty() || resp[i++] != 0x30.toByte()) return null
        val outerLen = readLen(); val outerEnd = i + outerLen
        if (resp[i++] != 0x30.toByte()) return null                 // PKIStatusInfo
        val siLen = readLen(); val siStart = i
        if (resp[i++] != 0x02.toByte()) return null
        val stLen = readLen(); val status = resp[i].toInt() and 0xff; i += stLen
        if (status > 1) return null
        i = siStart + siLen
        if (i >= outerEnd) return null
        return resp.copyOfRange(i, outerEnd)                        // the token (ContentInfo)
    }

    /** Ask the authority for a token over `stamped` (the proof's raw signature). Returns base64 DER, or null when offline. */
    fun fetch(stamped: ByteArray, tsa: String = DEFAULT_TSA, timeoutMs: Int = 10000): String? = try {
        val req = request(Proof.sha256(stamped))
        val conn = (URL(tsa).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"; doOutput = true; connectTimeout = timeoutMs; readTimeout = timeoutMs
            setRequestProperty("Content-Type", "application/timestamp-query")
            setRequestProperty("Accept", "application/timestamp-reply")
        }
        conn.outputStream.use { it.write(req) }
        if (conn.responseCode != 200) null else {
            val body = conn.inputStream.use { s -> ByteArrayOutputStream().also { s.copyTo(it) }.toByteArray() }
            tokenFromResponse(body)?.let { Base64.getEncoder().encodeToString(it) }
        }
    } catch (e: Exception) { null }

    /** Add the token to a proof JSON written by Proof.sign (an unsigned extra field; the token itself binds to the signature). */
    fun withTimestamp(json: String, tokenB64: String): String {
        val end = json.lastIndexOf("\n}")
        require(end > 0) { "unexpected proof layout" }
        return json.substring(0, end) + ",\n  \"timestamp\": \"" + tokenB64 + "\"" + json.substring(end)
    }
}
