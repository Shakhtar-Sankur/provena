package io.github.shakhtarsankur.provena

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.File
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64

class TimeStampTest {
    private fun res(name: String) = javaClass.classLoader!!.getResource(name).readBytes()

    @Test fun requestHasTheRfc3161Layout() {
        val req = TimeStamp.request(ByteArray(32) { it.toByte() }, ByteArray(8) { 7 })
        // SEQUENCE { INTEGER 1, SEQUENCE { SEQUENCE { sha256, NULL }, OCTET STRING[32] }, INTEGER nonce, BOOLEAN TRUE }
        assertEquals(0x30, req[0].toInt())
        assertEquals(req.size - 2, req[1].toInt())
        assertArrayEquals(byteArrayOf(0x02, 0x01, 0x01), req.copyOfRange(2, 5))
        assertArrayEquals(byteArrayOf(0x01, 0x01, 0xff.toByte()), req.copyOfRange(req.size - 3, req.size))
    }

    @Test fun tokenIsExtractedFromARealDigiCertResponse() {
        val token = TimeStamp.tokenFromResponse(res("digicert-resp.tsr"))
        assertArrayEquals(res("digicert-token.der"), token)
    }

    @Test fun refusedOrGarbageResponsesGiveNoToken() {
        // PKIStatusInfo with status 2 (rejection)
        val rejected = byteArrayOf(0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02)
        assertNull(TimeStamp.tokenFromResponse(rejected))
        assertNull(TimeStamp.tokenFromResponse(ByteArray(0)))
    }

    @Test fun timestampFieldKeepsTheProofValidJson() {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val s = Proof.sign(ByteArray(10), kp.private, kp.public as ECPublicKey, Instant.parse("2026-12-26T10:00:00Z"))
        val withTs = TimeStamp.withTimestamp(s.json, "AAAA")
        val o = JSONObject(withTs)
        assertEquals("AAAA", o.getString("timestamp"))
        assertEquals(s.signature, o.getString("signature"))
    }

    /** Live: sign, time-stamp with DigiCert, and leave a vector for the web checker (skipped when offline). */
    @Test fun liveTimestampedVector() {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val photo = ByteArray(3000) { ((it * 13 + 5) and 0xff).toByte() }
        val s = Proof.sign(photo, kp.private, kp.public as ECPublicKey, Instant.now())
        val token = TimeStamp.fetch(Base64.getUrlDecoder().decode(s.signature)) ?: return
        val dir = File("build/provena-vector-ts").apply { mkdirs() }
        File(dir, "photo.bin").writeBytes(photo)
        File(dir, "proof.json").writeText(TimeStamp.withTimestamp(s.json, token))
    }
}
