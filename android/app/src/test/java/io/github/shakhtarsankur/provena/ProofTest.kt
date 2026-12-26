package io.github.shakhtarsankur.provena

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant

class ProofTest {
    private fun keyPair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val photo = ByteArray(4096) { ((it * 31 + 7) and 0xff).toByte() }

    @Test fun numbersAreWrittenLikeJavaScript() {
        assertEquals("88", Proof.jsNumber(88.0))
        assertEquals("0", Proof.jsNumber(-0.0))
        assertEquals("22.57", Proof.jsNumber(22.57))
        assertEquals("-0.01", Proof.jsNumber(-0.01))
    }

    @Test fun placeIsRoundedLikeTheWebApp() {
        assertEquals(Proof.Place(22.57, 88.36), Proof.coarsePlace(22.572645, 88.363892))
    }

    @Test fun derAndRawSignaturesRoundTrip() {
        val kp = keyPair()
        repeat(50) {
            val der = java.security.Signature.getInstance("SHA256withECDSA").run { initSign(kp.private); update(byteArrayOf(it.toByte())); sign() }
            val raw = Proof.derToRaw(der)
            assertEquals(64, raw.size)
            val ok = java.security.Signature.getInstance("SHA256withECDSA").run { initVerify(kp.public); update(byteArrayOf(it.toByte())); verify(Proof.rawToDer(raw)) }
            assertTrue(ok)
        }
    }

    @Test fun signedPhotoVerifiesAndTamperingFails() {
        val kp = keyPair()
        val pub = kp.public as ECPublicKey
        val s = Proof.sign(photo, kp.private, pub, Instant.parse("2026-12-26T10:00:00Z"), Proof.Place(22.57, 88.36))
        val sha = Proof.b64url(Proof.sha256(photo))
        assertTrue(Proof.verify(photo, s.claim, s.signature, pub, sha))
        val changed = photo.copyOf().also { it[100] = (it[100] + 1).toByte() }
        assertFalse(Proof.verify(changed, s.claim, s.signature, pub, sha))
        assertFalse(Proof.verify(photo, s.claim.replace("2026-12-26", "2026-12-01"), s.signature, pub, sha))
    }

    /** Writes a photo and proof for the JavaScript checker (tools/verify-proof.mjs) to verify in CI. */
    @Test fun writeCrossCheckVector() {
        val kp = keyPair()
        val s = Proof.sign(photo, kp.private, kp.public as ECPublicKey, Instant.parse("2026-12-26T10:00:00.123Z"), Proof.Place(22.57, 88.0))
        val dir = File("build/provena-vector").apply { mkdirs() }
        File(dir, "photo.bin").writeBytes(photo)
        File(dir, "proof.json").writeText(s.json)
    }
}
