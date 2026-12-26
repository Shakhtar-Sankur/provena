package io.github.shakhtarsankur.provena

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.time.Instant

/** Runs on an Android device or emulator: signs with a real Android Keystore key. */
@RunWith(AndroidJUnit4::class)
class KeystoreSignTest {
    @Test fun keystoreKeySignsAProofTheWebCheckerAccepts() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val key = DeviceKey("provena-test-key").apply { delete(); ensure() }
        val photo = ByteArray(20000) { ((it * 17 + 3) and 0xff).toByte() }
        val s = Proof.sign(photo, key.privateKey, key.publicKey, Instant.now(), Proof.coarsePlace(22.5726, 88.3639), key.attestation)
        val sha = Proof.b64url(Proof.sha256(photo))
        assertTrue("signature must verify on the device", Proof.verify(photo, s.claim, s.signature, key.publicKey, sha))
        assertTrue("an attestation chain must be present", key.attestation.isNotEmpty())
        val changed = photo.copyOf().also { it[0] = 1 }
        assertFalse(Proof.verify(changed, s.claim, s.signature, key.publicKey, sha))
        // Level 2: a live time-stamp from DigiCert over the signature
        val token = TimeStamp.fetch(java.util.Base64.getUrlDecoder().decode(s.signature))
        assertTrue("the emulator must reach the time-stamping authority", token != null)
        // left for the CI job to pull and check with the JavaScript verifier
        File(ctx.filesDir, "e2e-photo.bin").writeBytes(photo)
        File(ctx.filesDir, "e2e-proof.json").writeText(TimeStamp.withTimestamp(s.json, token!!))
    }
}
