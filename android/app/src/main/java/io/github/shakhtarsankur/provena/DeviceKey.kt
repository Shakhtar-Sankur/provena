package io.github.shakhtarsankur.provena

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * The device key, held by Android Keystore. Its private half never leaves the secure hardware (the TEE,
 * or StrongBox where the phone has one). The attestation certificate chain lets anyone check, against
 * Google's root, that the key lives in genuine secure hardware.
 */
class DeviceKey(private val alias: String = "provena-device-key") {
    private val ks: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    val strongBox: Boolean get() = ks.isKeyEntry(alias) && strongBoxFlag

    private var strongBoxFlag = false

    fun ensure() {
        if (ks.isKeyEntry(alias)) return
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        fun spec(strong: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .apply { if (strong && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
            .build()
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        try {
            gen.initialize(spec(true)); gen.generateKeyPair(); strongBoxFlag = Build.VERSION.SDK_INT >= 28
        } catch (e: Exception) {
            // No StrongBox on this phone (StrongBoxUnavailableException) or it refused the key: use the TEE.
            gen.initialize(spec(false)); gen.generateKeyPair(); strongBoxFlag = false
        }
    }

    val privateKey: PrivateKey get() = ks.getKey(alias, null) as PrivateKey

    val publicKey: ECPublicKey get() = ks.getCertificate(alias).publicKey as ECPublicKey

    /** Attestation chain, leaf first, each certificate as base64 DER. */
    val attestation: List<String>
        get() = ks.getCertificateChain(alias)?.map { Base64.getEncoder().encodeToString(it.encoded) } ?: emptyList()

    fun delete() { if (ks.isKeyEntry(alias)) ks.deleteEntry(alias) }
}
