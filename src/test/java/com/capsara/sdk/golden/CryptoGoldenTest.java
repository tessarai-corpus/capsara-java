package com.capsara.sdk.golden;

import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.internal.crypto.AesGcmProvider;
import com.capsara.sdk.internal.crypto.Base64Url;
import com.capsara.sdk.internal.crypto.HashProvider;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.KeyWrap;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.crypto.SignatureProvider;
import com.capsara.sdk.models.CapsaSignature;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PublicKeyBundle;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Golden tests for cryptographic primitives: AES-GCM, the hybrid key wrap, key bundle generation,
 * the two signatures, IV uniqueness, and hashing.
 */
class CryptoGoldenTest {

    private static GeneratedKeyBundle keys1;
    private static GeneratedKeyBundle keys2;
    private static LoadedPrivateKeyBundle bundle1;
    private static LoadedPrivateKeyBundle bundle2;

    @BeforeAll
    static void setUp() {
        keys1 = SharedKeyFixture.getPrimaryKeyBundle();
        keys2 = SharedKeyFixture.getSecondaryKeyBundle();
        bundle1 = KeyBundles.loadPrivateBundle(keys1.getPrivateKeyBundle());
        bundle2 = KeyBundles.loadPrivateBundle(keys2.getPrivateKeyBundle());
    }

    // AES-GCM Roundtrip Tests

    @Test
    void aesGcm_encryptDecrypt_roundtrip() {
        byte[] plaintext = "Hello, cryptographic world!".getBytes(StandardCharsets.UTF_8);
        byte[] key = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();

        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(plaintext, key, iv);
        byte[] decrypted = AesGcmProvider.decrypt(encrypted.getCiphertext(), key, iv, encrypted.getAuthTag());

        assertThat(decrypted).isEqualTo(plaintext);
    }

    @Test
    void aesGcm_wrongKey_throwsException() {
        byte[] plaintext = "Secret data".getBytes(StandardCharsets.UTF_8);
        byte[] key = SecureMemory.generateMasterKey();
        byte[] wrongKey = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();

        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(plaintext, key, iv);

        assertThatThrownBy(() ->
                AesGcmProvider.decrypt(encrypted.getCiphertext(), wrongKey, iv, encrypted.getAuthTag()))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void aesGcm_wrongIv_throwsException() {
        byte[] plaintext = "test".getBytes(StandardCharsets.UTF_8);
        byte[] key = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();
        byte[] wrongIv = SecureMemory.generateIv();

        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(plaintext, key, iv);

        assertThatThrownBy(() ->
                AesGcmProvider.decrypt(encrypted.getCiphertext(), key, wrongIv, encrypted.getAuthTag()))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void aesGcm_authTagIsAlwaysSixteenBytes() {
        byte[] key = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();

        AesGcmProvider.EncryptionResult result = AesGcmProvider.encrypt(
                "test".getBytes(StandardCharsets.UTF_8), key, iv);

        assertThat(result.getAuthTag()).hasSize(16);
    }

    @Test
    void aesGcm_tamperedAuthTag_throwsException() {
        byte[] plaintext = "data".getBytes(StandardCharsets.UTF_8);
        byte[] key = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();

        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(plaintext, key, iv);
        byte[] tamperedTag = encrypted.getAuthTag().clone();
        tamperedTag[0] ^= 0xFF;

        assertThatThrownBy(() ->
                AesGcmProvider.decrypt(encrypted.getCiphertext(), key, iv, tamperedTag))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void aesGcm_tamperedCiphertext_throwsException() {
        byte[] plaintext = "data".getBytes(StandardCharsets.UTF_8);
        byte[] key = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();

        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(plaintext, key, iv);
        byte[] tamperedCiphertext = encrypted.getCiphertext().clone();
        tamperedCiphertext[0] ^= 0xFF;

        assertThatThrownBy(() ->
                AesGcmProvider.decrypt(tamperedCiphertext, key, iv, encrypted.getAuthTag()))
                .isInstanceOf(RuntimeException.class);
    }

    // Key Wrap Tests

    private static byte[] wrap(LoadedPrivateKeyBundle recipient, byte[] masterKey, byte[] iv, byte[] secret,
            String party) {
        byte[] binding = KeyWrap.wrapBinding("capsa_AAAAAAAAAAAAAAAAAAAAAA", party, recipient.getFingerprint());
        return KeyWrap.wrapMasterKey(KeyWrap.deriveWrapKey(secret, binding), iv, binding, masterKey);
    }

    @Test
    void keyWrap_encapsulateWrapUnwrap_roundtrip() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(bundle1.getPublicKeys());
        byte[] wrapped = wrap(bundle1, masterKey, iv,
                encapsulation.getSharedSecret(), "party_a");

        byte[] secret = KeyWrap.decapsulate(bundle1, encapsulation.getKemCiphertext());
        byte[] binding = KeyWrap.wrapBinding("capsa_AAAAAAAAAAAAAAAAAAAAAA", "party_a", bundle1.getFingerprint());
        byte[] unwrapped = KeyWrap.unwrapMasterKey(KeyWrap.deriveWrapKey(secret, binding), iv, binding, wrapped);

        assertThat(unwrapped).isEqualTo(masterKey);
    }

    @Test
    void keyWrap_wrongPrivateBundle_doesNotUnwrap() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(bundle1.getPublicKeys());
        byte[] wrapped = wrap(bundle1, masterKey, iv,
                encapsulation.getSharedSecret(), "party_a");

        // The other bundle decapsulates to a different secret, so the tag does not verify
        byte[] secret = KeyWrap.decapsulate(bundle2, encapsulation.getKemCiphertext());
        byte[] binding = KeyWrap.wrapBinding("capsa_AAAAAAAAAAAAAAAAAAAAAA", "party_a", bundle1.getFingerprint());

        assertThat(KeyWrap.unwrapMasterKey(KeyWrap.deriveWrapKey(secret, binding), iv, binding, wrapped)).isNull();
    }

    @Test
    void keyWrap_outputSizesAreFixed() {
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(bundle1.getPublicKeys());
        byte[] wrapped = wrap(bundle1, SecureMemory.generateMasterKey(), SecureMemory.generateIv(),
                encapsulation.getSharedSecret(), "party_a");

        assertThat(encapsulation.getKemCiphertext()).hasSize(1665);
        assertThat(encapsulation.getSharedSecret()).hasSize(32);
        assertThat(wrapped).hasSize(48);
    }

    @Test
    void keyWrap_rejectsMasterKeyNotThirtyTwoBytes() {
        byte[] binding = KeyWrap.wrapBinding("capsa_AAAAAAAAAAAAAAAAAAAAAA", "party_a", bundle1.getFingerprint());

        assertThatThrownBy(() -> KeyWrap.wrapMasterKey(new byte[32], SecureMemory.generateIv(), binding, new byte[16]))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("32 bytes");
    }

    // KeyGenerator Tests

    @Test
    void keyGenerator_producesFullSizePublicKeys() {
        PublicKeyBundle bundle = keys1.getPublicKeyBundle();

        assertThat(keys1.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(Base64Url.decode(bundle.getMlKem1024PublicKey())).hasSize(1568);
        assertThat(Base64Url.decode(bundle.getEcdhP384PublicKey())).hasSize(97);
        assertThat(Base64Url.decode(bundle.getMlDsa87PublicKey())).hasSize(2592);
        assertThat(Base64Url.decode(bundle.getEcdsaP384PublicKey())).hasSize(97);
    }

    @Test
    void keyGenerator_fingerprintIsSixtyFourHexChars() {
        assertThat(keys1.getPublicKeyFingerprint()).hasSize(64);
        assertThat(keys1.getPublicKeyFingerprint()).matches("[0-9a-f]{64}");
    }

    @Test
    void keyGenerator_fingerprintMatchesBothWaysOfComputingIt() {
        assertThat(KeyGenerator.calculateFingerprint(keys1.getPublicKeyBundle()))
                .isEqualTo(keys1.getPublicKeyFingerprint());
        assertThat(KeyGenerator.calculateFingerprintFromPrivateKey(keys1.getPrivateKeyBundle()))
                .isEqualTo(keys1.getPublicKeyFingerprint());
    }

    @Test
    void keyGenerator_differentBundlesHaveDifferentFingerprints() {
        assertThat(keys1.getPublicKeyFingerprint()).isNotEqualTo(keys2.getPublicKeyFingerprint());
    }

    // Signature Tests

    @Test
    void signature_createAndVerify_roundtrip() {
        String canonical = "capsa_abc|3.0.0|1024|CAPSARA-PQ1|party|fp";

        CapsaSignature[] signatures = SignatureProvider.sign(canonical, bundle1);

        assertThat(signatures).hasSize(2);
        assertThat(signatures[0].getAlgorithm()).isEqualTo("ML-DSA-87");
        assertThat(signatures[1].getAlgorithm()).isEqualTo("ECDSA-P384-SHA384");
        assertThat(verify(canonical, bundle1, signatures)).isTrue();
    }

    @Test
    void signature_tamperedCanonicalString_failsVerification() {
        CapsaSignature[] signatures = SignatureProvider.sign("capsa_abc|3.0.0|1024", bundle1);

        assertThat(verify("capsa_abc|3.0.0|1025", bundle1, signatures)).isFalse();
    }

    @Test
    void signature_wrongVerificationKey_failsVerification() {
        String canonical = "capsa_abc|3.0.0|1024";
        CapsaSignature[] signatures = SignatureProvider.sign(canonical, bundle1);

        assertThat(verify(canonical, bundle2, signatures)).isFalse();
    }

    @Test
    void signature_oneValidSignatureAlone_isNotEnough() {
        String canonical = "capsa_abc|3.0.0|1024";
        CapsaSignature[] mine = SignatureProvider.sign(canonical, bundle1);
        CapsaSignature[] theirs = SignatureProvider.sign(canonical, bundle2);

        boolean mixed = SignatureProvider.verify(canonical,
                bundle1.getPublicKeys().getMlDsa(), bundle1.getPublicKeys().getEcdsa(),
                Base64Url.decode(mine[0].getSignature()), Base64Url.decode(theirs[1].getSignature()));

        assertThat(mixed).isFalse();
    }

    @Test
    void signature_lengthsAreFixed() {
        CapsaSignature[] signatures = SignatureProvider.sign("x", bundle1);

        assertThat(Base64Url.decode(signatures[0].getSignature())).hasSize(4627);
        assertThat(Base64Url.decode(signatures[1].getSignature())).hasSize(96);
    }

    private static boolean verify(String canonical, LoadedPrivateKeyBundle signer, CapsaSignature[] signatures) {
        return SignatureProvider.verify(canonical, signer.getPublicKeys().getMlDsa(),
                signer.getPublicKeys().getEcdsa(), Base64Url.decode(signatures[0].getSignature()),
                Base64Url.decode(signatures[1].getSignature()));
    }

    // IV Uniqueness Tests

    @Test
    void secureMemory_generateIv_producesUniqueValues() {
        Set<String> ivs = new HashSet<>();
        for (int i = 0; i < 100; i++) {
            byte[] iv = SecureMemory.generateIv();
            ivs.add(Base64Url.encode(iv));
        }

        assertThat(ivs).hasSize(100);
    }

    // Hash SHA-256 Tests

    @Test
    void hashProvider_computeHash_producesSha256Hex() {
        byte[] data = "Hello, World!".getBytes(StandardCharsets.UTF_8);

        String hash = HashProvider.computeHash(data);

        assertThat(hash).hasSize(64);
        assertThat(hash).matches("[0-9a-f]{64}");
    }

    @Test
    void hashProvider_computeHash_deterministicForSameInput() {
        byte[] data = "Deterministic test".getBytes(StandardCharsets.UTF_8);

        String hash1 = HashProvider.computeHash(data);
        String hash2 = HashProvider.computeHash(data);

        assertThat(hash1).isEqualTo(hash2);
    }

    @Test
    void hashProvider_computeHash_differesForDifferentInput() {
        String hash1 = HashProvider.computeHash("input1".getBytes(StandardCharsets.UTF_8));
        String hash2 = HashProvider.computeHash("input2".getBytes(StandardCharsets.UTF_8));

        assertThat(hash1).isNotEqualTo(hash2);
    }
}
