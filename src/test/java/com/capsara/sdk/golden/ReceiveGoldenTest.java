package com.capsara.sdk.golden;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.crypto.Base64Url;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Golden tests for CapsaDecryptor: wrong private key, signature validation, wrapped key lengths, master key
 * size, the refusals of a capsa that is not the signed one.
 */
class ReceiveGoldenTest {

    private static GeneratedKeyBundle creatorKeys;
    private static GeneratedKeyBundle recipientKeys;
    private static GeneratedKeyBundle wrongKeys;
    private static final String CREATOR_ID = "party_creator_receive";
    private static final String RECIPIENT_ID = "party_recipient_receive";

    /** A built capsa and the id it was built under. */
    private static final class Built {
        private final BuiltCapsa built;
        private final String id;

        private Built(BuiltCapsa built) {
            this.built = built;
            this.id = built.getCapsa().getPackageId();
        }

        /** The capsa as a server returns it to the recipient, parsed. */
        private Map<String, Object> response() {
            return tree(TestHelpers.responseTree(built, CREATOR_ID, creatorKeys, RECIPIENT_ID));
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> tree(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object value) {
        return (List<Object>) value;
    }

    @BeforeAll
    static void setUp() {
        creatorKeys = SharedKeyFixture.getPrimaryKeyBundle();
        recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        wrongKeys = SharedKeyFixture.getTertiaryKeyBundle();
    }

    private static DecryptedCapsa receive(Built capsa, Map<String, Object> response, GeneratedKeyBundle keys) {
        return CapsaDecryptor.decrypt(response, keys.getPrivateKeyBundle(), null, capsa.id, RECIPIENT_ID, false);
    }

    private static void assertRefused(Built capsa, Map<String, Object> response, String code) {
        assertThatThrownBy(() -> receive(capsa, response, recipientKeys))
                .isInstanceOf(CapsaraCapsaException.class)
                .satisfies(ex -> {
                    CapsaraCapsaException capsaEx = (CapsaraCapsaException) ex;
                    assertThat(capsaEx.getCode()).isEqualTo(code);
                    assertThat(capsaEx.getStatusCode()).isZero();
                    assertThat(capsaEx.getDetails()).isEqualTo(Map.of("capsaId", capsa.id));
                });
    }

    // Decryption Tests

    @Test
    void decrypt_withCorrectKey_decryptsSubjectAndBody() {
        Built capsa = buildTestCapsa("Test Subject", "Test Body");

        DecryptedCapsa decrypted = receive(capsa, capsa.response(), recipientKeys);

        assertThat(decrypted.getSubject()).isEqualTo("Test Subject");
        assertThat(decrypted.getBody()).isEqualTo("Test Body");
        decrypted.close();
    }

    @Test
    void decrypt_reportsTheCreatorKeyFingerprintTheSignaturesWereVerifiedWith() {
        Built capsa = buildTestCapsa("Subject", "Body");

        DecryptedCapsa decrypted = receive(capsa, capsa.response(), recipientKeys);

        assertThat(decrypted.getCreatorKeyFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
        assertThat(decrypted.getVersion()).isEqualTo("3.0.0");
        assertThat(decrypted.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(decrypted.getSignatures()).hasSize(2);
        decrypted.close();
    }

    @Test
    void decrypt_withWrongPrivateKey_throwsPrivateKeyNotAvailable() {
        Built capsa = buildTestCapsa("Secret", "Content");

        assertThatThrownBy(() -> receive(capsa, capsa.response(), wrongKeys))
                .isInstanceOf(CapsaraCapsaException.class)
                .satisfies(ex -> assertThat(((CapsaraCapsaException) ex).getCode())
                        .isEqualTo("PRIVATE_KEY_NOT_AVAILABLE"));
    }

    @Test
    void decrypt_withPartyNotInKeychain_throwsNotInKeychain() {
        Built capsa = buildTestCapsa("Subject", "Body");

        assertThatThrownBy(() -> CapsaDecryptor.decrypt(capsa.response(), wrongKeys.getPrivateKeyBundle(), null,
                capsa.id, "party_unknown", false))
                .isInstanceOf(CapsaraCapsaException.class)
                .satisfies(ex -> assertThat(((CapsaraCapsaException) ex).getCode()).isEqualTo("NOT_IN_KEYCHAIN"));
    }

    // Signature Validation Tests

    @Test
    void decrypt_withSignatureVerification_succeeds() {
        Built capsa = buildTestCapsa("Subject", "Body");

        DecryptedCapsa decrypted = receive(capsa, capsa.response(), recipientKeys);

        assertThat(decrypted).isNotNull();
        decrypted.close();
    }

    @Test
    void decrypt_withEitherSignatureTampered_throwsSignatureVerificationFailed() {
        for (int which = 0; which < 2; which++) {
            Built capsa = buildTestCapsa("Subject", "Body");
            Map<String, Object> response = capsa.response();
            Map<String, Object> signature = tree(list(response.get("signatures")).get(which));
            String original = (String) signature.get("signature");
            // Change the first character so the encoding stays valid and only the value differs
            char flipped = original.charAt(0) == 'A' ? 'B' : 'A';
            signature.put("signature", flipped + original.substring(1));

            assertRefused(capsa, response, "SIGNATURE_VERIFICATION_FAILED");
        }
    }

    @Test
    void decrypt_withoutCreatorSigningKeys_throwsSignatureKeyMissing() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.remove("creatorSigningKeys");

        assertRefused(capsa, response, "SIGNATURE_KEY_MISSING");
    }

    @Test
    void decrypt_withCreatorSigningKeysThatAreNull_throwsInvalidPublicKey() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.put("creatorSigningKeys", StrictJson.NULL);

        assertRefused(capsa, response, "INVALID_PUBLIC_KEY");
    }

    @Test
    void decrypt_withACreatorKeyBundleMember_throwsInvalidPublicKey() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.put("creatorKeyBundle", Map.of("suite", "CAPSARA-PQ1"));

        assertRefused(capsa, response, "INVALID_PUBLIC_KEY");
    }

    @Test
    void decrypt_withOneSignatureOnly_throwsInvalidSignatureSet() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.put("signatures", List.of(list(response.get("signatures")).get(0)));

        assertRefused(capsa, response, "INVALID_SIGNATURE_SET");
    }

    @Test
    void decrypt_withASignatureThatIsNotCanonicalBase64Url_throwsInvalidSignatureEncoding() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        Map<String, Object> signature = tree(list(response.get("signatures")).get(1));
        signature.put("signature", signature.get("signature") + "=");

        assertRefused(capsa, response, "INVALID_SIGNATURE_ENCODING");
    }

    @Test
    void decrypt_withAChangedKeyCommitment_throwsSignatureVerificationFailed() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.put("keyCommitment", "f".repeat(64));

        assertRefused(capsa, response, "SIGNATURE_VERIFICATION_FAILED");
    }

    @Test
    void decrypt_withoutKeychainDigests_throwsSignatureVerificationFailed() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        tree(response.get("keychain")).remove("digests");

        assertRefused(capsa, response, "SIGNATURE_VERIFICATION_FAILED");
    }

    @Test
    void decrypt_responseForAnotherCapsa_throwsSignatureVerificationFailed() {
        Built asked = buildTestCapsa("Asked", "Body");
        Built other = buildTestCapsa("Other", "Body");

        assertThatThrownBy(() -> CapsaDecryptor.decrypt(other.response(), recipientKeys.getPrivateKeyBundle(), null,
                asked.id, RECIPIENT_ID, false))
                .isInstanceOf(CapsaraCapsaException.class)
                .satisfies(ex -> {
                    CapsaraCapsaException capsaEx = (CapsaraCapsaException) ex;
                    assertThat(capsaEx.getCode()).isEqualTo("SIGNATURE_VERIFICATION_FAILED");
                    assertThat(capsaEx.getDetails()).isEqualTo(Map.of("capsaId", asked.id));
                });
    }

    @Test
    void decrypt_withALegacySignatureMember_throwsUnsupportedSuite() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.put("signature", Map.of("algorithm", "RS256", "signature", "s"));

        assertRefused(capsa, response, "UNSUPPORTED_SUITE");
    }

    @Test
    void decrypt_withAnotherVersionOrSuite_throwsUnsupportedSuite() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> otherVersion = capsa.response();
        otherVersion.put("version", "2.0.1");
        Map<String, Object> otherSuite = capsa.response();
        otherSuite.put("suite", "CAPSARA-PQ2");

        assertRefused(capsa, otherVersion, "UNSUPPORTED_SUITE");
        assertRefused(capsa, otherSuite, "UNSUPPORTED_SUITE");
    }

    @Test
    void decrypt_withAVersionThatIsNotAString_throwsValidationError() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.put("version", 3);

        assertRefused(capsa, response, "VALIDATION_ERROR");
    }

    @Test
    void decrypt_withAnInvalidPrivateKeyBundle_throwsInvalidPrivateKey() {
        Built capsa = buildTestCapsa("Subject", "Body");

        assertThatThrownBy(() -> CapsaDecryptor.decrypt(capsa.response(), "not a bundle", null, capsa.id,
                RECIPIENT_ID, false))
                .isInstanceOf(CapsaraCapsaException.class)
                .satisfies(ex -> assertThat(((CapsaraCapsaException) ex).getCode())
                        .isEqualTo("INVALID_PRIVATE_KEY"));
    }

    // Wrapped Key Length Tests

    @Test
    void build_producesAWrappedKeyAndAKemCiphertextOfTheSuiteLengths() {
        Built capsa = buildTestCapsa("Subject", "Body");

        Map<String, Object> entry = null;
        for (Object candidate : list(tree(capsa.response().get("keychain")).get("keys"))) {
            if (RECIPIENT_ID.equals(tree(candidate).get("party"))) {
                entry = tree(candidate);
            }
        }

        assertThat(entry).isNotNull();
        // 32-byte master key plus the 16-byte tag; the 1568-byte ML-KEM ciphertext plus the 97-byte P-384 point
        assertThat(Base64Url.decode((String) entry.get("encryptedKey"))).hasSize(48);
        assertThat(Base64Url.decode((String) entry.get("kemCiphertext"))).hasSize(1665);
        assertThat(Base64Url.decode((String) entry.get("salt"))).hasSize(16);
    }

    // Master Key Size Tests

    @Test
    void decrypt_returnsMasterKeyOfThirtyTwoBytes() {
        Built capsa = buildTestCapsa("Subject", "Body");

        DecryptedCapsa decrypted = receive(capsa, capsa.response(), recipientKeys);

        assertThat(SdkAccess.results().masterKey(decrypted)).hasSize(32);
        decrypted.close();
    }

    // DecryptedCapsa Dispose Tests

    @Test
    void decryptedCapsa_close_clearsMasterKey() {
        Built capsa = buildTestCapsa("Subject", "Body");

        DecryptedCapsa decrypted = receive(capsa, capsa.response(), recipientKeys);

        decrypted.close();

        assertThatThrownBy(() -> SdkAccess.results().masterKey(decrypted))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("disposed");
    }

    @Test
    void decryptedCapsa_clearMasterKey_nullifiesKey() {
        Built capsa = buildTestCapsa("Subject", "Body");

        DecryptedCapsa decrypted = receive(capsa, capsa.response(), recipientKeys);

        decrypted.clearMasterKey();

        assertThatThrownBy(() -> SdkAccess.results().masterKey(decrypted))
                .isInstanceOf(IllegalStateException.class);
    }

    // Auto-Detect Keychain Entry Tests

    @Test
    void decrypt_withNullPartyId_severalEntries_throwsPrivateKeyNotAvailable() {
        Built capsa = buildTestCapsa("Subject", "Body");

        assertThatThrownBy(() -> CapsaDecryptor.decrypt(TestHelpers.localTree(capsa.built, CREATOR_ID, creatorKeys),
                creatorKeys.getPrivateKeyBundle(), null, capsa.id, null, true))
                .isInstanceOf(CapsaraCapsaException.class)
                .extracting(e -> ((CapsaraCapsaException) e).getCode())
                .isEqualTo("PRIVATE_KEY_NOT_AVAILABLE");
    }

    @Test
    void decrypt_localCapsaOfTheCreator_opensWithTheCreatorBundle() {
        Built capsa = buildTestCapsa("Subject", "Body");

        DecryptedCapsa decrypted = CapsaDecryptor.decrypt(TestHelpers.localTree(capsa.built, CREATOR_ID, creatorKeys),
                creatorKeys.getPrivateKeyBundle(), null, capsa.id, CREATOR_ID, true);

        assertThat(decrypted.getSubject()).isEqualTo("Subject");
        decrypted.close();
    }

    @Test
    void messages_areTheFixedMessagesOfTheirCodes() {
        Built capsa = buildTestCapsa("Subject", "Body");
        Map<String, Object> response = capsa.response();
        response.put("keyCommitment", "f".repeat(64));

        assertThatThrownBy(() -> receive(capsa, response, recipientKeys))
                .isInstanceOf(CapsaraCapsaException.class)
                .hasMessage(Suite.messageFor("SIGNATURE_VERIFICATION_FAILED"));
    }

    // Helper Methods

    private Built buildTestCapsa(String subject, String body) {
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(
                CREATOR_ID, creatorKeys.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("test.txt", "file content")
                    .withSubject(subject)
                    .withBody(body);

            return new Built(BuilderVectorHooks.build(builder, new PartyKey[]{
                TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeys),
                TestHelpers.createMockPartyKey(RECIPIENT_ID, recipientKeys)}));
        }
    }
}
