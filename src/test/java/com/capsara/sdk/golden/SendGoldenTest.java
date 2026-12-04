package com.capsara.sdk.golden;

import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.RecipientKeyFingerprint;
import com.capsara.sdk.models.SendResult;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Golden tests for send/upload behavior.
 * Tests validation, batch splitting, and edge cases testable without HTTP mocks.
 */
class SendGoldenTest {

    private static GeneratedKeyBundle creatorKeyPair;
    private static final String CREATOR_ID = "party_creator_send";
    private static final String RECIPIENT_ID = "party_recipient_send";

    @BeforeAll
    static void setUp() {
        creatorKeyPair = SharedKeyFixture.getPrimaryKeyBundle();
    }

    // SendResult Model Tests

    @Test
    void sendResult_defaultsToZeroCounts() {
        SendResult result = new SendResult();

        assertThat(result.getSuccessful()).isEqualTo(0);
        assertThat(result.getFailed()).isEqualTo(0);
    }

    @Test
    void sendResult_settersAndGettersWork() {
        SendResult result = new SendResult();
        result.setBatchId("batch_123");
        result.setSuccessful(5);
        result.setFailed(2);

        assertThat(result.getBatchId()).isEqualTo("batch_123");
        assertThat(result.getSuccessful()).isEqualTo(5);
        assertThat(result.getFailed()).isEqualTo(2);
    }

    @Test
    void sendResult_createdListCanBeSet() {
        SendResult result = new SendResult();
        List<SendResult.CreatedCapsa> created = new ArrayList<>();
        SendResult.CreatedCapsa capsa = new SendResult.CreatedCapsa();
        capsa.setPackageId("capsa_abc123");
        capsa.setIndex(0);
        created.add(capsa);

        result.setCreated(created);

        assertThat(result.getCreated()).hasSize(1);
        assertThat(result.getCreated().get(0).getPackageId()).isEqualTo("capsa_abc123");
        assertThat(result.getCreated().get(0).getIndex()).isEqualTo(0);
    }

    @Test
    void sendResult_errorsListCanBeSet() {
        SendResult result = new SendResult();
        List<SendResult.SendError> errors = new ArrayList<>();
        SendResult.SendError error = new SendResult.SendError();
        error.setIndex(2);
        error.setPackageId("capsa_failed");
        error.setCode("KEYCHAIN_SINGLE_PRINCIPAL_REQUIRED");
        error.setMessage("Validation failed");
        errors.add(error);

        result.setErrors(errors);

        assertThat(result.getErrors()).hasSize(1);
        assertThat(result.getErrors().get(0).getIndex()).isEqualTo(2);
        assertThat(result.getErrors().get(0).getMessage()).isEqualTo("Validation failed");
        assertThat(result.getErrors().get(0).getCode()).isEqualTo("KEYCHAIN_SINGLE_PRINCIPAL_REQUIRED");
    }

    @Test
    void sendResult_nullErrorsIsAllowed() {
        SendResult result = new SendResult();
        result.setErrors(null);

        assertThat(result.getErrors()).isNull();
    }

    @Test
    void createdCapsa_recipientKeyFingerprints_areNotReadFromOrWrittenToJson() throws Exception {
        SendResult.CreatedCapsa capsa = new SendResult.CreatedCapsa();
        capsa.setPackageId("capsa_abc123");
        capsa.setRecipientKeyFingerprints(List.of(new RecipientKeyFingerprint("party_a", "ab".repeat(32))));

        JsonNode written = JsonMapper.getInstance().valueToTree(capsa);
        SendResult.CreatedCapsa read = JsonMapper.getInstance().readValue(
                "{\"packageId\":\"capsa_x\",\"index\":1,\"recipientKeyFingerprints\":"
                        + "[{\"party\":\"p\",\"fingerprint\":\"f\"}]}", SendResult.CreatedCapsa.class);

        assertThat(written.has("recipientKeyFingerprints")).isFalse();
        assertThat(read.getRecipientKeyFingerprints()).isEmpty();
        assertThat(capsa.getRecipientKeyFingerprints()).hasSize(1);
    }

    // Built capsa

    @Test
    void build_recipientKeyFingerprints_haveOneEntryPerKeychainEntryInOrder() {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("a.txt", "hello");

            BuiltCapsa built = builder.build(new PartyKey[]{
                TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeyPair),
                TestHelpers.createMockPartyKey(RECIPIENT_ID, recipientKeys)});

            RecipientKeyFingerprint[] fingerprints = built.getRecipientKeyFingerprints();
            assertThat(fingerprints).hasSize(built.getCapsa().getKeychain().getKeys().length);
            for (int i = 0; i < fingerprints.length; i++) {
                assertThat(fingerprints[i].getParty())
                        .isEqualTo(built.getCapsa().getKeychain().getKeys()[i].getParty());
                assertThat(fingerprints[i].getFingerprint())
                        .isEqualTo(built.getCapsa().getKeychain().getKeys()[i].getFingerprint());
            }
            assertThat(fingerprints).extracting(RecipientKeyFingerprint::getFingerprint)
                    .containsExactlyInAnyOrder(creatorKeyPair.getPublicKeyFingerprint(),
                            recipientKeys.getPublicKeyFingerprint());
        }
    }

    @Test
    void build_uploadData_carriesTheSuiteMembersAndNoSingleSignature() throws Exception {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("a.txt", "hello");

            BuiltCapsa built = builder.build(new PartyKey[]{
                TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeyPair),
                TestHelpers.createMockPartyKey(RECIPIENT_ID, SharedKeyFixture.getSecondaryKeyBundle())});

            JsonNode json = JsonMapper.getInstance().valueToTree(built.getCapsa());
            assertThat(json.get("version").asText()).isEqualTo("3.0.0");
            assertThat(json.get("suite").asText()).isEqualTo("CAPSARA-PQ1");
            assertThat(json.get("keyCommitment").asText()).matches("[0-9a-f]{64}");
            assertThat(json.get("signatures")).hasSize(2);
            assertThat(json.get("signatures").get(0).get("algorithm").asText()).isEqualTo("ML-DSA-87");
            assertThat(json.get("signatures").get(1).get("algorithm").asText()).isEqualTo("ECDSA-P384-SHA384");
            assertThat(json.has("signature")).isFalse();
            assertThat(json.has("deliveryPriority")).isFalse();
            assertThat(json.has("recipientKeyFingerprints")).isFalse();
        }
    }

    // Builder Batch-Related Validation Tests

    @Test
    void builder_getFileCountReturnsZeroWhenEmpty() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            assertThat(builder.getFileCount()).isEqualTo(0);
        }
    }

    @Test
    void builder_getFileCountIncrementsWithAddedFiles() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.addTextFile("f1.txt", "content1");
            builder.addTextFile("f2.txt", "content2");
            builder.addTextFile("f3.txt", "content3");

            assertThat(builder.getFileCount()).isEqualTo(3);
        }
    }

    @Test
    void builder_getRecipientIdsReturnsTheRecipient() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.addRecipient(RECIPIENT_ID);

            assertThat(builder.getRecipientIds()).containsExactly(RECIPIENT_ID);
        }
    }

    @Test
    void builder_getRecipientIdsReturnsEmptyWhenNoneAdded() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            String[] ids = builder.getRecipientIds();
            assertThat(ids).isEmpty();
        }
    }

    @Test
    void builder_secondRecipientIsRejected() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.addRecipient("party_a");

            assertThatThrownBy(() -> builder.addRecipient("party_b"))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("VALIDATION_ERROR"))
                    .hasMessageContaining("already has a recipient");
            assertThat(builder.getRecipientIds()).containsExactly("party_a");
        }
    }
}
