package com.capsara.sdk.golden;

import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.Base64Url;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.models.CapsaSignature;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.KeychainEntry;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.RecipientKeyFingerprint;
import com.capsara.sdk.models.SystemLimits;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Golden tests for CapsaBuilder: master key generation, limits enforcement,
 * IV uniqueness, file validation, expiration, signature, compression, delegation.
 */
class BuilderGoldenTest {

    private static GeneratedKeyBundle creatorKeyPair;
    private static GeneratedKeyBundle recipientKeyPair;
    private static GeneratedKeyBundle tertiaryKeyPair;
    private static final String CREATOR_ID = "party_creator_golden";
    private static final String RECIPIENT_ID = "party_recipient_golden";
    private static final String TERTIARY_ID = "party_tertiary_golden";

    @BeforeAll
    static void setUp() {
        creatorKeyPair = SharedKeyFixture.getPrimaryKeyBundle();
        recipientKeyPair = SharedKeyFixture.getSecondaryKeyBundle();
        tertiaryKeyPair = SharedKeyFixture.getTertiaryKeyBundle();
    }

    // Master Key Generation Tests

    @Test
    void build_generatesMasterKeyThatDecryptsToThirtyTwoBytes() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(creatorMasterKey(result)).hasSize(32);
        }
    }

    @Test
    void build_differentBuildersGenerateDifferentMasterKeys() {
        byte[] masterKey1;
        byte[] masterKey2;

        try (CapsaBuilder builder1 = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder1.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder1.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            masterKey1 = creatorMasterKey(builder1.build(createPartyKeys()));
        }

        try (CapsaBuilder builder2 = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder2.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder2.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            masterKey2 = creatorMasterKey(builder2.build(createPartyKeys()));
        }

        assertThat(masterKey1).isNotEqualTo(masterKey2);
    }

    // Limits Enforcement Tests

    @Test
    void addFile_enforcesMaxFilesPerCapsa() {
        SystemLimits limits = new SystemLimits(1024 * 1024, 3, 10 * 1024 * 1024);
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), limits)) {
            builder.addTextFile("f1.txt", "a")
                    .addTextFile("f2.txt", "b")
                    .addTextFile("f3.txt", "c");

            assertThatThrownBy(() -> builder.addTextFile("f4.txt", "d"))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("VALIDATION_ERROR"))
                    .hasMessageContaining("max: 3");
        }
    }

    @Test
    void addFile_enforcesMaxFileSize() {
        SystemLimits limits = new SystemLimits(10, 100, 10 * 1024 * 1024);
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), limits)) {
            assertThatThrownBy(() -> builder.addTextFile("big.txt", "This is way more than ten bytes"))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("VALIDATION_ERROR"))
                    .hasMessage("File \"big.txt\" exceeds maximum size of 0MB (31 bytes)");
        }
    }

    @Test
    void build_enforcesMaxTotalSize() {
        SystemLimits limits = new SystemLimits(1024 * 1024, 100, 20);
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), limits)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("f1.txt", "data that will be larger than 20 bytes when encrypted");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertBuildFailed(e, "TOTAL_SIZE_EXCEEDED"))
                    .hasMessageContaining("exceeds maximum");
        }
    }

    @Test
    void builder_usesDefaultLimitsWhenNull() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");

            // Should not throw - default limits are generous
            BuiltCapsa result = builder.build(createPartyKeys());
            assertThat(result).isNotNull();
        }
    }

    // IV Uniqueness Tests

    @Test
    void build_generatesUniqueIvPerFile() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("f1.txt", "content1")
                    .addTextFile("f2.txt", "content2")
                    .addTextFile("f3.txt", "content3");

            BuiltCapsa result = builder.build(createPartyKeys());

            Set<String> contentIVs = new HashSet<>();
            Set<String> filenameIVs = new HashSet<>();
            for (EncryptedFile file : result.getCapsa().getFiles()) {
                contentIVs.add(file.getIv());
                filenameIVs.add(file.getFilenameIV());
            }

            assertThat(contentIVs).hasSize(3);
            assertThat(filenameIVs).hasSize(3);
        }
    }

    @Test
    void build_subjectBodyStructuredHaveUniqueIVs() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("f.txt", "content")
                    .withSubject("Subject")
                    .withBody("Body")
                    .withStructured("key", "value");

            BuiltCapsa result = builder.build(createPartyKeys());

            Set<String> ivs = new HashSet<>();
            ivs.add(result.getCapsa().getSubjectIV());
            ivs.add(result.getCapsa().getBodyIV());
            ivs.add(result.getCapsa().getStructuredIV());

            assertThat(ivs).hasSize(3);
        }
    }

    // File Size and Count Validation Tests

    @Test
    void getFileCount_returnsCorrectCount() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            assertThat(builder.getFileCount()).isEqualTo(0);

            builder.addTextFile("f1.txt", "a");
            assertThat(builder.getFileCount()).isEqualTo(1);

            builder.addTextFile("f2.txt", "b");
            assertThat(builder.getFileCount()).isEqualTo(2);
        }
    }

    @Test
    void build_setsFileSizeToEncryptedSize() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "Hello");
            BuiltCapsa result = builder.build(createPartyKeys());

            EncryptedFile file = result.getCapsa().getFiles()[0];
            assertThat(file.getSize()).isGreaterThan(0);
        }
    }

    // Expiration Normalization Tests

    @Test
    void withExpiration_roundsToMinuteGranularity() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            OffsetDateTime withSeconds = OffsetDateTime.of(2030, 6, 15, 10, 30, 45, 123456789, ZoneOffset.UTC);
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("test.txt", "content")
                    .withExpiration(withSeconds);

            BuiltCapsa result = builder.build(createPartyKeys());

            String expiresAt = result.getCapsa().getAccessControl().getExpiresAt();
            assertThat(expiresAt).isNotNull();
            // Seconds and nanos should be zeroed out
            assertThat(expiresAt).contains("10:30");
            assertThat(expiresAt).doesNotContain(":45");
        }
    }

    @Test
    void build_fileExpiringAfterCapsa_throws() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.of(2027, 6, 30, 12, 0, 0, 0, ZoneOffset.UTC));

            FileInput file = new FileInput();
            file.setData("content".getBytes(StandardCharsets.UTF_8));
            file.setFilename("outlives.txt");
            file.setExpiresAt(OffsetDateTime.of(2027, 7, 1, 12, 0, 0, 0, ZoneOffset.UTC));
            builder.addRecipient(RECIPIENT_ID).addFile(file);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_FILE_EXPIRATION", null))
                    .hasMessageContaining("outlives.txt")
                    .hasMessageContaining("after the capsa expires");
        }
    }

    @Test
    void build_fileExpiringWithCapsa_succeeds() {
        OffsetDateTime expires = OffsetDateTime.of(2027, 6, 30, 12, 0, 0, 0, ZoneOffset.UTC);
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(expires);

            FileInput file = new FileInput();
            file.setData("content".getBytes(StandardCharsets.UTF_8));
            file.setFilename("same.txt");
            file.setExpiresAt(expires);
            builder.addRecipient(RECIPIENT_ID).addFile(file);

            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(result.getCapsa().getFiles()[0].getExpiresAt()).isNotNull();
        }
    }

    @Test
    void withExpiration_null_clearsExpirationAndBuildRejects() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("test.txt", "content")
                    .withExpiration(OffsetDateTime.now().plusDays(7))
                    .withExpiration(null);

            assertThat(builder.getExpiresAt()).isNull();
            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertBuildFailed(e, "EXPIRATION_REQUIRED"))
                    .hasMessageContaining("Expiration is required");
        }
    }

    @Test
    void build_withoutExpiration_throws() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertBuildFailed(e, "EXPIRATION_REQUIRED"))
                    .hasMessageContaining("withExpiration()");
        }
    }

    // Signature Generation Tests

    @Test
    void build_generatesTwoSignaturesOfFixedLength() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            CapsaSignature[] signatures = result.getCapsa().getSignatures();
            assertThat(signatures).hasSize(2);
            assertThat(signatures[0].getAlgorithm()).isEqualTo("ML-DSA-87");
            assertThat(Base64Url.decode(signatures[0].getSignature())).hasSize(4627);
            assertThat(signatures[1].getAlgorithm()).isEqualTo("ECDSA-P384-SHA384");
            assertThat(Base64Url.decode(signatures[1].getSignature())).hasSize(96);
        }
    }

    @Test
    void build_signaturesAreVerifiable() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            String fingerprint = CapsaDecryptor.verifyCreatorSignature(
                    TestHelpers.localTree(result, CREATOR_ID, creatorKeyPair),
                    result.getCapsa().getPackageId(), true);

            assertThat(fingerprint).isEqualTo(creatorKeyPair.getPublicKeyFingerprint());
        }
    }

    @Test
    void build_signaturesFailVerificationWithWrongKey() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            // Presented with another party's signing keys, the creator's own entry no longer matches them
            Object tree = TestHelpers.localTree(result, CREATOR_ID, recipientKeyPair);

            assertThatThrownBy(() -> CapsaDecryptor.verifyCreatorSignature(
                    tree, result.getCapsa().getPackageId(), true))
                    .isInstanceOf(CapsaraCapsaException.class)
                    .satisfies(e -> assertThat(((CapsaraCapsaException) e).getCode())
                            .isEqualTo("FINGERPRINT_MISMATCH"));
        }
    }

    // Compression Threshold Tests

    @Test
    void build_compressesFilesAboveThreshold() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 100; i++) {
                sb.append("Repetitive text for compression. ");
            }

            builder.addRecipient(RECIPIENT_ID).addTextFile("large.txt", sb.toString());
            BuiltCapsa result = builder.build(createPartyKeys());

            EncryptedFile file = result.getCapsa().getFiles()[0];
            assertThat(file.getCompressed()).isTrue();
            assertThat(file.getCompressionAlgorithm()).isEqualTo("gzip");
            assertThat(file.getOriginalSize()).isGreaterThan(0);
        }
    }

    @Test
    void build_doesNotCompressSmallFiles() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("small.txt", "tiny");
            BuiltCapsa result = builder.build(createPartyKeys());

            EncryptedFile file = result.getCapsa().getFiles()[0];
            assertThat(file.getCompressed()).isNull();
            assertThat(file.getCompressionAlgorithm()).isNull();
        }
    }

    // Delegation Keychain Tests

    @Test
    void build_delegateGetsEncryptedKeyWithActingFor() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");

            PartyKey creatorKey = makePartyKey(CREATOR_ID, creatorKeyPair);
            PartyKey recipientKey = makePartyKey(RECIPIENT_ID, recipientKeyPair);

            // Delegate acts for recipient and for a party not on this capsa
            PartyKey delegateKey = makePartyKey(TERTIARY_ID, tertiaryKeyPair);
            delegateKey.setIsDelegate(new String[]{"other_principal", RECIPIENT_ID});

            BuiltCapsa result = builder.build(new PartyKey[]{creatorKey, recipientKey, delegateKey});

            // Delegate should have encrypted key and actingFor exactly the principal
            KeychainEntry delegateEntry = findEntry(result, TERTIARY_ID);
            assertThat(delegateEntry).isNotNull();
            assertThat(delegateEntry.getEncryptedKey()).hasSize(64);
            assertThat(delegateEntry.getKemCiphertext()).hasSize(2220);
            assertThat(delegateEntry.getActingFor()).containsExactly(RECIPIENT_ID);
            assertThat(delegateEntry.getPermissions()).containsExactly("delegate");
        }
    }

    @Test
    void addRecipient_rejectsSecondRecipient() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.addRecipient(RECIPIENT_ID);

            assertThatThrownBy(() -> builder.addRecipient(TERTIARY_ID))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("VALIDATION_ERROR"))
                    .hasMessageContaining("already has a recipient");
        }
    }

    @Test
    void build_rejectsNoRecipient() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            // Deliberately no addRecipient()
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addTextFile("test.txt", "content");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertBuildFailed(e, "NO_RECIPIENT"))
                    .hasMessageContaining("no recipient");
        }
    }

    @Test
    void build_creatorKeychainEntryHasNoPermissions() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            KeychainEntry creatorEntry = findEntry(result, CREATOR_ID);
            assertThat(creatorEntry.getPermissions()).isEmpty();
            assertThat(creatorEntry.getEncryptedKey()).isNotEmpty();
        }
    }

    @Test
    void build_recipientKeychainEntryHasReadPermission() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            KeychainEntry recipientEntry = findEntry(result, RECIPIENT_ID);
            assertThat(recipientEntry.getPermissions()).containsExactly("read");
        }
    }

    // Constructor Validation Tests

    @Test
    void constructor_rejectsNullCreatorId() {
        assertThatThrownBy(() -> new CapsaBuilder(null, creatorKeyPair.getPrivateKeyBundle(), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Creator ID");
    }

    @Test
    void constructor_rejectsEmptyCreatorId() {
        assertThatThrownBy(() -> new CapsaBuilder("", creatorKeyPair.getPrivateKeyBundle(), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Creator ID");
    }

    @Test
    void constructor_rejectsNullPrivateKey() {
        assertThatThrownBy(() -> new CapsaBuilder(CREATOR_ID, (String) null, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("private key");
    }

    // Package ID Format Tests

    @Test
    void build_generatesPackageIdWithCapsaPrefix() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(result.getCapsa().getPackageId()).startsWith("capsa_");
            assertThat(result.getCapsa().getPackageId()).hasSize(28);
        }
    }

    // Dispose Tests

    @Test
    void close_preventsFurtherBuilds() {
        CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null);
        builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
        builder.addTextFile("test.txt", "content");
        builder.close();

        assertThatThrownBy(() -> builder.build(createPartyKeys()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("disposed");
    }

    // ========================================================================
    // Defense-in-Depth: Server-Aligned Pre-Flight Validations
    // ========================================================================

    // Keychain Size Limit (server: max 100 keychain entries)

    @Test
    void build_rejectsKeychainOverLimit() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            // creator + recipient + 99 delegates = 101 entries
            PartyKey[] partyKeys = new PartyKey[101];
            partyKeys[0] = makePartyKey(CREATOR_ID, creatorKeyPair);
            partyKeys[1] = makePartyKey(RECIPIENT_ID, recipientKeyPair);
            for (int i = 0; i < 99; i++) {
                PartyKey delegate = makePartyKey("delegate_" + i, tertiaryKeyPair);
                delegate.setIsDelegate(new String[]{RECIPIENT_ID});
                partyKeys[i + 2] = delegate;
            }

            assertThatThrownBy(() -> builder.build(partyKeys))
                    .satisfies(e -> TestHelpers.assertBuildFailed(e, "TOO_MANY_KEYCHAIN_ENTRIES"))
                    .hasMessageContaining("exceeding the server limit of 100");
        }
    }

    // Encrypted Field Size Limits (server-aligned)

    @Test
    void build_rejectsEncryptedSubjectExceedingSixtyFourKB() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            // 60KB of text + base64url overhead will exceed 65536 chars
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 60_000; i++) {
                sb.append('x');
            }
            builder.withSubject(sb.toString());

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "SUBJECT_TOO_LARGE"))
                    .hasMessageContaining("subject")
                    .hasMessageContaining("server limit");
        }
    }

    @Test
    void build_acceptsSubjectWithinLimit() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");
            builder.withSubject("Normal subject line");

            BuiltCapsa result = builder.build(createPartyKeys());
            assertThat(result.getCapsa().getEncryptedSubject()).isNotEmpty();
        }
    }

    @Test
    void build_rejectsEncryptedBodyExceedingOneMB() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 900_000; i++) {
                sb.append('x');
            }
            builder.withBody(sb.toString());

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "FIELD_TOO_LARGE", "CAPSA_JSON_TOO_LARGE"))
                    .hasMessageContaining("body")
                    .hasMessageContaining("server limit");
        }
    }

    @Test
    void build_rejectsEncryptedStructuredExceedingOneMB() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 900_000; i++) {
                sb.append('x');
            }
            builder.withStructured("bigField", sb.toString());

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "FIELD_TOO_LARGE", "CAPSA_JSON_TOO_LARGE"))
                    .hasMessageContaining("structured")
                    .hasMessageContaining("server limit");
        }
    }

    // Metadata Field Size Limits (server-aligned)

    @Test
    void build_rejectsMetadataLabelExceedingFiveHundredTwelveChars() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            StringBuilder label = new StringBuilder();
            for (int i = 0; i < 513; i++) {
                label.append('x');
            }
            builder.getMetadata().setLabel(label.toString());

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "METADATA_LABEL_TOO_LONG"))
                    .hasMessageContaining("label")
                    .hasMessageContaining("512");
        }
    }

    @Test
    void build_rejectsMoreThanOneHundredTags() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            String[] tags = new String[101];
            for (int i = 0; i < 101; i++) {
                tags[i] = "tag_" + i;
            }
            builder.getMetadata().setTags(tags);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "TOO_MANY_TAGS"))
                    .hasMessageContaining("tags count")
                    .hasMessageContaining("100");
        }
    }

    @Test
    void build_rejectsIndividualTagExceedingOneHundredChars() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            StringBuilder longTag = new StringBuilder();
            for (int i = 0; i < 101; i++) {
                longTag.append('x');
            }
            builder.getMetadata().setTags(new String[]{longTag.toString()});

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "TAG_TOO_LONG"))
                    .hasMessageContaining("tag")
                    .hasMessageContaining("100 chars");
        }
    }

    @Test
    void build_rejectsMetadataNotesExceedingTenKB() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            StringBuilder notes = new StringBuilder();
            for (int i = 0; i < 10_241; i++) {
                notes.append('x');
            }
            builder.getMetadata().setNotes(notes.toString());

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "METADATA_NOTES_TOO_LONG"))
                    .hasMessageContaining("notes")
                    .hasMessageContaining("10240");
        }
    }

    @Test
    void build_rejectsMoreThanFiftyRelatedPackages() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");

            String[] pkgs = new String[51];
            for (int i = 0; i < 51; i++) {
                pkgs[i] = "capsa_" + String.format("%022d", i);
            }
            builder.getMetadata().setRelatedPackages(pkgs);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "TOO_MANY_RELATED_PACKAGES"))
                    .hasMessageContaining("Related packages")
                    .hasMessageContaining("50");
        }
    }

    @Test
    void build_rejectsRelatedPackageReferenceOver100Characters() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("f.txt", "data");
            builder.getMetadata().setRelatedPackages(new String[] {"p".repeat(101), "ok"});

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "RELATED_PACKAGE_TOO_LONG"))
                    .hasMessageContaining("Related package reference")
                    .hasMessageContaining("101 chars");
        }
    }

    // Duplicate IV Detection (defense-in-depth)

    @Test
    void build_producesGloballyUniqueIVsAcrossAllFields() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.withSubject("test")
                    .withBody("test body")
                    .withStructured("key", "val")
                    .addRecipient(RECIPIENT_ID)
                    .addTextFile("a.txt", "file1")
                    .addTextFile("b.txt", "file2");

            BuiltCapsa result = builder.build(createPartyKeys());

            // Collect ALL IVs
            Set<String> allIVs = new HashSet<>();
            if (result.getCapsa().getSubjectIV() != null) allIVs.add(result.getCapsa().getSubjectIV());
            if (result.getCapsa().getBodyIV() != null) allIVs.add(result.getCapsa().getBodyIV());
            if (result.getCapsa().getStructuredIV() != null) allIVs.add(result.getCapsa().getStructuredIV());
            for (KeychainEntry entry : result.getCapsa().getKeychain().getKeys()) {
                if (entry.getIv() != null) allIVs.add(entry.getIv());
            }
            int ivCount = (result.getCapsa().getSubjectIV() != null ? 1 : 0)
                    + (result.getCapsa().getBodyIV() != null ? 1 : 0)
                    + (result.getCapsa().getStructuredIV() != null ? 1 : 0);
            for (KeychainEntry entry : result.getCapsa().getKeychain().getKeys()) {
                if (entry.getIv() != null) ivCount++;
            }
            for (EncryptedFile file : result.getCapsa().getFiles()) {
                allIVs.add(file.getIv());
                allIVs.add(file.getFilenameIV());
                ivCount += 2;
            }

            // All IVs must be globally unique
            assertThat(allIVs).hasSize(ivCount);
            // 2 files * 2 IVs (content + filename) + 3 metadata + 2 keychain = 9 IVs
            assertThat(ivCount).isGreaterThanOrEqualTo(9);
        }
    }

    // Server Constants Validation

    @Test
    void serverLimitsConstantsMatchZodSchema() {
        assertThat(CapsaBuilder.MAX_KEYCHAIN_KEYS).isEqualTo(100);
        assertThat(CapsaBuilder.MAX_ENCRYPTED_SUBJECT).isEqualTo(65_536);
        assertThat(CapsaBuilder.MAX_ENCRYPTED_BODY).isEqualTo(1_048_576);
        assertThat(CapsaBuilder.MAX_ENCRYPTED_STRUCTURED).isEqualTo(1_048_576);
        assertThat(CapsaBuilder.MAX_METADATA_LABEL).isEqualTo(512);
        assertThat(CapsaBuilder.MAX_METADATA_TAGS).isEqualTo(100);
        assertThat(CapsaBuilder.MAX_TAG_LENGTH).isEqualTo(100);
        assertThat(CapsaBuilder.MAX_METADATA_NOTES).isEqualTo(10_240);
        assertThat(CapsaBuilder.MAX_RELATED_PACKAGES).isEqualTo(50);
    }

    // Party ID Validation

    @Test
    void addRecipient_rejectsEmptyPartyId() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            assertThatThrownBy(() -> builder.addRecipient(""))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("VALIDATION_ERROR"))
                    .hasMessageContaining("empty");
        }
    }

    @Test
    void addRecipient_rejectsNullPartyId() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            assertThatThrownBy(() -> builder.addRecipient(null))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("VALIDATION_ERROR"))
                    .hasMessageContaining("empty");
        }
    }

    @Test
    void addRecipient_rejectsPartyIdExceeding100Chars() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            StringBuilder longId = new StringBuilder();
            for (int i = 0; i < 101; i++) longId.append('x');
            assertThatThrownBy(() -> builder.addRecipient(longId.toString()))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("VALIDATION_ERROR"))
                    .hasMessageContaining("100");
        }
    }

    // No-Content Guard

    @Test
    void build_rejectsEmptyCapsaWithNoFilesOrMessage() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID);
            // Metadata is not content
            builder.getMetadata().setLabel("label only");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "NO_CONTENT", null))
                    .hasMessageContaining("no content");
        }
    }

    @Test
    void build_structuredDataAloneIsContent() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID);
            builder.withStructured("key", "val");

            assertThat(builder.build(createPartyKeys()).getCapsa().getEncryptedStructured()).isNotEmpty();
        }
    }


    @Test
    void build_allowsSubjectOnlyWithNoFiles() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID);
            builder.withSubject("Just a message");

            BuiltCapsa result = builder.build(createPartyKeys());
            assertThat(result).isNotNull();
            assertThat(result.getCapsa().getEncryptedSubject()).isNotNull();
            assertThat(result.getCapsa().getFiles()).isEmpty();
        }
    }

    // Encrypted Filename Length Limit

    @Test
    void build_rejectsLongFilenameExceedingEncryptedLimit() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            // 1540 + 4 (.txt) = 1544 bytes \u2192 AES-GCM \u2192 1544 bytes \u2192 base64url \u2192 2059 chars > 2048
            StringBuilder longName = new StringBuilder();
            for (int i = 0; i < 1540; i++) longName.append('a');
            longName.append(".txt");
            builder.addFile(new byte[10], longName.toString());
            builder.addRecipient(RECIPIENT_ID);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "FILENAME_TOO_LONG"))
                    .hasMessageContaining("Encrypted filename")
                    .hasMessageContaining("2048");
        }
    }

    // Constants Verification

    @Test
    void serverLimitsConstants_includeNewValidationLimits() {
        assertThat(CapsaBuilder.MAX_PARTY_ID_LENGTH).isEqualTo(100);
        assertThat(CapsaBuilder.MAX_ENCRYPTED_FILENAME).isEqualTo(2048);
    }

    // File Count Limit

    @Test
    void build_acceptsFiveHundredFiles() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID);
            for (int i = 0; i < 500; i++) {
                builder.addFile(new byte[]{1}, "f" + i + ".bin");
            }
            assertThat(builder.getFileCount()).isEqualTo(500);

            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(result.getFiles()).hasSize(500);
            assertThat(result.getCapsa().getFiles()).hasSize(500);
            assertThat(result.getCapsa().getSignatures()).hasSize(2);
        }
    }

    // Upload Shape Tests

    @Test
    void build_uploadDataCarriesVersionSuiteAndKeyCommitment() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(result.getCapsa().getVersion()).isEqualTo("3.0.0");
            assertThat(result.getCapsa().getSuite()).isEqualTo("CAPSARA-PQ1");
            assertThat(result.getCapsa().getKeyCommitment()).matches("[0-9a-f]{64}");
        }
    }

    @Test
    void build_keychainEntriesCarryFixedSizeKeyMaterial() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            Set<String> salts = new HashSet<>();
            for (KeychainEntry entry : result.getCapsa().getKeychain().getKeys()) {
                assertThat(entry.getEncryptedKey()).hasSize(64);
                assertThat(entry.getKemCiphertext()).hasSize(2220);
                assertThat(entry.getSalt()).hasSize(22);
                assertThat(entry.getFingerprint()).matches("[0-9a-f]{64}");
                salts.add(entry.getSalt());
            }
            assertThat(salts).hasSize(2);
        }
    }

    @Test
    void build_reportsTheFingerprintOfEveryKeychainEntry() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            RecipientKeyFingerprint[] fingerprints = result.getRecipientKeyFingerprints();
            assertThat(fingerprints).hasSize(2);
            assertThat(fingerprints[0].getParty()).isEqualTo(CREATOR_ID);
            assertThat(fingerprints[0].getFingerprint()).isEqualTo(creatorKeyPair.getPublicKeyFingerprint());
            assertThat(fingerprints[1].getParty()).isEqualTo(RECIPIENT_ID);
            assertThat(fingerprints[1].getFingerprint()).isEqualTo(recipientKeyPair.getPublicKeyFingerprint());
        }
    }

    @Test
    void build_recipientRefusedWhenItsRecordHasAnotherFingerprint() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");
            PartyKey recipient = makePartyKey(RECIPIENT_ID, recipientKeyPair);
            recipient.setFingerprint(tertiaryKeyPair.getPublicKeyFingerprint());

            PartyKey[] partyKeys = new PartyKey[] {makePartyKey(CREATOR_ID, creatorKeyPair), recipient};

            assertThatThrownBy(() -> builder.build(partyKeys))
                    .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                            .isEqualTo("FINGERPRINT_MISMATCH"));
        }
    }

    @Test
    void build_recipientCanDecryptWhatWasBuilt() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorKeyPair.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).withSubject("Hello").addTextFile("test.txt", "content");
            BuiltCapsa result = builder.build(createPartyKeys());

            DecryptedCapsa decrypted = CapsaDecryptor.decrypt(
                    TestHelpers.responseTree(result, CREATOR_ID, creatorKeyPair, RECIPIENT_ID),
                    recipientKeyPair.getPrivateKeyBundle(), null, result.getCapsa().getPackageId(),
                    RECIPIENT_ID, false);

            assertThat(decrypted.getSubject()).isEqualTo("Hello");
            assertThat(decrypted.getCreatorKeyFingerprint()).isEqualTo(creatorKeyPair.getPublicKeyFingerprint());
        }
    }

    // Helper Methods

    private PartyKey[] createPartyKeys() {
        return new PartyKey[]{
                makePartyKey(CREATOR_ID, creatorKeyPair),
                makePartyKey(RECIPIENT_ID, recipientKeyPair)
        };
    }

    private static PartyKey makePartyKey(String id, GeneratedKeyBundle keys) {
        return TestHelpers.createMockPartyKey(id, keys);
    }

    private static byte[] creatorMasterKey(BuiltCapsa built) {
        return CapsaDecryptor.decrypt(TestHelpers.localTree(built, CREATOR_ID, creatorKeyPair),
                creatorKeyPair.getPrivateKeyBundle(), null, built.getCapsa().getPackageId(), CREATOR_ID,
                true).getMasterKey();
    }

    private static KeychainEntry findEntry(BuiltCapsa result, String partyId) {
        for (KeychainEntry entry : result.getCapsa().getKeychain().getKeys()) {
            if (entry.getParty().equals(partyId)) {
                return entry;
            }
        }
        return null;
    }
}
