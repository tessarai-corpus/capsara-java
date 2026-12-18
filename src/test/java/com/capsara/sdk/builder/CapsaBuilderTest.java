package com.capsara.sdk.builder;

import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.MutableClock;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.crypto.HashProvider;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.services.KeyService;
import com.capsara.sdk.internal.utils.MimetypeLookup;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.KeychainEntry;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.RecipientKeyFingerprint;
import com.capsara.sdk.models.SystemLimits;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Tests for CapsaBuilder.
 */
class CapsaBuilderTest {

    private static final String CREATOR_ID = "party_creator_test123";
    private static final String RECIPIENT_ID = "party_recipient_test456";
    private static final String HEX64 = "[0-9a-f]{64}";
    private static final String OTHER_FINGERPRINT = "a".repeat(64);
    private static final ObjectMapper MAPPER = JsonMapper.getInstance();

    private static GeneratedKeyBundle creatorKeys;
    private static GeneratedKeyBundle recipientKeys;
    private static GeneratedKeyBundle delegateKeys;

    @BeforeAll
    static void setUp() {
        creatorKeys = SharedKeyFixture.getPrimaryKeyBundle();
        recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        delegateKeys = SharedKeyFixture.getTertiaryKeyBundle();
    }

    private static String creatorPrivate() {
        return creatorKeys.getPrivateKeyBundle();
    }

    // ---------------------------------------------------------------------------------------------------
    // Construction
    // ---------------------------------------------------------------------------------------------------

    @Test
    void constructorShouldRequireCreatorId() {
        assertThatThrownBy(() -> new CapsaBuilder(null, creatorPrivate(), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Creator ID");

        assertThatThrownBy(() -> new CapsaBuilder("", creatorPrivate(), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Creator ID");
    }

    @Test
    void constructorShouldRequirePrivateKey() {
        assertThatThrownBy(() -> new CapsaBuilder(CREATOR_ID, (String) null, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("private key");

        assertThatThrownBy(() -> new CapsaBuilder(CREATOR_ID, "", null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("private key");
    }

    @Test
    void constructorWithALoadedBundleShouldRequireBothArguments() {
        assertThatThrownBy(() -> new CapsaBuilder(CREATOR_ID, (LoadedPrivateKeyBundle) null, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("private key");

        LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(creatorPrivate());
        try {
            assertThatThrownBy(() -> new CapsaBuilder("", loaded, null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Creator ID");
        } finally {
            loaded.zero();
        }
    }

    @Test
    void constructorShouldNotLookAtTheBundleText() {
        // The text is validated when the capsa is built, so a builder can be made before the key is known good
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, "not a private key bundle", null)) {
            assertThat(builder).isNotNull();
        }
    }

    @Test
    void shouldRejectCreatorIdOver100Characters() {
        // The server refuses a party id over 100 characters; the builder refuses it before anything is encrypted
        assertThatThrownBy(() -> new CapsaBuilder("p".repeat(101), creatorPrivate(), null))
                .isInstanceOf(CapsaraException.class)
                .satisfies(e -> {
                    assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR");
                    assertThat(((CapsaraException) e).getStatusCode()).isZero();
                })
                .hasMessageContaining("Party ID (101 chars)");
        try (CapsaBuilder ok = new CapsaBuilder("p".repeat(100), creatorPrivate(), null)) {
            assertThat(ok).isNotNull();
        }
    }

    @Test
    void loadedBundleConstructor_doesNotOverwriteTheCallersBundle() {
        LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(creatorPrivate());
        try {
            byte[] mlKemBefore = loaded.getMlKemSeed().clone();
            byte[] ecdsaBefore = loaded.getEcdsaScalar().clone();
            try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, loaded, null)) {
                builder.withExpiration(OffsetDateTime.now().plusDays(30));
                builder.addRecipient(RECIPIENT_ID).addTextFile("a.txt", "content");

                BuiltCapsa built = builder.build(createPartyKeys());

                assertThat(built.getCapsa().getSignatures()).hasSize(2);
            }

            assertThat(loaded.getMlKemSeed()).isEqualTo(mlKemBefore).isNotEqualTo(new byte[mlKemBefore.length]);
            assertThat(loaded.getEcdsaScalar()).isEqualTo(ecdsaBefore).isNotEqualTo(new byte[ecdsaBefore.length]);
            assertThat(loaded.getFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
        } finally {
            loaded.zero();
        }
    }

    @Test
    void textBundleConstructor_doesNotKeepAZeroedBundleBetweenBuilds() {
        // A bundle loaded from text is loaded again for every build, so two builds from one builder both work
        try (CapsaBuilder builder = readyBuilder()) {
            assertThat(builder.build(createPartyKeys()).getCapsa().getSignatures()).hasSize(2);
            assertThat(builder.build(createPartyKeys()).getCapsa().getSignatures()).hasSize(2);
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // The built capsa
    // ---------------------------------------------------------------------------------------------------

    @Test
    void shouldBuildCapsaWithTextFile() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("test.txt", "Hello, World!")
                    .withSubject("Test Subject")
                    .withBody("Test Body");

            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(result).isNotNull();
            assertThat(result.getCapsa()).isNotNull();
            assertThat(result.getFiles()).hasSize(1);

            assertThat(result.getCapsa().getPackageId()).matches("capsa_[A-Za-z0-9_-]{22}");
            assertThat(result.getCapsa().getKeychain()).isNotNull();
            assertThat(result.getCapsa().getKeychain().getKeys()).hasSize(2);
            assertThat(result.getCapsa().getSignatures()).hasSize(2);

            assertThat(result.getCapsa().getEncryptedSubject()).isNotNull().isNotEmpty();
            assertThat(result.getCapsa().getSubjectIV()).isNotNull().isNotEmpty();
            assertThat(result.getCapsa().getSubjectAuthTag()).isNotNull().isNotEmpty();
            assertThat(result.getCapsa().getEncryptedBody()).isNotNull().isNotEmpty();
            assertThat(result.getCapsa().getBodyIV()).isNotNull().isNotEmpty();
            assertThat(result.getCapsa().getBodyAuthTag()).isNotNull().isNotEmpty();

            EncryptedFile fileMetadata = result.getCapsa().getFiles()[0];
            assertThat(fileMetadata.getFileId()).startsWith("file_").endsWith(".enc");
            assertThat(fileMetadata.getMimetype()).isEqualTo("text/plain");
            assertThat(fileMetadata.getHashAlgorithm()).isEqualTo("SHA-256");
        }
    }

    @Test
    void shouldBuildCapsaWithStructuredData() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            Map<String, Object> data = new HashMap<>();
            data.put("claimNumber", "CLM-12345");
            data.put("amount", 1500.50);
            data.put("approved", true);

            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("data.txt", "test")
                    .withStructured(data);

            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(result.getCapsa().getEncryptedStructured()).isNotNull().isNotEmpty();
            assertThat(result.getCapsa().getStructuredIV()).isNotNull().isNotEmpty();
            assertThat(result.getCapsa().getStructuredAuthTag()).isNotNull().isNotEmpty();
        }
    }

    @Test
    void withStructured_valueThatIsNotAnObject_isRefusedAsValidationError() throws Exception {
        // Structured data is a JSON object on the wire and every receiver refuses anything else
        String message = ParityVectors.load().get("structured").get("senderMessage").asText();
        Object[] values = {java.util.List.of(1, 2), "text", 5, Boolean.TRUE};
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withStructured("kept", 1);
            for (Object value : values) {
                assertThatThrownBy(() -> builder.withStructured(value))
                        .as(String.valueOf(value))
                        .isInstanceOf(CapsaraException.class)
                        .satisfies(e -> {
                            assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR");
                            assertThat(((CapsaraException) e).getStatusCode()).isZero();
                        })
                        .hasMessage(message);
            }
            assertThat(builder.getStructured()).containsOnlyKeys("kept");
        }
    }

    @Test
    void shouldBuildCapsaWithExpiration() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            OffsetDateTime expiration = OffsetDateTime.now(ZoneOffset.UTC).plusDays(7);

            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("test.txt", "content")
                    .withExpiration(expiration);

            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(result.getCapsa().getAccessControl()).isNotNull();
            assertThat(result.getCapsa().getAccessControl().getExpiresAt()).isNotNull();
        }
    }

    @Test
    void shouldWriteTheSharedWireFormForExpiresAt() throws Exception {
        JsonNode wire = ParityVectors.load().get("wire");
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("test.txt", "content")
                    .withExpiration(OffsetDateTime.parse(wire.get("expiration").get("instant").asText()));

            BuiltCapsa result = builder.build(createPartyKeys());

            assertThat(uploadJson(result).get("accessControl").get("expiresAt").asText())
                    .isEqualTo(wire.get("expiration").get("uploadText").asText());
        }
    }

    @Test
    void uploadData_hasTheShapeOfTheSuite() throws Exception {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addTextFile("a.txt", "content").withBody("body");
            PartyKey[] keys = createPartyKeys();

            BuiltCapsa built = builder.build(new PartyKey[] {keys[0], keys[1], delegateKey("party_ams", RECIPIENT_ID)});
            JsonNode upload = uploadJson(built);

            assertThat(upload.get("version").asText()).isEqualTo("3.0.0");
            assertThat(upload.get("suite").asText()).isEqualTo("CAPSARA-PQ1");
            assertThat(upload.get("keyCommitment").asText()).matches(HEX64);
            assertThat(built.getCapsa().getVersion()).isEqualTo("3.0.0");
            assertThat(built.getCapsa().getSuite()).isEqualTo("CAPSARA-PQ1");
            assertThat(built.getCapsa().getKeyCommitment()).matches(HEX64);

            JsonNode signatures = upload.get("signatures");
            assertThat(signatures.isArray()).isTrue();
            assertThat(signatures).hasSize(2);
            assertThat(signatures.get(0).get("algorithm").asText()).isEqualTo("ML-DSA-87");
            assertThat(signatures.get(0).get("signature").asText()).hasSize(6170);
            assertThat(signatures.get(1).get("algorithm").asText()).isEqualTo("ECDSA-P384-SHA384");
            assertThat(signatures.get(1).get("signature").asText()).hasSize(128);
            assertThat(signatures.get(0).size()).isEqualTo(2);
            assertThat(signatures.get(1).size()).isEqualTo(2);

            assertThat(upload.has("signature")).isFalse();
            assertThat(upload.has("deliveryPriority")).isFalse();
            assertThat(upload.get("keychain").has("algorithm")).isFalse();
            assertThat(upload.get("keychain").has("digests")).isFalse();
            assertThat(upload.has("creatorSigningKeys")).isFalse();
            assertThat(upload.has("creatorPublicKey")).isFalse();
        }
    }

    @Test
    void keychainEntries_haveTheSuiteMembersWithTheirLengths() throws Exception {
        Set<String> allowed = new HashSet<>(Arrays.asList(
                "party", "encryptedKey", "kemCiphertext", "iv", "salt", "fingerprint", "permissions", "actingFor"));
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();

            JsonNode upload = uploadJson(builder.build(
                    new PartyKey[] {keys[0], keys[1], delegateKey("party_ams", RECIPIENT_ID)}));

            JsonNode entries = upload.get("keychain").get("keys");
            assertThat(entries).hasSize(3);
            for (JsonNode entry : entries) {
                entry.fieldNames().forEachRemaining(name -> assertThat(allowed).contains(name));
                assertThat(entry.get("encryptedKey").asText()).hasSize(64);
                assertThat(entry.get("kemCiphertext").asText()).hasSize(2220);
                assertThat(entry.get("iv").asText()).hasSize(16);
                assertThat(entry.get("salt").asText()).hasSize(22);
                assertThat(entry.get("fingerprint").asText()).matches(HEX64);
            }
        }
    }

    @Test
    void keychainEntries_haveDistinctSaltsAndIvs() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();

            BuiltCapsa built = builder.build(new PartyKey[] {
                    keys[0], keys[1], delegateKey("party_ams", RECIPIENT_ID),
                    delegateKey("party_rater", RECIPIENT_ID)});

            Set<String> salts = new HashSet<>();
            Set<String> ivs = new HashSet<>();
            for (KeychainEntry entry : built.getCapsa().getKeychain().getKeys()) {
                salts.add(entry.getSalt());
                ivs.add(entry.getIv());
            }
            assertThat(salts).hasSize(4);
            assertThat(ivs).hasSize(4);
        }
    }

    @Test
    void entryFingerprints_areComputedFromTheBundles() {
        try (CapsaBuilder builder = readyBuilder()) {
            BuiltCapsa built = builder.build(createPartyKeys());

            Map<String, KeychainEntry> byParty = keychainByParty(built);

            assertThat(byParty.get(CREATOR_ID).getFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
            assertThat(byParty.get(RECIPIENT_ID).getFingerprint()).isEqualTo(recipientKeys.getPublicKeyFingerprint());
        }
    }

    @Test
    void recipientKeyFingerprints_mirrorTheKeychainInOrder() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();

            BuiltCapsa built = builder.build(new PartyKey[] {
                    keys[0], keys[1], delegateKey("party_ams", RECIPIENT_ID)});

            RecipientKeyFingerprint[] fingerprints = built.getRecipientKeyFingerprints();
            KeychainEntry[] entries = built.getCapsa().getKeychain().getKeys();
            assertThat(fingerprints).hasSize(entries.length).hasSize(3);
            for (int i = 0; i < entries.length; i++) {
                assertThat(fingerprints[i].getParty()).isEqualTo(entries[i].getParty());
                assertThat(fingerprints[i].getFingerprint()).isEqualTo(entries[i].getFingerprint());
            }
            assertThat(fingerprints[0].getFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
            assertThat(fingerprints[1].getFingerprint()).isEqualTo(recipientKeys.getPublicKeyFingerprint());
            assertThat(fingerprints[2].getFingerprint()).isEqualTo(delegateKeys.getPublicKeyFingerprint());
        }
    }

    @Test
    void emptySubjectAndBody_areOmitted() throws Exception {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.withSubject("").withBody("").addTextFile("a.txt", "content");

            BuiltCapsa built = builder.build(createPartyKeys());
            JsonNode upload = uploadJson(built);

            for (String member : new String[] {
                "encryptedSubject", "subjectIV", "subjectAuthTag", "encryptedBody", "bodyIV", "bodyAuthTag"}) {
                assertThat(upload.has(member)).as(member).isFalse();
            }
            DecryptedCapsa opened = openAs(built, RECIPIENT_ID, recipientKeys);
            assertThat(opened.getSubject()).isNull();
            assertThat(opened.getBody()).isNull();
        }
    }

    @Test
    void keyCommitment_isBoundToTheMasterKeyAndCapsaId() {
        try (CapsaBuilder builder = readyBuilder()) {
            BuiltCapsa built = builder.build(createPartyKeys());
            DecryptedCapsa opened = openAs(built, RECIPIENT_ID, recipientKeys);

            assertThat(com.capsara.sdk.internal.crypto.KeyWrap.keyCommitmentOf(
                    SdkAccess.results().masterKey(opened), built.getCapsa().getPackageId()))
                    .isEqualTo(built.getCapsa().getKeyCommitment());
            assertThat(com.capsara.sdk.internal.crypto.KeyWrap.keyCommitmentOf(
                    SdkAccess.results().masterKey(opened), TestHelpers.generateCapsaId()))
                    .isNotEqualTo(built.getCapsa().getKeyCommitment());
        }
    }

    @Test
    void shouldCompressLargeFiles() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            // Create a compressible file > 150 bytes
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 100; i++) {
                sb.append("This is repeated text for compression testing. ");
            }
            String content = sb.toString();

            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("large.txt", content);

            BuiltCapsa result = builder.build(createPartyKeys());

            EncryptedFile fileMetadata = result.getCapsa().getFiles()[0];
            assertThat(fileMetadata.getCompressed()).isTrue();
            assertThat(fileMetadata.getCompressionAlgorithm()).isEqualTo("gzip");
            assertThat(fileMetadata.getOriginalSize()).isEqualTo(content.getBytes(StandardCharsets.UTF_8).length);
            assertThat(fileMetadata.getSize()).isLessThan(fileMetadata.getOriginalSize());
        }
    }

    @Test
    void shouldNotCompressSmallFiles() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("small.txt", "tiny");

            BuiltCapsa result = builder.build(createPartyKeys());

            EncryptedFile fileMetadata = result.getCapsa().getFiles()[0];
            assertThat(fileMetadata.getCompressed()).isNull();
            assertThat(fileMetadata.getCompressionAlgorithm()).isNull();
            assertThat(fileMetadata.getOriginalSize()).isNull();
        }
    }

    @Test
    void incompressibleFile_isSentPlainWithNoCompressionMembers() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(TestHelpers.randomBytes(1024), "random.bin");

            EncryptedFile file = builder.build(createPartyKeys()).getCapsa().getFiles()[0];

            assertThat(file.getCompressed()).isNull();
            assertThat(file.getCompressionAlgorithm()).isNull();
            assertThat(file.getOriginalSize()).isNull();
            assertThat(file.getSize()).isEqualTo(1024);
        }
    }

    @Test
    void compressionDisabledOnTheFile_isSentPlain() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(FileInput.fromBytes("x".repeat(2000).getBytes(StandardCharsets.UTF_8), "x.txt")
                    .withoutCompression());

            EncryptedFile file = builder.build(createPartyKeys()).getCapsa().getFiles()[0];

            assertThat(file.getCompressed()).isNull();
            assertThat(file.getSize()).isEqualTo(2000);
        }
    }

    @Test
    void fileHash_isTheSha256OfTheUploadedBlob() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile("twelve bytes".getBytes(StandardCharsets.UTF_8), "a.txt");

            BuiltCapsa built = builder.build(createPartyKeys());

            EncryptedFile file = built.getCapsa().getFiles()[0];
            byte[] blob = built.getFiles()[0].getData();
            assertThat(file.getSize()).isEqualTo(blob.length).isEqualTo(12);
            assertThat(file.getHash()).isEqualTo(HashProvider.computeHash(blob)).matches(HEX64);
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Media types and file fields
    // ---------------------------------------------------------------------------------------------------

    @Test
    void mimetype_isNormalizedBeforeItIsSigned() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(FileInput.fromBytes(new byte[] {1}, "a.txt", "Text/Plain; charset=UTF-8"));
            builder.addFile(FileInput.fromBytes(new byte[] {2}, "b.pdf", "  APPLICATION/PDF\t"));

            EncryptedFile[] files = builder.build(createPartyKeys()).getCapsa().getFiles();

            assertThat(files[0].getMimetype()).isEqualTo("text/plain");
            assertThat(files[1].getMimetype()).isEqualTo("application/pdf");
        }
    }

    @Test
    void mimetype_bytesAndStreamsWithNoneGiven_areOctetStreamWhateverTheirName() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(new byte[] {1}, "report.pdf");
            builder.addFile(new byte[] {2}, "notes.md", null);
            builder.addFile(new byte[] {3}, "notes.md", "");
            builder.addFile(new java.io.ByteArrayInputStream(new byte[] {4}), "page.html", "");
            builder.addFile(new byte[] {5}, "report.pdf", "image/png");

            EncryptedFile[] files = builder.build(createPartyKeys()).getCapsa().getFiles();

            assertThat(files[0].getMimetype()).isEqualTo("application/octet-stream");
            assertThat(files[1].getMimetype()).isEqualTo("application/octet-stream");
            assertThat(files[2].getMimetype()).isEqualTo("application/octet-stream");
            assertThat(files[3].getMimetype()).isEqualTo("application/octet-stream");
            assertThat(files[4].getMimetype()).isEqualTo("image/png");
        }
    }

    @Test
    void mimetype_pathWithNoneGiven_isLookedUpFromItsFileName(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        java.nio.file.Path pdf = dir.resolve("report.PDF");
        java.nio.file.Path markdown = dir.resolve("a.b").resolve("notes.md");
        java.nio.file.Path unknown = dir.resolve("blob.zzzunknown");
        java.nio.file.Path bare = dir.resolve("README");
        java.nio.file.Files.createDirectories(markdown.getParent());
        for (java.nio.file.Path path : new java.nio.file.Path[] {pdf, markdown, unknown, bare}) {
            java.nio.file.Files.write(path, new byte[] {1, 2, 3});
        }
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(pdf.toString());
            builder.addFile(markdown.toString(), null, "");
            builder.addFile(unknown.toString());
            builder.addFile(bare.toString());
            builder.addFile(pdf.toString(), null, "image/png");

            EncryptedFile[] files = builder.build(createPartyKeys()).getCapsa().getFiles();

            assertThat(files[0].getMimetype()).isEqualTo("application/pdf");
            assertThat(files[1].getMimetype()).isEqualTo("text/markdown");
            assertThat(files[2].getMimetype()).isEqualTo("application/octet-stream");
            assertThat(files[3].getMimetype()).isEqualTo("application/octet-stream");
            assertThat(files[4].getMimetype()).isEqualTo("image/png");
        }
    }

    @Test
    void mimetypeThatIsNotAMediaType_isRefusedAtBuild() {
        for (String mimetype : new String[] {"not a media type", "text", "text/", "/plain", "; charset=utf-8",
            "text/plain\n", "*/*"}) {
            try (CapsaBuilder builder = readyBuilder()) {
                builder.addFile(FileInput.fromBytes(new byte[] {1}, "a.txt", mimetype));

                assertThatThrownBy(() -> builder.build(createPartyKeys()))
                        .as(mimetype)
                        .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "INVALID_MIMETYPE"))
                        .hasMessageContaining("MIME type of \"a.txt\" is not a valid media type");
            }
        }
    }

    @Test
    void normalizeMimeType_followsTheSignedForm() {
        assertThat(CapsaBuilder.normalizeMimeType("Text/Plain; charset=UTF-8")).isEqualTo("text/plain");
        assertThat(CapsaBuilder.normalizeMimeType("text/html;charset=utf-8;boundary=x")).isEqualTo("text/html");
        assertThat(CapsaBuilder.normalizeMimeType("text/plain ; charset=utf-8")).isEqualTo("text/plain");
        assertThat(CapsaBuilder.normalizeMimeType("\ttext/plain;")).isEqualTo("text/plain");
        assertThat(CapsaBuilder.normalizeMimeType("application/vnd.api+json")).isEqualTo("application/vnd.api+json");
        String[] malformed = {"", "text/pl ain", "text /plain", "text/caf\u00e9", ".text/plain", "text/plain/x"};
        for (String bad : malformed) {
            assertThat(CapsaBuilder.normalizeMimeType(bad)).as(bad).isNull();
        }
        String longest = "a".repeat(127) + "/" + "b".repeat(127);
        assertThat(CapsaBuilder.normalizeMimeType(longest)).isEqualTo(longest);
        assertThat(CapsaBuilder.normalizeMimeType("a".repeat(128) + "/b")).isNull();
        assertThat(CapsaBuilder.normalizeMimeType("text/plain; note=" + "x".repeat(300))).isEqualTo("text/plain");
    }

    @Test
    void shouldRejectMimetypeOver255Characters() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            FileInput tooLong = FileInput.fromBytes("a".getBytes(), "a.txt", "text/" + "x".repeat(251));
            assertThatThrownBy(() -> builder.addFile(tooLong))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR"))
                    .hasMessageContaining("MIME type (256 chars)");
            builder.addFile(FileInput.fromBytes("a".getBytes(), "a.txt", "text/" + "x".repeat(250)));
            assertThat(builder.getFileCount()).isEqualTo(1);
        }
    }

    @Test
    void shouldRejectTransformThatIsNeitherUrlNorReference() {
        String[] bad = {"not-a-reference", "@party_x", "@party x/id", "ftp://example.com/x"};
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            for (String transform : bad) {
                FileInput input = FileInput.fromBytes("a".getBytes(), "a.txt", "text/plain").withTransform(transform);
                assertThatThrownBy(() -> builder.addFile(input))
                        .as(transform)
                        .isInstanceOf(CapsaraException.class)
                        .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR"))
                        .hasMessageContaining("Transform must be");
            }
            builder.addFile(FileInput.fromBytes("a".getBytes(), "a.txt", "text/plain")
                    .withTransform("https://example.com/transform?x=1"));
            builder.addFile(FileInput.fromBytes("b".getBytes(), "b.txt", "text/plain")
                    .withTransform("@party_abc-1/tr_9"));
            assertThat(builder.getFileCount()).isEqualTo(2);

            FileInput tooLong = FileInput.fromBytes("c".getBytes(), "c.txt", "text/plain")
                    .withTransform("https://example.com/" + "x".repeat(2029));
            assertThat(builder.getFileCount()).isEqualTo(2);
            assertThatThrownBy(() -> builder.addFile(tooLong))
                    .isInstanceOf(CapsaraException.class)
                    .hasMessageContaining("Transform (2049 chars)");
        }
    }

    @Test
    void transformWithASpaceOrNonAsciiCharacter_isRefusedAtAddFile() {
        // A transform is signed, so it is printable ASCII with no space
        try (CapsaBuilder builder = readyBuilder()) {
            for (String transform : new String[] {"https://example.com/a b", "https://example.com/caf\u00e9",
                "https://example.com/\u65e5\u672c", "@party_x/id\u00e9"}) {
                FileInput input = FileInput.fromBytes(new byte[] {1}, "a.txt", "text/plain").withTransform(transform);

                assertThatThrownBy(() -> builder.addFile(input))
                        .as(transform)
                        .isInstanceOf(CapsaraException.class)
                        .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR"))
                        .hasMessageContaining("Transform");
            }
            assertThat(builder.getFileCount()).isZero();

            builder.addFile(FileInput.fromBytes(new byte[] {1}, "a.txt", "text/plain")
                    .withTransform("https://example.com/caf%C3%A9"));
            assertThat(builder.getFileCount()).isEqualTo(1);
        }
    }

    @Test
    void transform_isCarriedIntoTheFileEntry() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(FileInput.fromBytes(new byte[] {1}, "a.txt", "text/plain")
                    .withTransform("https://example.com/t?x=1"));

            EncryptedFile file = builder.build(createPartyKeys()).getCapsa().getFiles()[0];

            assertThat(file.getTransform()).isEqualTo("https://example.com/t?x=1");
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Recipients and delegates
    // ---------------------------------------------------------------------------------------------------

    @Test
    void shouldAllowRecipientToDecryptTheCapsa() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("secret.txt", "Secret content");

            BuiltCapsa result = builder.build(createPartyKeys());

            KeychainEntry recipientEntry = keychainByParty(result).get(RECIPIENT_ID);
            assertThat(recipientEntry).isNotNull();
            assertThat(recipientEntry.getEncryptedKey()).isNotNull().isNotEmpty();
            assertThat(recipientEntry.getKemCiphertext()).isNotNull().isNotEmpty();
            assertThat(recipientEntry.getPermissions()).containsExactly("read");
            assertThat(recipientEntry.getActingFor()).isNull();

            DecryptedCapsa opened = openAs(result, RECIPIENT_ID, recipientKeys);
            assertThat(SdkAccess.results().masterKey(opened)).hasSize(32);
            assertThat(decryptFile(result, 0, opened)).isEqualTo("Secret content");
        }
    }

    @Test
    void shouldDecryptSubjectBodyAndStructured() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("test.txt", "content")
                    .withSubject("Test Subject Line")
                    .withBody("This is the body content.")
                    .withStructured("claimId", "CLM-1");

            BuiltCapsa result = builder.build(createPartyKeys());
            DecryptedCapsa opened = openAs(result, RECIPIENT_ID, recipientKeys);

            assertThat(opened.getSubject()).isEqualTo("Test Subject Line");
            assertThat(opened.getBody()).isEqualTo("This is the body content.");
            assertThat(opened.getStructured()).containsEntry("claimId", "CLM-1");
        }
    }

    @Test
    void builtCapsa_opensForTheRecipientTheDelegateAndTheCreator_inResponseShape() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.withBody("body").withStructured("k", "v").addTextFile("a.txt", "x".repeat(600));
            PartyKey[] keys = createPartyKeys();
            BuiltCapsa built = builder.build(new PartyKey[] {keys[0], keys[1], delegateKey("party_ams", RECIPIENT_ID)});
            String id = built.getCapsa().getPackageId();

            DecryptedCapsa asRecipient = openAs(built, RECIPIENT_ID, recipientKeys);
            DecryptedCapsa asDelegate = openAs(built, "party_ams", delegateKeys);
            DecryptedCapsa asCreator = openAs(built, CREATOR_ID, creatorKeys);

            for (DecryptedCapsa opened : new DecryptedCapsa[] {asRecipient, asDelegate, asCreator}) {
                assertThat(opened.getId()).isEqualTo(id);
                assertThat(opened.getSubject()).isEqualTo("s");
                assertThat(opened.getBody()).isEqualTo("body");
                assertThat(opened.getStructured()).containsEntry("k", "v");
                assertThat(opened.getCreatorKeyFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
                assertThat(decryptFile(built, 0, opened)).isEqualTo("x".repeat(600));
            }
            assertThat(SdkAccess.results().masterKey(asRecipient)).isEqualTo(SdkAccess.results().masterKey(asCreator))
                    .isEqualTo(SdkAccess.results().masterKey(asDelegate));
            assertThat(asDelegate.getKeychain().getKeys()).hasSize(1);
            assertThat(asDelegate.getKeychain().getKeys()[0].getPermissions()).containsExactly("delegate");
            assertThat(asDelegate.getKeychain().getKeys()[0].getActingFor()).containsExactly(RECIPIENT_ID);
        }
    }

    @Test
    void builtCapsa_opensForTheRecipientTheDelegateAndTheCreator_locally() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.withBody("body");
            PartyKey[] keys = createPartyKeys();
            BuiltCapsa built = builder.build(new PartyKey[] {keys[0], keys[1], delegateKey("party_ams", RECIPIENT_ID)});
            String id = built.getCapsa().getPackageId();
            Object tree = TestHelpers.localTree(built, CREATOR_ID, creatorKeys);

            DecryptedCapsa asRecipient = CapsaDecryptor.decrypt(
                    tree, recipientKeys.getPrivateKeyBundle(), null, id, RECIPIENT_ID, true);
            DecryptedCapsa asDelegate = CapsaDecryptor.decrypt(
                    tree, delegateKeys.getPrivateKeyBundle(), null, id, "party_ams", true);
            DecryptedCapsa asCreator = CapsaDecryptor.decrypt(
                    tree, creatorPrivate(), null, id, CREATOR_ID, true);

            for (DecryptedCapsa opened : new DecryptedCapsa[] {asRecipient, asDelegate, asCreator}) {
                assertThat(opened.getSubject()).isEqualTo("s");
                assertThat(opened.getBody()).isEqualTo("body");
            }
        }
    }

    @Test
    void signatures_bindTheCreatorAndItsKeyFingerprint() {
        try (CapsaBuilder builder = readyBuilder()) {
            BuiltCapsa built = builder.build(createPartyKeys());
            String id = built.getCapsa().getPackageId();

            String fingerprint = CapsaDecryptor.verifyCreatorSignature(
                    TestHelpers.localTree(built, CREATOR_ID, creatorKeys), id, true);

            assertThat(fingerprint).isEqualTo(creatorKeys.getPublicKeyFingerprint());

            // The creator's party ID is signed, so the same capsa under another creator does not verify
            Object otherCreator = TestHelpers.localTree(built, "party_someone_else", creatorKeys);
            assertThatThrownBy(() -> CapsaDecryptor.verifyCreatorSignature(otherCreator, id, true))
                    .isInstanceOf(CapsaraCapsaException.class)
                    .satisfies(e -> assertThat(((CapsaraException) e).getCode())
                            .isEqualTo("SIGNATURE_VERIFICATION_FAILED"));
        }
    }

    @Test
    void addRecipient_takesSeveralAndCountsARepeatOnce() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.addRecipient(RECIPIENT_ID).addRecipient(RECIPIENT2_ID).addRecipient(RECIPIENT_ID);

            assertThat(builder.getRecipientIds()).containsExactly(RECIPIENT_ID, RECIPIENT2_ID);
        }
    }

    @Test
    void addRecipients_addsInOrderFromAnArrayOrAnIterable() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.addRecipients(RECIPIENT2_ID, RECIPIENT_ID, RECIPIENT2_ID);
            builder.addRecipients(java.util.List.of("party_third", RECIPIENT_ID));

            assertThat(builder.getRecipientIds()).containsExactly(RECIPIENT2_ID, RECIPIENT_ID, "party_third");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "  \t ", "\r\n", "\u00a0", "\u3000"})
    void addRecipient_refusesAnIdThatIsEmptyOrOnlyWhiteSpace(String partyId) {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipient(partyId)), "Party ID cannot be empty.");
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipients(RECIPIENT_ID, partyId)),
                    "Party ID cannot be empty.");
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipients(java.util.List.of(partyId))),
                    "Party ID cannot be empty.");
            assertThat(builder.getRecipientIds()).isEmpty();
        }
    }

    private static void assertPartyIdRefused(Throwable thrown, String message) {
        assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown;
        assertThat(error.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getDetails()).isEqualTo(java.util.Map.of("reason", "INVALID_PARTY_ID"));
        assertThat(error.getMessage()).isEqualTo(message);
    }

    @ParameterizedTest
    @ValueSource(strings = {" party_1 ", "party 1", "party.1", "party@example", "party/1", "a\nb"})
    void addRecipient_refusesAnIdWithAnotherCharacter_whiteSpaceAroundOthersIncluded(String partyId) {
        String message = "Party ID must contain only the characters A-Z, a-z, 0-9, \"_\" and \"-\".";
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipient(partyId)), message);
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipients(RECIPIENT_ID, partyId)), message);
            assertThat(builder.getRecipientIds()).isEmpty();
        }
    }

    @Test
    void addRecipient_refusesANonAsciiLetter() {
        String message = "Party ID must contain only the characters A-Z, a-z, 0-9, \"_\" and \"-\".";
        String partyId = "part" + (char) 0xE9;
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipient(partyId)), message);
            assertThat(builder.getRecipientIds()).isEmpty();
        }
    }

    @Test
    void addRecipient_refusesAnIdOver100Characters_andAcceptsExactly100() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipient("a".repeat(101))),
                    "Party ID (101 chars) exceeds server limit of 100 chars.");
            assertPartyIdRefused(catchThrowable(() -> builder.addRecipients(RECIPIENT_ID, "a".repeat(101))),
                    "Party ID (101 chars) exceeds server limit of 100 chars.");
            assertThat(builder.getRecipientIds()).isEmpty();

            builder.addRecipient("a".repeat(100));

            assertThat(builder.getRecipientIds()).containsExactly("a".repeat(100));
        }
    }

    @Test
    void addRecipients_addsNothingWhenOneIdIsInvalid() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.addRecipient(RECIPIENT_ID);

            assertThatThrownBy(() -> builder.addRecipients(RECIPIENT2_ID, ""))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR"));
            assertThatThrownBy(() -> builder.addRecipients(java.util.List.of(RECIPIENT2_ID, "x".repeat(101))))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR"));
            assertThat(builder.getRecipientIds()).containsExactly(RECIPIENT_ID);
        }
    }

    // ---- recipients and their delegates ----

    private static final String RECIPIENT2_ID = "party_recipient2_test789";

    private CapsaBuilder severalRecipients(String... recipients) {
        CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null);
        builder.withExpiration(OffsetDateTime.now().plusDays(30));
        builder.addRecipients(recipients).withSubject("s");
        return builder;
    }

    private PartyKey recipientRecord(String id) {
        return TestHelpers.createMockPartyKey(id, recipientKeys);
    }

    @Test
    void severalRecipients_eachGetsAnEntryAndASharedDelegateActsForBothInOrderAdded() {
        try (CapsaBuilder builder = severalRecipients(RECIPIENT2_ID, RECIPIENT_ID)) {
            PartyKey[] keys = {
                    createPartyKeys()[0],
                    recipientRecord(RECIPIENT_ID),
                    recipientRecord(RECIPIENT2_ID),
                    delegateKey("party_ams", RECIPIENT_ID, RECIPIENT2_ID),
                    delegateKey("party_rater", RECIPIENT_ID),
            };

            BuiltCapsa built = builder.build(keys);

            Map<String, KeychainEntry> byParty = keychainByParty(built);
            assertThat(built.getCapsa().getKeychain().getKeys()).extracting(KeychainEntry::getParty)
                    .containsExactly(CREATOR_ID, RECIPIENT_ID, RECIPIENT2_ID, "party_ams", "party_rater");
            assertThat(byParty.get(RECIPIENT_ID).getPermissions()).containsExactly("read");
            assertThat(byParty.get(RECIPIENT2_ID).getPermissions()).containsExactly("read");
            assertThat(byParty.get("party_ams").getPermissions()).containsExactly("delegate");
            assertThat(byParty.get("party_ams").getActingFor()).containsExactly(RECIPIENT2_ID, RECIPIENT_ID);
            assertThat(byParty.get("party_rater").getActingFor()).containsExactly(RECIPIENT_ID);
            assertThat(openAs(built, "party_ams", delegateKeys).getSubject()).isEqualTo("s");
        }
    }

    @Test
    void severalRecipients_aRecipientThatIsAlsoAnotherOnesDelegateIsWrittenAsARecipient() {
        try (CapsaBuilder builder = severalRecipients(RECIPIENT_ID, RECIPIENT2_ID)) {
            PartyKey second = recipientRecord(RECIPIENT2_ID);
            second.setIsDelegate(new String[] {RECIPIENT_ID});

            BuiltCapsa built = builder.build(new PartyKey[] {createPartyKeys()[0], recipientRecord(RECIPIENT_ID),
                    second});

            KeychainEntry entry = keychainByParty(built).get(RECIPIENT2_ID);
            assertThat(entry.getPermissions()).containsExactly("read");
            assertThat(entry.getActingFor()).isNull();
        }
    }

    @Test
    void severalRecipientsWithTheCreatorAmongThem_leaveTheCreatorsDelegatesOut() {
        try (CapsaBuilder builder = severalRecipients(CREATOR_ID, RECIPIENT_ID)) {
            PartyKey[] keys = {
                    createPartyKeys()[0],
                    recipientRecord(RECIPIENT_ID),
                    delegateKey("party_creator_ams", CREATOR_ID),
                    delegateKey("party_recipient_ams", RECIPIENT_ID),
            };

            BuiltCapsa built = builder.build(keys);

            assertThat(built.getCapsa().getKeychain().getKeys()).extracting(KeychainEntry::getParty)
                    .containsExactly(CREATOR_ID, RECIPIENT_ID, "party_recipient_ams");
            assertThat(keychainByParty(built).get(CREATOR_ID).getPermissions()).isEmpty();
        }
    }

    @Test
    void severalRecipients_theCreatorCanBeADelegateOfARecipient() {
        try (CapsaBuilder builder = severalRecipients(RECIPIENT_ID, RECIPIENT2_ID)) {
            PartyKey creator = createPartyKeys()[0];
            creator.setIsDelegate(new String[] {RECIPIENT2_ID});

            BuiltCapsa built = builder.build(new PartyKey[] {creator, recipientRecord(RECIPIENT_ID),
                    recipientRecord(RECIPIENT2_ID)});

            KeychainEntry entry = keychainByParty(built).get(CREATOR_ID);
            assertThat(entry.getPermissions()).containsExactly("delegate");
            assertThat(entry.getActingFor()).containsExactly(RECIPIENT2_ID);
        }
    }

    @Test
    void severalRecipients_theFirstOneWithNoRecordIsNamed() {
        try (CapsaBuilder builder = severalRecipients(RECIPIENT_ID, "party_missing_a", "party_missing_b")) {
            PartyKey[] keys = {createPartyKeys()[0], recipientRecord(RECIPIENT_ID)};

            Throwable thrown = catchThrowable(() -> builder.build(keys));

            assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
            assertThat(((CapsaraException) thrown).getCode()).isEqualTo("RECIPIENT_KEY_NOT_FOUND");
            assertThat(((CapsaraException) thrown).getDetails()).isEqualTo(Map.of("partyId", "party_missing_a"));
        }
    }

    @Test
    void severalRecipients_withoutCreatorAccessIsRefusedWhenTheCreatorIsOneOfThem() {
        try (CapsaBuilder builder = severalRecipients(RECIPIENT_ID, CREATOR_ID)) {
            builder.withoutCreatorAccess();

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "CREATOR_IS_RECIPIENT"));
        }
    }

    @Test
    void severalRecipients_withoutCreatorAccessLeavesTheCreatorOut() {
        try (CapsaBuilder builder = severalRecipients(RECIPIENT_ID, RECIPIENT2_ID)) {
            builder.withoutCreatorAccess();

            BuiltCapsa built = builder.build(new PartyKey[] {createPartyKeys()[0], recipientRecord(RECIPIENT_ID),
                    recipientRecord(RECIPIENT2_ID)});

            assertThat(built.getCapsa().getKeychain().getKeys()).extracting(KeychainEntry::getParty)
                    .containsExactly(RECIPIENT_ID, RECIPIENT2_ID);
        }
    }

    @Test
    void shouldBuildSelfSendWithCreatorsDelegates() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(CREATOR_ID).addTextFile("test.txt", "content");

            PartyKey[] keys = createPartyKeys();
            BuiltCapsa result = builder.build(new PartyKey[] {
                    keys[0],
                    keys[1],
                    delegateKey("party_creator_ams", CREATOR_ID),
                    delegateKey("party_recipient_ams", RECIPIENT_ID),
            });

            Map<String, KeychainEntry> byParty = keychainByParty(result);
            assertThat(byParty.keySet()).containsExactlyInAnyOrder(CREATOR_ID, "party_creator_ams");

            KeychainEntry creator = byParty.get(CREATOR_ID);
            assertThat(creator.getEncryptedKey()).isNotEmpty();
            assertThat(creator.getActingFor()).isNull();

            KeychainEntry delegate = byParty.get("party_creator_ams");
            assertThat(delegate.getPermissions()).containsExactly("delegate");
            assertThat(delegate.getActingFor()).containsExactly(CREATOR_ID);
            assertThat(delegate.getEncryptedKey()).isNotEmpty();
        }
    }

    @Test
    void shouldBuildSelfSendWithOnlyCreatorWhenItHasNoDelegates() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(CREATOR_ID).addTextFile("test.txt", "content").withSubject("self");

            BuiltCapsa result = builder.build(createPartyKeys());

            KeychainEntry[] entries = result.getCapsa().getKeychain().getKeys();
            assertThat(entries).hasSize(1);
            assertThat(entries[0].getParty()).isEqualTo(CREATOR_ID);
            assertThat(entries[0].getEncryptedKey()).isNotEmpty();
            assertThat(entries[0].getActingFor()).isNull();
            assertThat(openAs(result, CREATOR_ID, creatorKeys).getSubject()).isEqualTo("self");
        }
    }

    @Test
    void shouldAllowCreatorAsDelegateOfPrincipal() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");

            PartyKey[] keys = createPartyKeys();
            keys[0].setIsDelegate(new String[] {RECIPIENT_ID});
            BuiltCapsa result = builder.build(keys);

            KeychainEntry creator = keychainByParty(result).get(CREATOR_ID);
            assertThat(creator.getPermissions()).containsExactly("delegate");
            assertThat(creator.getActingFor()).containsExactly(RECIPIENT_ID);
            assertThat(SdkAccess.results().masterKey(openAs(result, CREATOR_ID, creatorKeys))).hasSize(32);
        }
    }

    @Test
    void shouldScopeDelegatesToPrincipal() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");

            PartyKey[] keys = createPartyKeys();
            BuiltCapsa result = builder.build(new PartyKey[] {
                    keys[0],
                    keys[1],
                    delegateKey("party_shared_delegate", "party_other", RECIPIENT_ID),
                    delegateKey("party_other_delegate", "party_other"),
                    delegateKey("party_creator_delegate", CREATOR_ID),
            });

            Map<String, KeychainEntry> byParty = keychainByParty(result);
            assertThat(byParty.keySet())
                    .containsExactlyInAnyOrder(CREATOR_ID, RECIPIENT_ID, "party_shared_delegate");
            assertThat(byParty.get("party_shared_delegate").getActingFor()).containsExactly(RECIPIENT_ID);
        }
    }

    @Test
    void shouldTreatPrincipalAsPrincipalEvenIfItIsADelegateOfAnotherParty() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");

            PartyKey[] keys = createPartyKeys();
            keys[1].setIsDelegate(new String[] {"party_other"});
            BuiltCapsa result = builder.build(keys);

            KeychainEntry principal = keychainByParty(result).get(RECIPIENT_ID);
            assertThat(principal.getPermissions()).containsExactly("read");
            assertThat(principal.getActingFor()).isNull();
            assertThat(principal.getEncryptedKey()).isNotEmpty();
        }
    }

    @Test
    void shouldBuildValidKeychainForPrincipalAndItsDelegates() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("test.txt", "content");

            PartyKey[] keys = createPartyKeys();
            BuiltCapsa result = builder.build(new PartyKey[] {
                    keys[0],
                    keys[1],
                    delegateKey("party_ams", RECIPIENT_ID),
                    delegateKey("party_rater", RECIPIENT_ID),
            });

            KeychainEntry[] entries = result.getCapsa().getKeychain().getKeys();
            Map<String, KeychainEntry> byParty = keychainByParty(result);
            // Each party appears once
            assertThat(byParty).hasSize(entries.length).hasSize(4);

            KeychainEntry principal = byParty.get(RECIPIENT_ID);
            assertThat(principal.getEncryptedKey()).isNotEmpty();
            assertThat(principal.getActingFor()).isNull();

            for (String delegateId : new String[] {"party_ams", "party_rater"}) {
                KeychainEntry delegate = byParty.get(delegateId);
                assertThat(delegate.getPermissions()).containsExactly("delegate");
                assertThat(delegate.getActingFor()).containsExactly(RECIPIENT_ID);
                assertThat(delegate.getEncryptedKey()).isNotEmpty();
                assertThat(delegate.getKemCiphertext()).isNotEmpty();
            }
        }
    }

    @Test
    void shouldKeepEachCapsaToItsOwnPrincipalWhenBuildersSharePartyKeys() {
        // sendCapsasAsync fetches keys once for a whole batch, so each builder sees
        // the other capsas' recipients and delegates too
        String vendorId = "party_vendor";
        PartyKey[] keys = createPartyKeys();
        PartyKey vendorKey = delegateKey(vendorId);
        PartyKey[] shared = new PartyKey[] {
                keys[0],
                keys[1],
                vendorKey,
                delegateKey("party_ams", RECIPIENT_ID),
                delegateKey("party_vendor_system", vendorId),
                delegateKey("party_shared", RECIPIENT_ID, vendorId),
        };

        try (CapsaBuilder toAgent = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null);
             CapsaBuilder toVendor = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            toAgent.withExpiration(OffsetDateTime.now().plusDays(30))
                    .addRecipient(RECIPIENT_ID).addTextFile("a.txt", "a");
            toVendor.withExpiration(OffsetDateTime.now().plusDays(30))
                    .addRecipient(vendorId).addTextFile("v.txt", "v");

            Map<String, KeychainEntry> agent = keychainByParty(toAgent.build(shared));
            Map<String, KeychainEntry> vendor = keychainByParty(toVendor.build(shared));

            assertThat(agent.keySet())
                    .containsExactlyInAnyOrder(CREATOR_ID, RECIPIENT_ID, "party_ams", "party_shared");
            assertThat(agent.get("party_shared").getActingFor()).containsExactly(RECIPIENT_ID);

            assertThat(vendor.keySet())
                    .containsExactlyInAnyOrder(CREATOR_ID, vendorId, "party_vendor_system", "party_shared");
            assertThat(vendor.get("party_shared").getActingFor()).containsExactly(vendorId);
        }
    }

    @Test
    void creatorEntry_isBuiltFromLocalKeysAndPlacedFirstWhenTheRecordsHoldNone() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();

            BuiltCapsa built = builder.build(new PartyKey[] {keys[1], delegateKey("party_ams", RECIPIENT_ID)});

            KeychainEntry[] entries = built.getCapsa().getKeychain().getKeys();
            assertThat(entries).extracting(KeychainEntry::getParty)
                    .containsExactly(CREATOR_ID, RECIPIENT_ID, "party_ams");
            assertThat(entries[0].getFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
            assertThat(entries[0].getPermissions()).isEmpty();
            assertThat(built.getRecipientKeyFingerprints()[0].getParty()).isEqualTo(CREATOR_ID);
            assertThat(openAs(built, CREATOR_ID, creatorKeys).getSubject()).isEqualTo("s");
        }
    }

    @Test
    void creatorEntry_staysInRecordPositionWhenARecordExists() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();

            BuiltCapsa built = builder.build(new PartyKey[] {keys[1], keys[0]});

            assertThat(built.getCapsa().getKeychain().getKeys()).extracting(KeychainEntry::getParty)
                    .containsExactly(RECIPIENT_ID, CREATOR_ID);
        }
    }

    @Test
    void delegatedRecipient_hasNoKeyAndItsDelegatesDo() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30)).withSubject("s");
            RecipientConfig delegated = new RecipientConfig();
            delegated.setPartyId(RECIPIENT_ID);
            delegated.setPermissions(new String[0]);
            builder.setRecipient(delegated);
            PartyKey[] keys = createPartyKeys();

            BuiltCapsa built = builder.build(new PartyKey[] {keys[0], keys[1], delegateKey("party_ams", RECIPIENT_ID)});

            Map<String, KeychainEntry> byParty = keychainByParty(built);
            KeychainEntry recipient = byParty.get(RECIPIENT_ID);
            assertThat(recipient.getEncryptedKey()).isEmpty();
            assertThat(recipient.getKemCiphertext()).isEmpty();
            assertThat(recipient.getPermissions()).isEmpty();
            assertThat(recipient.getSalt()).hasSize(22);
            assertThat(recipient.getFingerprint()).isEqualTo(recipientKeys.getPublicKeyFingerprint());
            assertThat(byParty.get("party_ams").getEncryptedKey()).hasSize(64);
            assertThat(byParty.get("party_ams").getActingFor()).containsExactly(RECIPIENT_ID);

            assertThat(openAs(built, "party_ams", delegateKeys).getSubject()).isEqualTo("s");
            assertThatThrownBy(() -> openAs(built, RECIPIENT_ID, recipientKeys))
                    .isInstanceOf(CapsaraCapsaException.class)
                    .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("NO_ENCRYPTED_KEY"));
        }
    }

    @Test
    void duplicateActingForOnTheRecipient_isAValidationError() {
        try (CapsaBuilder builder = readyBuilder()) {
            RecipientConfig recipient = new RecipientConfig(RECIPIENT_ID, "read");
            recipient.setActingFor(new String[] {"party_x", "party_x"});
            builder.setRecipient(recipient);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> {
                        assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR");
                        assertThat(((CapsaraException) e).getStatusCode()).isZero();
                    })
                    .hasMessage(Suite.DUPLICATE_VALUE_MESSAGE);
        }
    }

    @Test
    void duplicatePermission_isAValidationError() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.setRecipient(new RecipientConfig(RECIPIENT_ID, "read", "read"));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR"))
                    .hasMessage(Suite.DUPLICATE_VALUE_MESSAGE);
        }
    }

    @Test
    void delegateNamingTheRecipientTwiceOrAlongsideOthers_actsForTheRecipientOnce() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            PartyKey twice = delegateKey("party_ams", RECIPIENT_ID, RECIPIENT_ID);
            PartyKey mixed = delegateKey("party_rater", "party_other", RECIPIENT_ID, "party_other", RECIPIENT_ID);

            BuiltCapsa built = builder.build(new PartyKey[] {keys[0], keys[1], twice, mixed});

            Map<String, KeychainEntry> byParty = keychainByParty(built);
            assertThat(built.getCapsa().getKeychain().getKeys()).extracting(KeychainEntry::getParty)
                    .containsExactly(CREATOR_ID, RECIPIENT_ID, "party_ams", "party_rater");
            assertThat(byParty.get("party_ams").getActingFor()).containsExactly(RECIPIENT_ID);
            assertThat(byParty.get("party_rater").getActingFor()).containsExactly(RECIPIENT_ID);
            assertThat(openAs(built, "party_ams", delegateKeys).getSubject()).isEqualTo("s");
        }
    }

    @Test
    void selfSendWithNoPartyRecords_buildsTheCreatorEntryFromTheLocalKeys() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(CREATOR_ID).withSubject("self");

            BuiltCapsa built = builder.build(new PartyKey[0]);

            assertPlainCreatorEntryOnly(built);
            assertThat(openAs(built, CREATOR_ID, creatorKeys).getSubject()).isEqualTo("self");
        }
    }

    @Test
    void selfSendWithOnlyOtherPartiesRecords_buildsTheCreatorEntryFromTheLocalKeys() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(CREATOR_ID).withSubject("self");

            BuiltCapsa built = builder.build(new PartyKey[] {createPartyKeys()[1]});

            assertPlainCreatorEntryOnly(built);
            assertThat(openAs(built, CREATOR_ID, creatorKeys).getSubject()).isEqualTo("self");
        }
    }

    @Test
    void selfSendWhereTheCreatorRecordListsItselfAsDelegate_stillGivesThePlainCreatorEntry() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(CREATOR_ID).withSubject("self");
            PartyKey creatorRecord = createPartyKeys()[0];
            creatorRecord.setIsDelegate(new String[] {CREATOR_ID});

            BuiltCapsa built = builder.build(new PartyKey[] {creatorRecord});

            assertPlainCreatorEntryOnly(built);
            assertThat(openAs(built, CREATOR_ID, creatorKeys).getSubject()).isEqualTo("self");
        }
    }

    @Test
    void recipientOtherThanTheCreatorWithNoRecords_isRecipientKeyNotFound() {
        try (CapsaBuilder builder = readyBuilder()) {
            Throwable thrown = catchThrowable(() -> builder.build(new PartyKey[0]));

            assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
            assertThat(((CapsaraException) thrown).getCode()).isEqualTo("RECIPIENT_KEY_NOT_FOUND");
        }
    }

    @Test
    void creatorAsDelegateOfTheRecipient_hasOneEntryAtItsRecordPosition() {
        // Once with the creator's record first, once after the recipient's
        for (int order = 0; order < 2; order++) {
            try (CapsaBuilder builder = readyBuilder()) {
                PartyKey[] keys = createPartyKeys();
                keys[0].setIsDelegate(new String[] {RECIPIENT_ID});
                PartyKey[] records = order == 0 ? new PartyKey[] {keys[0], keys[1]}
                        : new PartyKey[] {keys[1], keys[0]};

                BuiltCapsa built = builder.build(records);

                KeychainEntry[] entries = built.getCapsa().getKeychain().getKeys();
                String[] expectedOrder = order == 0 ? new String[] {CREATOR_ID, RECIPIENT_ID}
                        : new String[] {RECIPIENT_ID, CREATOR_ID};
                assertThat(entries).extracting(KeychainEntry::getParty).containsExactly(expectedOrder);
                KeychainEntry creator = keychainByParty(built).get(CREATOR_ID);
                assertThat(creator.getPermissions()).containsExactly("delegate");
                assertThat(creator.getActingFor()).containsExactly(RECIPIENT_ID);
                assertThat(creator.getFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
                assertThat(creator.getEncryptedKey()).hasSize(64);
                assertThat(keychainByParty(built).get(RECIPIENT_ID).getPermissions()).containsExactly("read");
                assertThat(openAs(built, CREATOR_ID, creatorKeys).getSubject()).isEqualTo("s");
            }
        }
    }

    @Test
    void keychainOverTheServerLimit_isRefusedBeforeEncryption() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            PartyKey[] many = new PartyKey[101];
            many[0] = keys[0];
            many[1] = keys[1];
            for (int i = 2; i < many.length; i++) {
                many[i] = delegateKey("party_delegate_" + i, RECIPIENT_ID);
            }

            assertThatThrownBy(() -> builder.build(many))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "TOO_MANY_KEYCHAIN_ENTRIES"));
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Limits, close and the fluent API
    // ---------------------------------------------------------------------------------------------------

    @Test
    void shouldEnforceFileLimits() {
        SystemLimits limits = limits(1024 * 1024, 2, 10 * 1024 * 1024);

        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), limits)) {
            builder.addTextFile("file1.txt", "content1")
                    .addTextFile("file2.txt", "content2");

            assertThatThrownBy(() -> builder.addTextFile("file3.txt", "content3"))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "TOO_MANY_FILES", null))
                    .hasMessageContaining("max: 2");
        }
    }

    @Test
    void shouldEnforceFileSizeLimit() {
        SystemLimits limits = limits(50, 10, 10 * 1024 * 1024);

        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), limits)) {
            assertThatThrownBy(() -> builder.addTextFile("large.txt",
                    "This content is definitely more than 50 bytes long!!!"))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "FILE_TOO_LARGE", null))
                    .hasMessageContaining("exceeds maximum size");
        }
    }

    @Test
    void totalSizeOverTheLimit_isRefusedAtBuild() {
        SystemLimits limits = limits(1024 * 1024, 10, 100);
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), limits)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30)).addRecipient(RECIPIENT_ID);
            builder.addFile(TestHelpers.randomBytes(80), "a.bin");
            builder.addFile(TestHelpers.randomBytes(80), "b.bin");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "ENVELOPE_TOO_LARGE", null));
        }
    }

    @Test
    void everyBuildHasAMasterKeyOfItsOwn() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(30));
            BuiltCapsa first = builder.build(createPartyKeys());
            BuiltCapsa second = builder.build(createPartyKeys());

            DecryptedCapsa openedFirst = openAs(first, RECIPIENT_ID, recipientKeys);
            DecryptedCapsa openedSecond = openAs(second, RECIPIENT_ID, recipientKeys);

            assertThat(SdkAccess.results().masterKey(openedFirst))
                    .isNotEqualTo(SdkAccess.results().masterKey(openedSecond));
            assertThat(first.getCapsa().getKeyCommitment()).isNotEqualTo(second.getCapsa().getKeyCommitment());
            assertThat(first.getCapsa().getPackageId()).isNotEqualTo(second.getCapsa().getPackageId());
            assertThat(first.getCapsa().getKeychain().getKeys()[1].getEncryptedKey())
                    .isNotEqualTo(second.getCapsa().getKeychain().getKeys()[1].getEncryptedKey());
        }
    }

    @Test
    void partyRecordsThatRepeatAParty_areRefusedAsInvalidResponseWithThePartyId() {
        PartyKey recipient = TestHelpers.createMockPartyKey(RECIPIENT_ID, recipientKeys);
        PartyKey creator = TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeys);
        PartyKey delegate = delegateKey("party_delegate", RECIPIENT_ID);
        for (Object[] c : new Object[][] {
            {new PartyKey[] {creator, recipient, recipient}, RECIPIENT_ID},
            {new PartyKey[] {creator, creator, recipient}, CREATOR_ID},
            {new PartyKey[] {creator, recipient, delegate, delegate}, "party_delegate"},
        }) {
            try (CapsaBuilder builder = clockedBuilder(null)) {
                builder.withExpiration(NOW.plusDays(30));

                CapsaraException error = (CapsaraException) catchThrowable(() -> builder.build((PartyKey[]) c[0]));

                assertThat(error).isNotNull();
                assertThat(error.getCode()).isEqualTo("INVALID_RESPONSE");
                assertThat(error.getStatusCode()).isZero();
                assertThat(error.getMessage()).isEqualTo(KeyService.INVALID_PARTY_KEYS_RESPONSE_MESSAGE);
                assertThat(error.getDetails()).isEqualTo(Map.of("partyId", c[1]));
            }
        }
    }

    @Test
    void subjectBodyOrStructuredDataWithAnUnpairedSurrogate_isRefusedAtTheCallThatSetsIt() {
        String[] bad = {"a\ud800b", "\udc00", "tail\ud83d", "\ude00\ud83d"};
        for (String text : bad) {
            try (CapsaBuilder builder = clockedBuilder(null)) {
                Throwable[] thrown = {
                    catchThrowable(() -> builder.withSubject(text)),
                    catchThrowable(() -> builder.withSubject(text)),
                    catchThrowable(() -> builder.withBody(text)),
                    catchThrowable(() -> builder.withBody(text)),
                    catchThrowable(() -> builder.withStructured("k", text)),
                    catchThrowable(() -> builder.withStructured(text, "v")),
                    catchThrowable(() -> builder.withStructured(Map.of("k", Map.of("n", java.util.List.of(text))))),
                    catchThrowable(() -> builder.withStructured((Object) Map.of("k", text))),
                };
                for (Throwable one : thrown) {
                    assertThat(one).as(text).isExactlyInstanceOf(CapsaraException.class);
                    assertThat(((CapsaraException) one).getCode()).isEqualTo("VALIDATION_ERROR");
                    assertThat(((CapsaraException) one).getStatusCode()).isZero();
                }
            }
        }
    }

    @Test
    void fileNameChangedToHoldAnUnpairedSurrogateAfterItWasAdded_isRefusedAtBuild() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(30));
            FileInput input = FileInput.fromBytes(new byte[] {1}, "ok.bin", "application/octet-stream");
            builder.addFile(input);
            input.setFilename("x\ud800.bin");

            Throwable thrown = catchThrowable(() -> builder.build(createPartyKeys()));

            assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
            assertThat(((CapsaraException) thrown).getCode()).isEqualTo("VALIDATION_ERROR");
        }
    }

    @Test
    void fileNameWithAnUnpairedSurrogate_isRefusedWhenTheFileIsAdded() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            Throwable thrown = catchThrowable(() -> builder.addFile(new byte[] {1}, "a\ud800.bin"));

            assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
            assertThat(((CapsaraException) thrown).getCode()).isEqualTo("VALIDATION_ERROR");
        }
    }

    @Test
    void subjectBodyAndFileNameWithPairedSurrogates_surviveTheRoundTrip() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(30));
            builder.withSubject("subject \ud83d\ude00").withBody("body \ud83d\ude00");
            builder.addFile(new byte[] {1}, "file-\ud83d\ude00.bin");

            BuiltCapsa built = builder.build(createPartyKeys());
            DecryptedCapsa opened = openAs(built, RECIPIENT_ID, recipientKeys);

            assertThat(opened.getSubject()).isEqualTo("subject \ud83d\ude00");
            assertThat(opened.getBody()).isEqualTo("body \ud83d\ude00");
        }
    }

    @Test
    void recipientPermissionsOutsideTheRoleTable_areInvalidPermissions() {
        for (String[] permissions : new String[][] {{"admin"}, {"read", "delegate"}, {"delegate"}, {"READ"},
            {"read", "admin"}, {""}}) {
            try (CapsaBuilder builder = clockedBuilder(null)) {
                builder.withExpiration(NOW.plusDays(30));
                RecipientConfig recipient = new RecipientConfig();
                recipient.setPartyId(RECIPIENT_ID);
                recipient.setPermissions(permissions);
                builder.setRecipient(recipient);

                assertThatThrownBy(() -> builder.build(createPartyKeys()))
                        .as(Arrays.toString(permissions))
                        .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_PERMISSIONS", null));
            }
        }
    }

    @Test
    void recipientPermissionsOfARole_areAccepted() {
        for (String[] permissions : new String[][] {{"read"}, {}}) {
            try (CapsaBuilder builder = clockedBuilder(null)) {
                builder.withExpiration(NOW.plusDays(30));
                RecipientConfig recipient = new RecipientConfig();
                recipient.setPartyId(RECIPIENT_ID);
                recipient.setPermissions(permissions);
                builder.setRecipient(recipient);

                assertThat(builder.build(createPartyKeys())).as(Arrays.toString(permissions)).isNotNull();
            }
        }
    }

    @Test
    void duplicatePermissionsAreRefusedBeforeTheirContent() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(30));
            builder.setRecipient(new RecipientConfig(RECIPIENT_ID, "admin", "admin"));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", null));
        }
    }

    @Test
    void structuredDataAlone_isContent_andMetadataAlone_isNot() {
        try (CapsaBuilder withStructured = clockedBuilder(null); CapsaBuilder metadataOnly = clockedBuilder(null)) {
            withStructured.withExpiration(NOW.plusDays(30));
            withStructured.withSubject("");
            withStructured.withStructured("claim", "C-1");
            metadataOnly.withExpiration(NOW.plusDays(30));
            metadataOnly.withSubject("");
            CapsaMetadata metadataOnlyMetadata = metadataOnly.getMetadata();
            metadataOnlyMetadata.setLabel("only a label");
            metadataOnly.withMetadata(metadataOnlyMetadata);

            BuiltCapsa built = withStructured.build(createPartyKeys());

            assertThat(built.getCapsa().getEncryptedStructured()).isNotEmpty();
            assertThat(built.getCapsa().getEncryptedSubject()).isNull();
            assertThatThrownBy(() -> metadataOnly.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "NO_CONTENT", null))
                    .hasMessage("This capsa has no content: it needs a file, a subject, a body or structured data.");
        }
    }

    @Test
    void fileExpiryTooFar_isInvalidFileExpirationWithItsReason() {
        try (CapsaBuilder builder = clockedBuilder(30d)) {
            builder.withExpiration(NOW.plusDays(30));
            builder.addFile(FileInput.fromBytes(new byte[] {1}, "a.bin").withExpiration(NOW.plusDays(31)));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_FILE_EXPIRATION",
                            "FILE_EXPIRATION_TOO_FAR"));
        }
    }

    @Test
    void metadataLimits_countUtf16CodeUnits() {
        try (CapsaBuilder atLimit = clockedBuilder(null); CapsaBuilder over = clockedBuilder(null)) {
            atLimit.withExpiration(NOW.plusDays(30));
            over.withExpiration(NOW.plusDays(30));
            // 256 characters of two code units each is 512 code units; 257 is 514
            CapsaMetadata atLimitMetadata = atLimit.getMetadata();
            atLimitMetadata.setLabel("\ud83d\ude00".repeat(256));
            atLimit.withMetadata(atLimitMetadata);
            CapsaMetadata overMetadata = over.getMetadata();
            overMetadata.setLabel("\ud83d\ude00".repeat(257));
            over.withMetadata(overMetadata);

            assertThat(atLimit.build(createPartyKeys())).isNotNull();
            assertThatThrownBy(() -> over.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "METADATA_LABEL_TOO_LONG"));
        }
    }

    @Test
    void invalidStatedPermissions_areRefused_evenOnASelfSend() {
        for (String[] permissions : new String[][] {{"admin"}, {"read", "delegate"}}) {
            try (CapsaBuilder selfSend = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
                // An expiry and content, so permissions are what the build refuses
                selfSend.withExpiration(OffsetDateTime.now(ZoneOffset.UTC).plusDays(30));
                selfSend.addTextFile("a.txt", "content");
                RecipientConfig recipient = new RecipientConfig();
                recipient.setPartyId(CREATOR_ID);
                recipient.setPermissions(permissions);
                selfSend.setRecipient(recipient);

                assertThatThrownBy(() -> selfSend.build(createPartyKeys()))
                        .as(Arrays.toString(permissions))
                        .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_PERMISSIONS", null));
            }
        }
    }

    @Test
    void validStatedPermissions_areIgnoredOnASelfSend_andTheCreatorEntryIsEmpty() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.setClock(FIXED_CLOCK);
            builder.withExpiration(NOW.plusDays(30));
            builder.withSubject("s");
            RecipientConfig recipient = new RecipientConfig();
            recipient.setPartyId(CREATOR_ID);
            recipient.setPermissions(new String[] {"read"});
            builder.setRecipient(recipient);

            BuiltCapsa built = builder.build(new PartyKey[0]);

            assertThat(built.getCapsa().getKeychain().getKeys()).hasSize(1);
            assertThat(built.getCapsa().getKeychain().getKeys()[0].getParty()).isEqualTo(CREATOR_ID);
            assertThat(built.getCapsa().getKeychain().getKeys()[0].getPermissions()).isEmpty();
        }
    }

    private static Map<String, Object> nestedObjects(int containers) {
        Map<String, Object> innermost = new HashMap<>();
        innermost.put("leaf", "x");
        Map<String, Object> current = innermost;
        for (int i = 1; i < containers; i++) {
            Map<String, Object> outer = new HashMap<>();
            outer.put("n", current);
            current = outer;
        }
        return current;
    }

    @Test
    void structuredDataNestedDeeperThan64_isRefusedAtTheCallThatSetsIt() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            // 64 containers, the object that holds the value included, is allowed
            builder.withStructured("k", nestedObjects(63));
            builder.withStructured(nestedObjects(64));
            builder.withStructured(new HashMap<>(nestedObjects(64)));
            builder.withStructured("arrays", java.util.List.of(java.util.List.of(java.util.List.of("x"))));

            for (Runnable call : new Runnable[] {
                () -> builder.withStructured("k", nestedObjects(64)),
                () -> builder.withStructured(nestedObjects(65)),
                () -> builder.withStructured(new HashMap<String, Object>(nestedObjects(65))),
            }) {
                Throwable thrown = catchThrowable(call::run);

                assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
                TestHelpers.assertRefusedWith(thrown, "VALIDATION_ERROR", "STRUCTURED_TOO_DEEP");
            }
        }
    }

    @Test
    void subjectAndFileNameOverTheirCaps_areValidationErrorsWithTheirReason() {
        try (CapsaBuilder subject = clockedBuilder(null); CapsaBuilder name = clockedBuilder(null)) {
            subject.withExpiration(NOW.plusDays(30));
            subject.withSubject("s".repeat(60_000));
            name.withExpiration(NOW.plusDays(30));
            name.addFile(new byte[] {1}, "f".repeat(1_600) + ".txt");

            assertThatThrownBy(() -> subject.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "SUBJECT_TOO_LARGE"));
            assertThatThrownBy(() -> name.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "FILENAME_TOO_LONG"));
        }
    }

    @Test
    void withoutCreatorAccess_theRecipientOpensTheCapsaAndTheSenderCannot() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(30));
            builder.withBody("for the recipient only").withoutCreatorAccess();

            BuiltCapsa built = builder.build(createPartyKeys());

            KeychainEntry[] keys = built.getCapsa().getKeychain().getKeys();
            assertThat(keys).hasSize(1);
            assertThat(keys[0].getParty()).isEqualTo(RECIPIENT_ID);
            assertThat(keys[0].getEncryptedKey()).isNotEmpty();
            assertThat(keys[0].getPermissions()).containsExactly("read");
            assertThat(keys[0].getActingFor()).isNull();
            assertThat(built.getRecipientKeyFingerprints()).extracting(RecipientKeyFingerprint::getParty)
                    .containsExactly(RECIPIENT_ID);
            // The sender still signs: both signatures are the creator's
            assertThat(built.getCapsa().getSignatures()).hasSize(2);
            assertThat(openAs(built, RECIPIENT_ID, recipientKeys).getBody()).isEqualTo("for the recipient only");

            Throwable thrown = catchThrowable(() -> openAs(built, CREATOR_ID, creatorKeys));

            assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
            assertThat(((CapsaraException) thrown).getCode()).isEqualTo("NOT_IN_KEYCHAIN");
        }
    }

    @Test
    void withoutCreatorAccess_theCreatorRecordIsNotUsed_notEvenAsADelegate() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(30));
            builder.withoutCreatorAccess();
            PartyKey creatorRecord = TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeys);
            creatorRecord.setIsDelegate(new String[] {RECIPIENT_ID});
            // A record of the creator that is not even valid is never looked at
            PartyKey brokenCreatorRecord = TestHelpers.createMockPartyKey(CREATOR_ID, recipientKeys);
            PartyKey recipientRecord = TestHelpers.createMockPartyKey(RECIPIENT_ID, recipientKeys);

            BuiltCapsa withDelegateRecord = builder.build(new PartyKey[] {creatorRecord, recipientRecord});
            BuiltCapsa withBrokenRecord = builder.build(new PartyKey[] {brokenCreatorRecord, recipientRecord});
            BuiltCapsa withNoRecord = builder.build(new PartyKey[] {recipientRecord});

            for (BuiltCapsa built : new BuiltCapsa[] {withDelegateRecord, withBrokenRecord, withNoRecord}) {
                assertThat(built.getCapsa().getKeychain().getKeys()).extracting(KeychainEntry::getParty)
                        .containsExactly(RECIPIENT_ID);
            }
        }
    }

    @Test
    void withoutCreatorAccess_onASelfSend_isRefusedAfterThePermissionsRow() {
        try (CapsaBuilder selfSend = clockedBuilder(null); CapsaBuilder adminSelfSend = clockedBuilder(null)) {
            for (CapsaBuilder builder : new CapsaBuilder[] {selfSend, adminSelfSend}) {
                builder.withExpiration(NOW.plusDays(30));
                builder.withoutCreatorAccess();
            }
            selfSend.setRecipient(new RecipientConfig(CREATOR_ID, "read"));
            adminSelfSend.setRecipient(new RecipientConfig(CREATOR_ID, "admin"));

            assertThatThrownBy(() -> selfSend.build(new PartyKey[0]))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "CREATOR_IS_RECIPIENT"));
            assertThatThrownBy(() -> adminSelfSend.build(new PartyKey[0]))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_PERMISSIONS", null));
        }
    }

    @Test
    void withoutTheOption_aSelfSendStillBuilds() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(30));
            builder.setRecipient(new RecipientConfig(CREATOR_ID, "read"));

            assertThat(builder.build(new PartyKey[0]).getCapsa().getKeychain().getKeys()).hasSize(1);
        }
    }

    @Test
    void shouldBeDisposableAndClearMasterKey() {
        CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null);
        builder.withExpiration(OffsetDateTime.now().plusDays(30));
        builder.addTextFile("test.txt", "content");

        builder.close();
        // A second close is harmless
        builder.close();

        assertThatThrownBy(() -> builder.build(createPartyKeys()))
                .isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                .hasMessage("This builder was released and cannot be used: create a new one.")
                .satisfies(e -> assertThat(((com.capsara.sdk.exceptions.CapsaraException) e).getCode())
                        .isEqualTo("BUILDER_RELEASED"));
    }

    @Test
    void shouldSupportFluentApi() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            CapsaBuilder returned = builder
                    .addRecipient(RECIPIENT_ID)
                    .withSubject("Subject")
                    .withBody("Body")
                    .withStructured("key", "value")
                    .addTextFile("test.txt", "content")
                    .withExpiration(OffsetDateTime.now().plusDays(1));

            assertThat(returned).isSameAs(builder);
        }
    }

    @Test
    void shouldAddJsonFile() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            Map<String, Object> data = new HashMap<>();
            data.put("name", "Test");
            data.put("value", 42);

            builder.addRecipient(RECIPIENT_ID)
                    .addJsonFile("data.json", data);

            BuiltCapsa result = builder.build(createPartyKeys());

            EncryptedFile fileMetadata = result.getCapsa().getFiles()[0];
            assertThat(fileMetadata.getMimetype()).isEqualTo("application/json");
        }
    }

    @Test
    void metadata_isCarriedAndRelatedPackagesKeepTheirOrder() {
        String first = TestHelpers.generateCapsaId();
        String second = "capsa_" + "b".repeat(20) + "_-";
        try (CapsaBuilder builder = readyBuilder()) {
            CapsaMetadata builderMetadata = builder.getMetadata();
            builderMetadata.setLabel("Claim 42");
            builderMetadata.setTags(new String[] {"a", "b"});
            builderMetadata.setNotes("note");
            builderMetadata.setRelatedPackages(new String[] {first, second});
            builder.withMetadata(builderMetadata);

            BuiltCapsa built = builder.build(createPartyKeys());

            assertThat(built.getCapsa().getMetadata().getLabel()).isEqualTo("Claim 42");
            assertThat(built.getCapsa().getMetadata().getTags()).containsExactly("a", "b");
            assertThat(built.getCapsa().getMetadata().getRelatedPackages()).containsExactly(first, second);
            assertThat(openAs(built, RECIPIENT_ID, recipientKeys).getMetadata().getRelatedPackages())
                    .containsExactly(first, second);
        }
    }

    @Test
    void relatedPackageThatIsNotACapsaId_isAValidationError() {
        String valid = TestHelpers.generateCapsaId();
        for (String related : new String[] {"pkg_123", "capsa_short",
            "Capsa_" + "A".repeat(22), "capsa_" + "A".repeat(21) + "|"}) {
            try (CapsaBuilder builder = readyBuilder()) {
                CapsaMetadata builderMetadata = builder.getMetadata();
                builderMetadata.setRelatedPackages(new String[] {valid, related});
                builder.withMetadata(builderMetadata);

                assertThatThrownBy(() -> builder.build(createPartyKeys()))
                        .as(related)
                        .isInstanceOf(CapsaraException.class)
                        .satisfies(e -> {
                            assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR");
                            assertThat(((CapsaraException) e).getStatusCode()).isZero();
                        })
                        .hasMessageContaining("is not a capsa ID");
            }
        }
    }

    @Test
    void relatedPackageLongerThanACapsaId_isTooLong() {
        try (CapsaBuilder builder = readyBuilder()) {
            CapsaMetadata builderMetadata = builder.getMetadata();
            builderMetadata.setRelatedPackages(new String[] {"capsa_" + "A".repeat(23)});
            builder.withMetadata(builderMetadata);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR",
                            "RELATED_PACKAGE_TOO_LONG"));
        }
    }

    @Test
    void selfSend_statedPermissionsMustBeRead_andAreThenIgnored() {
        for (String[] permissions : new String[][] {{}, {"admin"}, {"delegate"}}) {
            try (CapsaBuilder builder = clockedBuilder(null)) {
                builder.withExpiration(NOW.plusDays(30));
                RecipientConfig recipient = new RecipientConfig();
                recipient.setPartyId(CREATOR_ID);
                recipient.setPermissions(permissions);
                builder.setRecipient(recipient);

                assertThatThrownBy(() -> builder.build(new PartyKey[0]))
                        .as(Arrays.toString(permissions))
                        .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_PERMISSIONS", null));
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Expiration
    // ---------------------------------------------------------------------------------------------------

    /**
     * Only a login answer gives a builder its creator ID, so no caller can do this. The failure has no code of
     * its own: a send reports it as BUILD_FAILED with no reason.
     */
    @Test
    void aCreatorIdThatIsNotAPartyId_cannotBeSignedFor() {
        try (CapsaBuilder builder = new CapsaBuilder("bad|id", creatorPrivate(), null)) {
            builder.addRecipient(createPartyKeys()[1].getId());
            builder.withSubject("s");
            builder.withExpiration(OffsetDateTime.now().plusDays(30));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .isInstanceOf(com.capsara.sdk.internal.crypto.Digests.CanonicalException.class);
        }
    }

    @Test
    void shouldRejectBuildWithNoRecipient() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addTextFile("test.txt", "content");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertBuildFailed(e, "NO_RECIPIENT"))
                    .hasMessage("Capsa has no recipient. Call addRecipient() with the party this capsa is sent to.");
        }
    }

    @Test
    void shouldRejectBuildWithNoContent() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "NO_CONTENT", null));
        }
    }

    @Test
    void shouldRejectBuildWithNoExpiration() {
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), null)) {
            builder.addRecipient(RECIPIENT_ID).addTextFile("a.txt", "a");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "EXPIRATION_REQUIRED"))
                    .hasMessageContaining("withExpiration()");
        }
    }

    @Test
    void fileExpiry_sendsTheMinuteRoundedUtcValueThatWasChecked() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.setClock(FIXED_CLOCK);
            OffsetDateTime capsaExpiry = OffsetDateTime.parse("2026-12-01T10:00:00Z");
            builder.withExpiration(capsaExpiry);
            builder.addFile(FileInput.fromBytes(new byte[] {1, 2, 3}, "a.bin")
                    .withExpiration(OffsetDateTime.parse("2026-12-01T12:00:30.5+02:00")));

            BuiltCapsa built = builder.build(createPartyKeys());

            String sent = built.getFiles()[0].getMetadata().getExpiresAt();
            assertThat(OffsetDateTime.parse(sent).toInstant()).isEqualTo(capsaExpiry.toInstant());
            assertThat(sent).endsWith("Z");
        }
    }

    @Test
    void fileWithUnreadablePathAtBuild_isFileReadFailed() throws Exception {
        java.nio.file.Path temp = java.nio.file.Files.createTempFile("capsa", ".bin");
        java.nio.file.Files.write(temp, new byte[] {1, 2, 3});
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(temp.toString());
            java.nio.file.Files.delete(temp);

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertBuildFailed(e, "FILE_READ_FAILED"));
        }
    }

    @Test
    void fileExpiry_afterTheCapsaOnceRounded_isRejected() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.setClock(FIXED_CLOCK);
            builder.withExpiration(OffsetDateTime.parse("2026-12-01T10:00:00Z"));
            builder.addFile(FileInput.fromBytes(new byte[] {1, 2, 3}, "a.bin")
                    .withExpiration(OffsetDateTime.parse("2026-12-01T10:01:00Z")));

            // A file expiry later than the capsa's is INVALID_FILE_EXPIRATION, the server's code for it
            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_FILE_EXPIRATION", null));
        }
    }

    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-11-09T12:00:30Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(NOW.toInstant(), ZoneOffset.UTC);

    private CapsaBuilder clockedBuilder(Double maxExpirationDays) {
        SystemLimits limits = limits(50L * 1024 * 1024, 500, 1024L * 1024 * 1024);
        if (maxExpirationDays != null) {
            limits.setMaxExpirationDays(maxExpirationDays);
        }
        CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivate(), limits);
        builder.setClock(FIXED_CLOCK);
        builder.addRecipient(RECIPIENT_ID).withSubject("s");
        return builder;
    }

    private void assertExpiryRefused(CapsaBuilder builder, String reason) {
        assertThatThrownBy(() -> builder.build(createPartyKeys()))
                .satisfies(e -> {
                    if ("FILE_EXPIRATION_TOO_FAR".equals(reason)) {
                        TestHelpers.assertRefusedWith(e, "INVALID_FILE_EXPIRATION", reason);
                    } else {
                        TestHelpers.assertBuildFailed(e, reason);
                    }
                });
    }

    @Test
    void expiryInsideTheCurrentMinute_isInThePast_nextMinuteIsAccepted() {
        try (CapsaBuilder past = clockedBuilder(null); CapsaBuilder next = clockedBuilder(null)) {
            next.withExpiration(OffsetDateTime.parse("2026-11-09T12:01:00Z"));

            assertThatThrownBy(() -> past.withExpiration(OffsetDateTime.parse("2026-11-09T12:00:45Z")))
                    .hasMessage("Expiration 2026-11-09T12:00:00.000Z is in the past. "
                            + "Set an expiration after the current time.")
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_EXPIRATION", "EXPIRATION_IN_PAST"));
            assertThat(next.build(createPartyKeys())).isNotNull();
        }
    }

    @Test
    void expiryPastTheDefaultWindow_isTooFar_exactlyTheWindowIsAccepted() {
        try (CapsaBuilder far = clockedBuilder(null); CapsaBuilder edge = clockedBuilder(null)) {
            edge.withExpiration(NOW.plusDays(3650));

            assertThatThrownBy(() -> far.withExpiration(NOW.plusDays(3651)))
                    .hasMessageContaining("is more than 3650 days in the future. "
                            + "The latest allowed expiration is 3650 days from now.")
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "EXPIRATION_TOO_FAR", null));
            assertThat(edge.build(createPartyKeys())).isNotNull();
        }
    }

    @Test
    void advertisedWindow_isApplied() {
        try (CapsaBuilder far = clockedBuilder(30d); CapsaBuilder near = clockedBuilder(30d)) {
            near.withExpiration(NOW.plusDays(29));

            assertThatThrownBy(() -> far.withExpiration(NOW.plusDays(31)))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "EXPIRATION_TOO_FAR", null));
            assertThat(near.build(createPartyKeys())).isNotNull();
        }
    }

    @ParameterizedTest
    @ValueSource(doubles = {0, -5, Double.NaN, Double.POSITIVE_INFINITY})
    void nonPositiveOrNonFiniteWindow_fallsBackTo3650Days(double days) {
        try (CapsaBuilder builder = clockedBuilder(days)) {
            builder.withExpiration(NOW.plusDays(3000));

            assertThat(builder.build(createPartyKeys())).isNotNull();
        }
        try (CapsaBuilder builder = clockedBuilder(days)) {
            assertThatThrownBy(() -> builder.withExpiration(NOW.plusDays(3651)))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "EXPIRATION_TOO_FAR", null));
        }
    }

    @Test
    void fileInThePast_isInvalidFileExpiration() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            builder.withExpiration(NOW.plusDays(10));
            builder.addFile(FileInput.fromBytes(new byte[] {1}, "a.bin")
                    .withExpiration(NOW.minusDays(1)));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .hasMessage("Expiration for \"a.bin\" (2026-11-08T12:00:00.000Z) is in the past. "
                            + "Set an expiration after the current time.")
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_FILE_EXPIRATION", null));
        }
    }

    @Test
    void filePastTheWindow_isFileExpirationTooFarBeforeOutlivesCapsa() {
        try (CapsaBuilder builder = clockedBuilder(30d)) {
            builder.withExpiration(NOW.plusDays(10));
            builder.addFile(FileInput.fromBytes(new byte[] {1}, "a.bin")
                    .withExpiration(NOW.plusDays(40)));

            assertExpiryRefused(builder, "FILE_EXPIRATION_TOO_FAR");
        }
    }

    @Test
    void expiryChecks_runBeforeTheRecipientKeyCheck() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            MutableClock clock = new MutableClock(NOW.toInstant());
            builder.setClock(clock);
            builder.withExpiration(NOW.plusDays(1));
            clock.advance(Duration.ofDays(2));
            PartyKey[] onlyCreator = {createPartyKeys()[0]};

            assertThatThrownBy(() -> builder.build(onlyCreator))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_EXPIRATION", "EXPIRATION_IN_PAST"));
        }
    }

    @Test
    void limitsResponse_readsMaxExpirationDays() throws Exception {
        SystemLimits limits = MAPPER.readValue("{\"maxExpirationDays\":30}", SystemLimits.class);

        assertThat(limits.getMaxExpirationDays()).isEqualTo(30d);
        assertThat(SystemLimits.DEFAULT.getMaxExpirationDays()).isEqualTo(3650d);
    }

    @Test
    void tooFarMessage_printsFractionalDaysLikeJs() {
        try (CapsaBuilder builder = clockedBuilder(0.0001)) {
            assertThatThrownBy(() -> builder.withExpiration(OffsetDateTime.parse("2026-11-09T12:02:00Z")))
                    .hasMessage("Expiration 2026-11-09T12:02:00.000Z is more than 0.0001 days in the future. "
                            + "The latest allowed expiration is 0.0001 days from now.");
        }
    }

    @Test
    void tooFarMessage_printsYearsAbove9999LikeToIsoString() {
        try (CapsaBuilder builder = clockedBuilder(null)) {
            assertThatThrownBy(() -> builder.withExpiration(OffsetDateTime.parse("+12000-01-02T03:04:00Z")))
                    .hasMessageStartingWith("Expiration +012000-01-02T03:04:00.000Z is more than 3650 days");
        }
    }

    @Test
    void hugeWindow_doesNotOverflow_andAcceptsAFarExpiry() {
        try (CapsaBuilder builder = clockedBuilder(1e300)) {
            builder.withExpiration(OffsetDateTime.parse("+12000-01-02T03:04:00Z"));

            assertThat(builder.build(createPartyKeys())).isNotNull();
        }
    }

    @ParameterizedTest
    @CsvSource({
            "3650, 3650", "0.0001, 0.0001", "12345678.5, 12345678.5", "1.5, 1.5", "0.5, 0.5",
            "0.000001, 0.000001", "0.0000001, 1e-7", "1e21, 1e+21", "1e20, 100000000000000000000",
            "1.25e-10, 1.25e-10", "1e300, 1e+300", "123456789012345680000, 123456789012345680000"})
    void formatDays_matchesJsNumberToString(double value, String expected) {
        assertThat(CapsaBuilder.formatDays(value)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({
            "2026-11-09T12:00:00Z, 2026-11-09T12:00:00.000Z",
            "0001-01-01T00:00:00Z, 0001-01-01T00:00:00.000Z",
            "9999-12-31T23:59:59.999Z, 9999-12-31T23:59:59.999Z",
            "+10000-01-01T00:00:00Z, +010000-01-01T00:00:00.000Z",
            "+275760-09-13T00:00:00Z, +275760-09-13T00:00:00.000Z",
            "-0001-06-01T00:00:00Z, -000001-06-01T00:00:00.000Z",
            "2026-11-09T14:00:00+02:00, 2026-11-09T12:00:00.000Z"})
    void formatMillis_matchesToIsoString(String input, String expected) {
        assertThat(CapsaBuilder.formatMillis(OffsetDateTime.parse(input))).isEqualTo(expected);
    }

    // ---------------------------------------------------------------------------------------------------
    // Refusals and their order
    // ---------------------------------------------------------------------------------------------------

    @Test
    void recipientWithoutKey_keepsItsOwnCodeWithoutReason() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] onlyCreator = {createPartyKeys()[0]};

            Throwable thrown = catchThrowable(() -> builder.build(onlyCreator));

            assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
            CapsaraException ex = (CapsaraException) thrown;
            assertThat(ex.getCode()).isEqualTo("RECIPIENT_KEY_NOT_FOUND");
            assertThat(ex.getMessage()).isEqualTo("Recipient " + RECIPIENT_ID + " has no registered public key bundle");
            assertThat(ex.getDetails()).isEqualTo(Map.of("partyId", RECIPIENT_ID));
        }
    }

    @Test
    void recipientRecordWithoutABundle_failsWithRecipientKeyNotFound() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            keys[1].setPublicKeyBundle(null);

            assertThatThrownBy(() -> builder.build(keys))
                    .isInstanceOf(CapsaraCapsaException.class)
                    .extracting(e -> ((CapsaraException) e).getCode())
                    .isEqualTo("RECIPIENT_KEY_NOT_FOUND");
        }
    }

    @Test
    void delegateWithoutABundle_failsWithInvalidPublicKey() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey delegate = new PartyKey();
            delegate.setId("party_delegate_nokey");
            delegate.setFingerprint(OTHER_FINGERPRINT);
            delegate.setIsDelegate(new String[] {RECIPIENT_ID});
            PartyKey[] keys = createPartyKeys();

            Throwable thrown = catchThrowable(() -> builder.build(new PartyKey[] {keys[0], keys[1], delegate}));

            assertKeyRefusal(thrown, "INVALID_PUBLIC_KEY", "party_delegate_nokey");
        }
    }

    @Test
    void recipientBundleThatIsNotValid_failsWithInvalidPublicKey() {
        PublicKeyBundle good = recipientKeys.getPublicKeyBundle();
        PublicKeyBundle truncated = new PublicKeyBundle(
                cut(good.getMlKem1024PublicKey()), good.getEcdhP384PublicKey(),
                good.getMlDsa87PublicKey(), good.getEcdsaP384PublicKey());
        ObjectNode withExtra = MAPPER.valueToTree(good);
        withExtra.put("extra", "x");
        ObjectNode otherSuite = MAPPER.valueToTree(good);
        otherSuite.put("suite", "CAPSARA-PQ2");
        ObjectNode missing = MAPPER.valueToTree(good);
        missing.remove("mlDsa87PublicKey");

        for (PublicKeyBundle bundle : new PublicKeyBundle[] {truncated, PublicKeyBundle.fromJson(withExtra),
            PublicKeyBundle.fromJson(otherSuite), PublicKeyBundle.fromJson(missing),
            PublicKeyBundle.fromJson(MAPPER.getNodeFactory().textNode("not a bundle"))}) {
            try (CapsaBuilder builder = readyBuilder()) {
                PartyKey[] keys = createPartyKeys();
                keys[1].setPublicKeyBundle(bundle);

                Throwable thrown = catchThrowable(() -> builder.build(keys));

                assertKeyRefusal(thrown, "INVALID_PUBLIC_KEY", RECIPIENT_ID);
            }
        }
    }

    @Test
    void recipientStatedFingerprintThatIsNotTheBundles_failsWithFingerprintMismatch() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            keys[1].setFingerprint(OTHER_FINGERPRINT);

            Throwable thrown = catchThrowable(() -> builder.build(keys));

            assertKeyRefusal(thrown, "FINGERPRINT_MISMATCH", RECIPIENT_ID);
        }
    }

    @Test
    void unusableBundle_isReportedBeforeAWrongStatedFingerprint() {
        PublicKeyBundle good = recipientKeys.getPublicKeyBundle();
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            keys[1].setPublicKeyBundle(new PublicKeyBundle(good.getMlKem1024PublicKey(), good.getEcdhP384PublicKey(),
                    cut(good.getMlDsa87PublicKey()), good.getEcdsaP384PublicKey()));
            keys[1].setFingerprint(OTHER_FINGERPRINT);

            Throwable thrown = catchThrowable(() -> builder.build(keys));

            assertKeyRefusal(thrown, "INVALID_PUBLIC_KEY", RECIPIENT_ID);
        }
    }

    @Test
    void recordWithoutAFingerprint_isInvalidResponseWithThePartyId() {
        for (String missing : new String[] {null, ""}) {
            try (CapsaBuilder builder = readyBuilder()) {
                PartyKey[] keys = createPartyKeys();
                keys[1].setFingerprint(missing);

                Throwable thrown = catchThrowable(() -> builder.build(keys));

                assertThat(thrown).isInstanceOf(CapsaraException.class);
                CapsaraException ex = (CapsaraException) thrown;
                assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
                assertThat(ex.getStatusCode()).isZero();
                assertThat(ex.getMessage()).isEqualTo(KeyService.INVALID_PARTY_KEYS_RESPONSE_MESSAGE);
                assertThat(ex.getDetails()).isEqualTo(Map.of("partyId", RECIPIENT_ID));
            }
        }
    }

    @Test
    void recordWithoutAFingerprint_isReportedBeforeAnUnusableBundle() {
        PublicKeyBundle good = recipientKeys.getPublicKeyBundle();
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            keys[1].setPublicKeyBundle(new PublicKeyBundle(cut(good.getMlKem1024PublicKey()),
                    good.getEcdhP384PublicKey(), good.getMlDsa87PublicKey(), good.getEcdsaP384PublicKey()));
            keys[1].setFingerprint("");

            assertThatThrownBy(() -> builder.build(keys))
                    .isInstanceOf(CapsaraException.class)
                    .extracting(e -> ((CapsaraException) e).getCode())
                    .isEqualTo("INVALID_RESPONSE");
        }
    }

    @Test
    void creatorPrivateBundleThatIsNotValid_failsWithInvalidPrivateKey() {
        String[] bad = {"plain text", "{}", "[]", MAPPER.valueToTree(creatorKeys.getPublicKeyBundle()).toString()};
        for (String text : bad) {
            try (CapsaBuilder builder = readyBuilder(text)) {
                Throwable thrown = catchThrowable(() -> builder.build(createPartyKeys()));

                assertKeyRefusal(thrown, "INVALID_PRIVATE_KEY", CREATOR_ID);
            }
        }
    }

    @Test
    void creatorPrivateBundle_isReportedBeforeAnyPartyBundle() {
        try (CapsaBuilder builder = readyBuilder("not a private key bundle")) {
            PartyKey[] keys = createPartyKeys();
            keys[1].setFingerprint(OTHER_FINGERPRINT);

            Throwable thrown = catchThrowable(() -> builder.build(keys));

            assertKeyRefusal(thrown, "INVALID_PRIVATE_KEY", CREATOR_ID);
        }
    }

    @Test
    void creatorRecordWithAnotherBundle_failsWithFingerprintMismatch() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            // A record that holds another party's complete, valid bundle under the creator's name
            keys[0] = TestHelpers.createMockPartyKey(CREATOR_ID, delegateKeys);

            Throwable thrown = catchThrowable(() -> builder.build(keys));

            assertKeyRefusal(thrown, "FINGERPRINT_MISMATCH", CREATOR_ID);
        }
    }

    @Test
    void creatorRecordWithAWrongStatedFingerprint_failsWithFingerprintMismatch() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            keys[0].setFingerprint(OTHER_FINGERPRINT);

            Throwable thrown = catchThrowable(() -> builder.build(keys));

            assertKeyRefusal(thrown, "FINGERPRINT_MISMATCH", CREATOR_ID);
        }
    }

    @Test
    void creatorRecordWithAnInvalidBundle_failsWithInvalidPublicKey() {
        PublicKeyBundle good = creatorKeys.getPublicKeyBundle();
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            keys[0].setPublicKeyBundle(new PublicKeyBundle(good.getMlKem1024PublicKey(), good.getEcdhP384PublicKey(),
                    good.getMlDsa87PublicKey(), cut(good.getEcdsaP384PublicKey())));

            Throwable thrown = catchThrowable(() -> builder.build(keys));

            assertKeyRefusal(thrown, "INVALID_PUBLIC_KEY", CREATOR_ID);
        }
    }

    @Test
    void creatorRecord_isExaminedBeforeTheOtherParties() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            keys[0].setFingerprint(OTHER_FINGERPRINT);
            keys[1].setFingerprint(OTHER_FINGERPRINT);

            // The recipient comes first in the records, the creator's record is still looked at first
            Throwable thrown = catchThrowable(() -> builder.build(new PartyKey[] {keys[1], keys[0]}));

            assertKeyRefusal(thrown, "FINGERPRINT_MISMATCH", CREATOR_ID);
        }
    }

    @Test
    void otherPartiesAreExaminedInKeychainOrder() {
        try (CapsaBuilder builder = readyBuilder()) {
            PartyKey[] keys = createPartyKeys();
            PartyKey first = delegateKey("party_first", RECIPIENT_ID);
            first.setFingerprint(OTHER_FINGERPRINT);
            PartyKey second = delegateKey("party_second", RECIPIENT_ID);
            second.setPublicKeyBundle(null);

            Throwable thrown = catchThrowable(() -> builder.build(new PartyKey[] {keys[0], keys[1], first, second}));

            assertKeyRefusal(thrown, "FINGERPRINT_MISMATCH", "party_first");
        }
    }

    @Test
    void emptyFile_isRejectedAtBuild() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(new byte[0], "empty.bin");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "EMPTY_FILE"))
                    .hasMessage("File \"empty.bin\" is empty");
        }
    }

    @Test
    void oneByteFile_builds() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(new byte[] {1}, "one.bin");

            assertThat(builder.build(createPartyKeys()).getFiles()).hasSize(1);
        }
    }

    @Test
    void duplicatePermission_isReportedBeforeAnEmptyFile() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.setRecipient(new RecipientConfig(RECIPIENT_ID, "read", "read"));
            builder.addFile(new byte[0], "empty.bin");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> assertThat(((CapsaraException) e).getCode()).isEqualTo("VALIDATION_ERROR"));
        }
    }

    @Test
    void emptyFile_isReportedBeforeAnInvalidMimetype() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(FileInput.fromBytes(new byte[0], "empty.bin", "not a media type"));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "EMPTY_FILE"));
        }
    }

    @Test
    void files_areCheckedInTheOrderGiven() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(FileInput.fromBytes(new byte[] {1}, "first.bin", "not a media type"));
            builder.addFile(new byte[0], "second.bin");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "INVALID_MIMETYPE"));
        }
    }

    @Test
    void fileChecks_runBeforeTheKeyChecks() {
        try (CapsaBuilder empty = readyBuilder("not a private key bundle");
             CapsaBuilder badType = readyBuilder("not a private key bundle")) {
            empty.addFile(new byte[0], "empty.bin");
            badType.addFile(FileInput.fromBytes(new byte[] {1}, "a.bin", "not a media type"));
            PartyKey[] keys = createPartyKeys();
            keys[1].setFingerprint(OTHER_FINGERPRINT);

            assertThatThrownBy(() -> empty.build(keys))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "EMPTY_FILE"));
            assertThatThrownBy(() -> badType.build(keys))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "INVALID_MIMETYPE"));
        }
    }

    @Test
    void capsaJsonOverOneMebibyte_isRejectedAtBuild() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.withBody("b".repeat(700_000)).withStructured("s", "x".repeat(700_000));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "FIELD_TOO_LARGE", "CAPSA_JSON_TOO_LARGE"))
                    .hasMessageContaining("exceeds the server limit of 1048576 bytes per JSON field");
        }
    }

    @Test
    void capsaJsonUnderOneMebibyte_builds() {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.withBody("b".repeat(700_000));

            assertThat(builder.build(createPartyKeys()).getCapsa().getEncryptedBody()).isNotEmpty();
        }
    }

    @Test
    void repeatedIv_isRefusedAsDuplicateIv() {
        byte[] fixedIv = SecureMemory.generateIv();
        Supplier<byte[]> repeatedIv = fixedIv::clone;

        try (CapsaBuilder builder = readyBuilder()) {
            builder.setIvSource(repeatedIv);
            builder.withBody("b");

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "DUPLICATE_IV", null));
        }
    }

    @Test
    void capsaJsonOverOneMebibyteWithARepeatedIv_isRefusedForTheIv() {
        // The IVs are checked on the unsigned capsa; the size is judged on the final text after signing
        byte[] fixedIv = SecureMemory.generateIv();
        Supplier<byte[]> repeatedIv = fixedIv::clone;

        try (CapsaBuilder builder = readyBuilder()) {
            builder.setIvSource(repeatedIv);
            builder.withBody("b".repeat(700_000)).withStructured("s", "x".repeat(700_000));

            assertThatThrownBy(() -> builder.build(createPartyKeys()))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "DUPLICATE_IV", null));
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------------

    /** The keychain is exactly one creator entry with a key, no permissions and no actingFor. */
    private static void assertPlainCreatorEntryOnly(BuiltCapsa built) {
        KeychainEntry[] entries = built.getCapsa().getKeychain().getKeys();
        assertThat(entries).hasSize(1);
        assertThat(entries[0].getParty()).isEqualTo(CREATOR_ID);
        assertThat(entries[0].getEncryptedKey()).hasSize(64);
        assertThat(entries[0].getKemCiphertext()).isNotEmpty();
        assertThat(entries[0].getPermissions()).isEmpty();
        assertThat(entries[0].getActingFor()).isNull();
        assertThat(entries[0].getFingerprint()).isEqualTo(creatorKeys.getPublicKeyFingerprint());
    }

    private static String cut(String text) {
        return text.substring(0, text.length() - 4);
    }

    private static void assertKeyRefusal(Throwable thrown, String code, String partyId) {
        assertThat(thrown).isInstanceOf(CapsaraException.class);
        CapsaraException ex = (CapsaraException) thrown;
        assertThat(ex.getCode()).isEqualTo(code);
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getMessage()).isEqualTo(Suite.messageFor(code));
        assertThat(ex.getDetails()).isEqualTo(Map.of("partyId", partyId));
    }

    private static JsonNode uploadJson(BuiltCapsa built) throws Exception {
        return MAPPER.readTree(MAPPER.writeValueAsString(built.getCapsa()));
    }

    /** Opens a built capsa as the server would return it to one party. */
    private static DecryptedCapsa openAs(BuiltCapsa built, String partyId, GeneratedKeyBundle keys) {
        Object tree = TestHelpers.responseTree(built, CREATOR_ID, creatorKeys, partyId);
        return CapsaDecryptor.decrypt(tree, keys.getPrivateKeyBundle(), null,
                built.getCapsa().getPackageId(), partyId, false);
    }

    private static String decryptFile(BuiltCapsa built, int index, DecryptedCapsa opened) {
        byte[] content = CapsaDecryptor.decryptFileBlob(SdkAccess.results().masterKey(opened),
                CachedFileMetadata.from(built.getCapsa().getFiles()[index]), built.getFiles()[index].getData(),
                built.getCapsa().getPackageId(), CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE);
        return new String(content, StandardCharsets.UTF_8);
    }

    /** A stream that fails on its first read with the failure given. */
    private static java.io.InputStream failingStream(RuntimeException failure) {
        return new java.io.InputStream() {
            @Override
            public int read() {
                throw failure;
            }

            @Override
            public int read(byte[] buffer, int offset, int length) {
                throw failure;
            }
        };
    }

    @ParameterizedTest
    @ValueSource(strings = {"unchecked-io", "illegal-state", "security"})
    void streamFailingWithAnyException_isBuildFailedFileReadFailed(String kind) {
        RuntimeException failure = "unchecked-io".equals(kind)
                ? new java.io.UncheckedIOException(new java.io.IOException("socket closed"))
                : "illegal-state".equals(kind) ? new IllegalStateException("stream closed")
                : new SecurityException("denied");
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addFile(failingStream(failure), "report.pdf", "application/pdf");

            Throwable thrown = catchThrowable(() -> builder.build(createPartyKeys()));

            assertThat(thrown).isInstanceOf(CapsaraException.class)
                    .hasMessage("Cannot read the stream for \"report.pdf\".");
            assertThat(((CapsaraException) thrown).getCode()).isEqualTo("BUILD_FAILED");
            assertThat(((CapsaraException) thrown).getDetails()).isEqualTo(Map.of("reason", "FILE_READ_FAILED"));
        }
    }

    @Test
    void structuredValueThatNoLongerSerializesAtBuild_isTheFixedValidationErrorWithNoCause() {
        java.util.List<Object> value = new java.util.ArrayList<>();
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addTextFile("a.txt", "x").withStructured("items", value);
            // Changed after the call: an object with nothing to serialize
            value.add(new Object());

            Throwable thrown = catchThrowable(() -> builder.build(createPartyKeys()));

            assertThat(thrown).isInstanceOf(CapsaraException.class)
                    .hasMessage("Cannot serialize structured data.")
                    .hasNoCause();
            assertThat(((CapsaraException) thrown).getCode()).isEqualTo("VALIDATION_ERROR");
            assertThat(((CapsaraException) thrown).getStatusCode()).isZero();
            assertThat(((CapsaraException) thrown).getDetails()).isNull();
        }
    }

    @Test
    void structuredValueThatDoesNotSerialize_isRefusedAtTheCall() {
        try (CapsaBuilder builder = readyBuilder()) {
            for (Runnable call : new Runnable[] {
                () -> builder.withStructured("k", new Object()),
                () -> builder.withStructured(new Object()),
                () -> builder.withStructured(Map.of("k", new Object())),
            }) {
                Throwable thrown = catchThrowable(call::run);

                assertThat(thrown).isInstanceOf(CapsaraException.class)
                        .hasMessage("Cannot serialize structured data.")
                        .hasNoCause();
                assertThat(((CapsaraException) thrown).getCode()).isEqualTo("VALIDATION_ERROR");
                assertThat(((CapsaraException) thrown).getDetails()).isNull();
            }
            assertThat(builder.getStructured()).isEmpty();
        }
    }

    @Test
    void aFarTooDeepStructuredValue_getsTheDepthRefusalBeforeAnySerialization() {
        Object deep = "leaf";
        for (int i = 0; i < 2000; i++) {
            deep = java.util.List.of(deep);
        }
        Object nested = deep;
        try (CapsaBuilder builder = readyBuilder()) {
            for (Runnable call : new Runnable[] {
                () -> builder.withStructured("k", nested),
                () -> builder.withStructured(Map.of("k", nested)),
                () -> builder.withStructured((Object) Map.of("k", nested)),
            }) {
                Throwable thrown = catchThrowable(call::run);

                assertThat(thrown).isInstanceOf(CapsaraException.class)
                        .hasMessage("Structured data is nested deeper than 64 levels.");
                assertThat(((CapsaraException) thrown).getDetails()).isEqualTo(Map.of("reason", "STRUCTURED_TOO_DEEP"));
            }
        }
        // A value that grew too deep after it was set is refused the same way when the capsa is built
        java.util.List<Object> grows = new java.util.ArrayList<>();
        try (CapsaBuilder builder = readyBuilder()) {
            builder.addTextFile("a.txt", "x").withStructured("k", grows);
            grows.add(nested);

            assertThat(catchThrowable(() -> builder.build(createPartyKeys())))
                    .hasMessage("Structured data is nested deeper than 64 levels.");
        }
    }

    /** A caller's object whose property is the object itself. */
    public static final class SelfBean {
        public SelfBean getSelf() {
            return this;
        }
    }

    private static void assertNotSerializable(Throwable thrown) {
        assertThat(thrown).isInstanceOf(CapsaraException.class)
                .hasMessage("Cannot serialize structured data.")
                .hasNoCause();
        assertThat(((CapsaraException) thrown).getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(((CapsaraException) thrown).getDetails()).isNull();
    }

    @Test
    void aStructuredValueThatHoldsItself_cannotBeSerialized_atTheCallAndAtBuild() {
        Map<String, Object> map = new HashMap<>();
        map.put("me", map);
        java.util.List<Object> list = new java.util.ArrayList<>();
        list.add(list);
        try (CapsaBuilder builder = readyBuilder()) {
            for (Runnable call : new Runnable[] {
                () -> builder.withStructured("k", map),
                () -> builder.withStructured("k", list),
                () -> builder.withStructured(map),
                () -> builder.withStructured((Object) Map.of("k", list)),
                () -> builder.withStructured("k", new SelfBean()),
                () -> builder.withStructured(new SelfBean()),
            }) {
                assertNotSerializable(catchThrowable(call::run));
            }
            assertThat(builder.getStructured()).isEmpty();
        }
        // A value made to hold itself after it was set is refused the same way when the capsa is built
        for (boolean asList : new boolean[] {false, true}) {
            Map<String, Object> grows = new HashMap<>();
            java.util.List<Object> growsList = new java.util.ArrayList<>();
            try (CapsaBuilder builder = readyBuilder()) {
                builder.addTextFile("a.txt", "x").withStructured("k", asList ? growsList : grows);
                if (asList) {
                    growsList.add(growsList);
                } else {
                    grows.put("me", grows);
                }

                assertNotSerializable(catchThrowable(() -> builder.build(createPartyKeys())));
            }
        }
    }

    /** A ring of the given number of lists, each holding the next and the last holding the first. */
    private static java.util.List<Object> ring(int size) {
        java.util.List<Object> first = new java.util.ArrayList<>();
        java.util.List<Object> current = first;
        for (int i = 1; i < size; i++) {
            java.util.List<Object> next = new java.util.ArrayList<>();
            current.add(next);
            current = next;
        }
        current.add(first);
        return first;
    }

    @Test
    void aRing_isReportedAsWhicheverTheWalkMeetsFirst() {
        try (CapsaBuilder builder = readyBuilder()) {
            // Back to itself within 64 levels: it cannot be serialized
            assertNotSerializable(catchThrowable(() -> builder.withStructured("k", ring(2))));
            // Longer than 64 levels: the depth is passed first
            Throwable thrown = catchThrowable(() -> builder.withStructured("k", ring(100)));
            assertThat(thrown).isInstanceOf(CapsaraException.class)
                    .hasMessage("Structured data is nested deeper than 64 levels.");
            assertThat(((CapsaraException) thrown).getDetails()).isEqualTo(Map.of("reason", "STRUCTURED_TOO_DEEP"));
        }
    }

    /** A caller's object with bean properties, as an application would pass one. */
    public static final class ClaimBean {
        public String getClaimNumber() {
            return "CLM-1";
        }

        public int getLossAmount() {
            return 1500;
        }
    }

    @Test
    void beanProperties_areWrittenInCamelCase() throws Exception {
        try (CapsaBuilder builder = readyBuilder()) {
            builder.withStructured(new ClaimBean());

            assertThat(builder.getStructured()).containsOnlyKeys("claimNumber", "lossAmount");
        }
        try (CapsaBuilder builder = readyBuilder()) {
            builder.withStructured("claim", new ClaimBean()).addJsonFile("claim.json", new ClaimBean());
            BuiltCapsa built = builder.build(createPartyKeys());
            DecryptedCapsa opened = openAs(built, RECIPIENT_ID, recipientKeys);

            assertThat(JsonMapper.getInstance().readValue(decryptFile(built, 0, opened), Map.class))
                    .isEqualTo(Map.of("claimNumber", "CLM-1", "lossAmount", 1500));
            assertThat(opened.getStructured().get("claim"))
                    .isEqualTo(Map.of("claimNumber", "CLM-1", "lossAmount", 1500));
        }
    }

    private CapsaBuilder readyBuilder() {
        return readyBuilder(creatorPrivate());
    }

    private CapsaBuilder readyBuilder(String creatorPrivateText) {
        CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creatorPrivateText, null);
        builder.withExpiration(OffsetDateTime.now().plusDays(30));
        builder.addRecipient(RECIPIENT_ID).withSubject("s");
        return builder;
    }

    private PartyKey delegateKey(String id, String... actsFor) {
        PartyKey key = TestHelpers.createMockPartyKey(id, delegateKeys);
        if (actsFor.length > 0) {
            key.setIsDelegate(actsFor);
        }
        return key;
    }

    private static Map<String, KeychainEntry> keychainByParty(BuiltCapsa result) {
        Map<String, KeychainEntry> byParty = new LinkedHashMap<>();
        for (KeychainEntry entry : result.getCapsa().getKeychain().getKeys()) {
            byParty.put(entry.getParty(), entry);
        }
        return byParty;
    }

    private PartyKey[] createPartyKeys() {
        return new PartyKey[] {
                TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeys),
                TestHelpers.createMockPartyKey(RECIPIENT_ID, recipientKeys),
        };
    }

    private static SystemLimits limits(long maxFileSize, int maxFilesPerCapsa, long maxTotalSize) {
        SystemLimits limits = new SystemLimits();
        limits.setMaxFileSize(maxFileSize);
        limits.setMaxFilesPerCapsa(maxFilesPerCapsa);
        limits.setMaxTotalSize(maxTotalSize);
        return limits;
    }
}
