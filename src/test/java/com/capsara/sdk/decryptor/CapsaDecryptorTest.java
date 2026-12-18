package com.capsara.sdk.decryptor;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.builder.EncryptedFileData;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.crypto.AesGcmProvider;
import com.capsara.sdk.internal.crypto.Base64Url;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.CompressionProvider;
import com.capsara.sdk.internal.crypto.Digests;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.PrivateKeyRing;
import com.capsara.sdk.internal.crypto.SignatureProvider;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.CapsaSignature;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.IntNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Tests for the receiver of a capsa: the order of its checks, the code each failure gives, decryption of
 * the content and of downloaded files. Capsas are built with the real builder and then changed as JSON.
 */
class CapsaDecryptorTest {

    private static final ObjectMapper MAPPER = JsonMapper.getInstance();

    /** A built capsa with its parties and the plain content it holds. */
    private static final class Fixture {
        private final String creatorId = TestHelpers.generatePartyId();
        private final String recipientId = TestHelpers.generatePartyId();
        private final String delegateId = TestHelpers.generatePartyId();
        private final GeneratedKeyBundle creator = KeyGenerator.generateKeyBundle();
        private final GeneratedKeyBundle recipient = KeyGenerator.generateKeyBundle();
        private final GeneratedKeyBundle delegate = KeyGenerator.generateKeyBundle();
        private final byte[] file0Content = "hello world ".repeat(200).getBytes(StandardCharsets.UTF_8);
        private final byte[] file1Content = new byte[] {1, 2, 3};
        private final String file0Name = "notes.txt";
        private final String file1Name = "\u6587\u6863-\u6863\u6848.bin";
        private final String relatedId = TestHelpers.generateCapsaId();
        private BuiltCapsa built;
        private String capsaId;
    }

    /** Build a capsa for a creator, a recipient and the recipient's delegate. */
    private static Fixture fixture(boolean delegatedRecipient, boolean fullText) {
        Fixture f = new Fixture();
        CapsaBuilder builder = BuilderVectorHooks.newBuilder(f.creatorId, f.creator.getPrivateKeyBundle(), null);
        if (delegatedRecipient) {
            BuilderVectorHooks.setRecipient(builder, f.recipientId, new String[0], null);
        } else {
            builder.addRecipient(f.recipientId);
        }
        builder.withExpiration(OffsetDateTime.now().plusDays(7));
        if (fullText) {
            builder.withSubject("Quarterly report");
            builder.withBody("See the attached files.");
            builder.withStructured("claim", "C-100");
            builder.withStructured("amount", 42);
        } else {
            builder.withBody("Only a body.");
        }
        builder.addFile(f.file0Content, f.file0Name, "text/plain");
        builder.addFile(f.file1Content, f.file1Name, "application/octet-stream");
        CapsaMetadata metadata = builder.getMetadata();
        metadata.setLabel("claim file");
        metadata.setRelatedPackages(new String[] {f.relatedId});
        builder.withMetadata(metadata);
        PartyKey delegateRecord = TestHelpers.createMockPartyKey(f.delegateId, f.delegate);
        delegateRecord.setIsDelegate(new String[] {f.recipientId});
        f.built = BuilderVectorHooks.build(builder, new PartyKey[] {
            TestHelpers.createMockPartyKey(f.creatorId, f.creator),
            TestHelpers.createMockPartyKey(f.recipientId, f.recipient),
            delegateRecord,
        });
        f.capsaId = f.built.getCapsa().getPackageId();
        return f;
    }

    private static final Fixture BASE = fixture(false, true);

    private static ObjectNode response(Fixture f, String caller) {
        try {
            return (ObjectNode) MAPPER.readTree(TestHelpers.responseJson(f.built, f.creatorId, f.creator, caller));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static ObjectNode local(Fixture f) {
        return (ObjectNode) StrictJson.toJsonNode(TestHelpers.localTree(f.built, f.creatorId, f.creator));
    }

    private static Object tree(ObjectNode node) {
        return StrictJson.parse(node.toString()).value();
    }

    private static ObjectNode entry(ObjectNode capsa, int index) {
        return (ObjectNode) capsa.get("keychain").get("keys").get(index);
    }

    private static ObjectNode file(ObjectNode capsa, int index) {
        return (ObjectNode) capsa.get("files").get(index);
    }

    private static TextNode txt(String value) {
        return TextNode.valueOf(value);
    }

    private static IntNode num(int value) {
        return IntNode.valueOf(value);
    }

    private static JsonNode copyOf(JsonNode node) {
        return node.deepCopy();
    }

    /** Rewrite the first number member of the given name, whatever order the members are written in. */
    private static String withNumber(String json, String member, long oldValue, String newToken) {
        return json.replaceFirst("\"" + member + "\":" + oldValue + "(?=[,}])",
                java.util.regex.Matcher.quoteReplacement("\"" + member + "\":" + newToken));
    }

    private static String flip(String value) {
        return (value.charAt(0) == 'A' ? 'B' : 'A') + value.substring(1);
    }

    private static String flipHex(String value) {
        return (value.charAt(0) == '0' ? '1' : '0') + value.substring(1);
    }

    private static String flipAt(String value, int index) {
        return value.substring(0, index) + (value.charAt(index) == 'A' ? 'B' : 'A') + value.substring(index + 1);
    }

    private static DecryptedCapsa open(Fixture f, ObjectNode capsa, GeneratedKeyBundle keys, String party,
            boolean localKeychain) {
        return CapsaDecryptor.decrypt(tree(capsa), keys.getPrivateKeyBundle(), null, f.capsaId, party,
                localKeychain);
    }

    private static Throwable refusalOf(Fixture f, ObjectNode capsa, GeneratedKeyBundle keys, String party,
            boolean localKeychain) {
        return catchThrowable(() -> open(f, capsa, keys, party, localKeychain));
    }

    private static Throwable asRecipient(Fixture f, Consumer<ObjectNode> change) {
        ObjectNode capsa = response(f, f.recipientId);
        change.accept(capsa);
        return refusalOf(f, capsa, f.recipient, f.recipientId, false);
    }

    private static Throwable asLocal(Fixture f, Consumer<ObjectNode> change) {
        ObjectNode capsa = local(f);
        change.accept(capsa);
        return refusalOf(f, capsa, f.recipient, f.recipientId, true);
    }

    private static void assertRefused(Throwable thrown, String capsaId, String code, String message) {
        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        CapsaraCapsaException error = (CapsaraCapsaException) thrown;
        assertThat(error.getCode()).isEqualTo(code);
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getMessage()).isEqualTo(message);
        assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", capsaId));
    }

    private static void assertRefused(Throwable thrown, String capsaId, String code) {
        assertRefused(thrown, capsaId, code, Suite.messageFor(code));
    }

    /** The caller's entry has a key no configured bundle matches: its fingerprint is in the details. */
    private static void assertKeyNotAvailable(Fixture f, Throwable thrown) {
        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        CapsaraCapsaException error = (CapsaraCapsaException) thrown;
        assertThat(error.getCode()).isEqualTo(Suite.PRIVATE_KEY_NOT_AVAILABLE);
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getMessage()).isEqualTo(Suite.messageFor(Suite.PRIVATE_KEY_NOT_AVAILABLE));
        assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", f.capsaId,
                "fingerprint", f.recipient.getPublicKeyFingerprint()));
    }

    private static void assertRefused(Fixture f, Throwable thrown, String code) {
        assertRefused(thrown, f.capsaId, code);
    }

    /** A refusal of the capsa's shape: the code is VALIDATION_ERROR and the message names what was wrong. */
    private static void assertShapeRefused(Fixture f, Throwable thrown) {
        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        CapsaraCapsaException error = (CapsaraCapsaException) thrown;
        assertThat(error.getCode()).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", f.capsaId));
    }

    private static void resign(ObjectNode capsa, GeneratedKeyBundle creator) {
        Map<?, ?> parsed = (Map<?, ?>) tree(capsa);
        String id = (String) parsed.get("id");
        String creatorId = (String) parsed.get("creator");
        List<String> digests = new ArrayList<>();
        for (Object item : (List<?>) ((Map<?, ?>) parsed.get("keychain")).get("keys")) {
            digests.add(Digests.entryDigest(id, creatorId, (Map<?, ?>) item));
        }
        String canonical = Digests.canonicalString(parsed, id, creatorId, creator.getPublicKeyFingerprint(), digests);
        LoadedPrivateKeyBundle key = KeyBundles.loadPrivateBundle(creator.getPrivateKeyBundle());
        try {
            ArrayNode signatures = MAPPER.createArrayNode();
            for (CapsaSignature signature : SignatureProvider.sign(canonical, key)) {
                ObjectNode node = signatures.addObject();
                node.put("algorithm", signature.getAlgorithm());
                node.put("signature", signature.getSignature());
            }
            capsa.set("signatures", signatures);
        } finally {
            key.zero();
        }
    }

    private static void putText(ObjectNode capsa, String field, byte[] plain, byte[] masterKey) {
        byte[] iv = TestHelpers.generateTestIV();
        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(plain, masterKey, iv);
        String name = Character.toUpperCase(field.charAt(0)) + field.substring(1);
        capsa.put("encrypted" + name, Base64Url.encode(encrypted.getCiphertext()));
        capsa.put(field + "IV", Base64Url.encode(iv));
        capsa.put(field + "AuthTag", Base64Url.encode(encrypted.getAuthTag()));
    }

    private static byte[] masterKeyOf(Fixture f) {
        return SdkAccess.results().masterKey(open(f, local(f), f.recipient, f.recipientId, true));
    }

    private static final byte[] NOT_UTF8 = {(byte) 0xff, (byte) 0xfe, 'a'};

    // Round trips

    @Test
    void decrypt_forTheRecipient_returnsTheContent() {
        Fixture f = BASE;
        DecryptedCapsa result = open(f, response(f, f.recipientId), f.recipient, f.recipientId, false);

        assertThat(result.getId()).isEqualTo(f.capsaId);
        assertThat(result.getCreator()).isEqualTo(f.creatorId);
        assertThat(result.getSubject()).isEqualTo("Quarterly report");
        assertThat(result.getBody()).isEqualTo("See the attached files.");
        assertThat(result.getStructured()).containsEntry("claim", "C-100").containsEntry("amount", 42);
        assertThat(result.getVersion()).isEqualTo("3.0.0");
        assertThat(result.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(result.getSignatures()).hasSize(2);
        assertThat(result.getFiles()).hasSize(2);
        assertThat(result.getMetadata().getLabel()).isEqualTo("claim file");
        assertThat(result.getMetadata().getRelatedPackages()).containsExactly(f.relatedId);
        assertThat(SdkAccess.results().masterKey(result)).hasSize(32);
    }

    @Test
    void decrypt_exposesTheCreatorKeyFingerprint() {
        Fixture f = BASE;
        DecryptedCapsa result = open(f, response(f, f.recipientId), f.recipient, f.recipientId, false);

        assertThat(result.getCreatorKeyFingerprint()).isEqualTo(f.creator.getPublicKeyFingerprint());
    }

    @Test
    void decrypt_forTheDelegate_opensThroughItsOwnEntry() {
        Fixture f = BASE;
        DecryptedCapsa result = open(f, response(f, f.delegateId), f.delegate, f.delegateId, false);

        assertThat(result.getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_forTheCreator_opensThroughItsOwnEntry() {
        Fixture f = BASE;
        DecryptedCapsa result = open(f, response(f, f.creatorId), f.creator, f.creatorId, false);

        assertThat(result.getBody()).isEqualTo("See the attached files.");
    }

    @Test
    void decrypt_localCapsa_opensForEveryParty() {
        Fixture f = BASE;

        assertThat(open(f, local(f), f.recipient, f.recipientId, true).getSubject()).isEqualTo("Quarterly report");
        assertThat(open(f, local(f), f.delegate, f.delegateId, true).getSubject()).isEqualTo("Quarterly report");
        assertThat(open(f, local(f), f.creator, f.creatorId, true).getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_everyPartyGetsTheSameMasterKey() {
        Fixture f = BASE;
        byte[] viaRecipient = SdkAccess.results().masterKey(open(f, local(f), f.recipient, f.recipientId, true));
        byte[] viaDelegate = SdkAccess.results().masterKey(open(f, local(f), f.delegate, f.delegateId, true));
        byte[] viaCreator = SdkAccess.results().masterKey(open(f, local(f), f.creator, f.creatorId, true));

        assertThat(viaDelegate).isEqualTo(viaRecipient);
        assertThat(viaCreator).isEqualTo(viaRecipient);
    }

    @Test
    void decrypt_withALoadedKeyRing_opensTheCapsa() {
        Fixture f = BASE;
        PrivateKeyRing ring = PrivateKeyRing.load(f.recipient.getPrivateKeyBundle(), null);

        DecryptedCapsa result = CapsaDecryptor.decrypt(tree(response(f, f.recipientId)), ring, f.capsaId,
                f.recipientId, false);

        assertThat(result.getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_capsaWithOnlyABody_leavesSubjectAndStructuredNull() {
        Fixture f = fixture(false, false);

        DecryptedCapsa result = open(f, response(f, f.recipientId), f.recipient, f.recipientId, false);

        assertThat(result.getBody()).isEqualTo("Only a body.");
        assertThat(result.getSubject()).isNull();
        assertThat(result.getStructured()).isNull();
    }

    @Test
    void decrypt_emptyTextMemberOfAnAbsentField_actsLikeAMissingOne() {
        Fixture f = fixture(false, false);
        ObjectNode capsa = response(f, f.recipientId);
        capsa.put("encryptedSubject", "");

        DecryptedCapsa result = open(f, capsa, f.recipient, f.recipientId, false);

        assertThat(result.getSubject()).isNull();
    }

    @Test
    void decrypt_jsonNullInATextMember_isAFormFault() {
        Fixture f = fixture(false, false);
        ObjectNode capsa = response(f, f.recipientId);
        capsa.putNull("encryptedSubject");

        assertShapeRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, false));
    }

    @Test
    void decrypt_removingASignedTextField_failsTheSignatures() {
        Fixture f = BASE;
        Throwable thrown = asRecipient(f, c -> {
            c.remove("encryptedSubject");
            c.remove("subjectIV");
            c.remove("subjectAuthTag");
        });

        assertRefused(f, thrown, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_aTextMemberEmptiedButNotItsIvAndTag_failsTheSignatures() {
        Fixture f = BASE;

        assertRefused(f, asRecipient(f, c -> c.put("encryptedSubject", "")), Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_totalSizeMemberIsNotSigned_aChangedOneChangesNothing() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        capsa.put("totalSize", 7);

        DecryptedCapsa result = open(f, capsa, f.recipient, f.recipientId, false);

        long expected = 0;
        for (EncryptedFileData data : f.built.getFiles()) {
            expected += data.getMetadata().getSize();
        }
        assertThat(result.getStats().getTotalSize()).isEqualTo(expected);
    }

    @Test
    void decrypt_totalSizeMemberMissing_isInvalidResponseNamingTheMember() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        capsa.remove("totalSize");

        Throwable thrown = catchThrowable(() -> open(f, capsa, f.recipient, f.recipientId, false));

        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        assertThat(((CapsaraCapsaException) thrown).getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(((CapsaraCapsaException) thrown).getDetails()).isEqualTo(java.util.Map.of(
                "capsaId", f.capsaId, "reason", "MALFORMED_CAPSA", "member", "totalSize"));
    }

    @Test
    void decryptedCapsa_closeClearsTheMasterKey() {
        Fixture f = BASE;
        DecryptedCapsa result = open(f, response(f, f.recipientId), f.recipient, f.recipientId, false);
        byte[] key = SdkAccess.results().masterKey(result);

        result.close();

        assertThat(key).containsOnly(0);
        assertThatThrownBy(() -> SdkAccess.results().masterKey(result)).isInstanceOf(IllegalStateException.class);
    }

    // The capsa is the one that was asked for

    @Test
    void decrypt_wrongRequestedId_isRefusedWithTheRequestedIdInTheDetails() {
        Fixture f = BASE;
        String other = TestHelpers.generateCapsaId();

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(response(f, f.recipientId)),
                f.recipient.getPrivateKeyBundle(), null, other, f.recipientId, false));

        assertRefused(thrown, other, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_changedIdMember_isRefused() {
        Fixture f = BASE;

        assertRefused(f, asRecipient(f, c -> c.put("id", TestHelpers.generateCapsaId())),
                Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_noRequestedId_isRefusedWithTheCapsaIdOfTheResponse() {
        Fixture f = BASE;

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(response(f, f.recipientId)),
                f.recipient.getPrivateKeyBundle(), null, null, f.recipientId, false));

        assertRefused(thrown, f.capsaId, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_valueThatIsNotAnObject_isRefusedWithAnEmptyCapsaId() {
        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(new ArrayList<>(),
                BASE.recipient.getPrivateKeyBundle(), null, null, "party", false));

        assertRefused(thrown, "", Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_wrongRequestedId_isCheckedBeforeTheVersion() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        capsa.remove("version");

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(capsa),
                f.recipient.getPrivateKeyBundle(), null, TestHelpers.generateCapsaId(), f.recipientId, false));

        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        assertThat(((CapsaraCapsaException) thrown).getCode()).isEqualTo(Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    // Version and suite

    @Test
    void decrypt_oldShapesAndOtherSuites_areUnsupported() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("no version", c -> c.remove("version"));
        changes.put("version 2.0.1", c -> c.put("version", "2.0.1"));
        changes.put("version 1.0.0", c -> c.put("version", "1.0.0"));
        changes.put("version 3.1.0", c -> c.put("version", "3.1.0"));
        changes.put("version 4.0.0", c -> c.put("version", "4.0.0"));
        changes.put("a version that is not a version", c -> c.put("version", "banana"));
        changes.put("no suite", c -> c.remove("suite"));
        changes.put("another suite", c -> c.put("suite", "CAPSARA-PQ2"));
        changes.put("a suite in lowercase", c -> c.put("suite", "capsara-pq1"));
        changes.put("a legacy signature member", c -> c.putObject("signature").put("algorithm", "RS256"));
        changes.put("a legacy signature member that is null", c -> c.putNull("signature"));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.UNSUPPORTED_SUITE);
        }
    }

    @Test
    void decrypt_versionOrSuiteThatIsNotAString_isAFormFault() {
        Fixture f = BASE;

        Throwable numericVersion = asRecipient(f, c -> c.put("version", 3));
        Throwable numericSuite = asRecipient(f, c -> c.put("suite", 1));
        Throwable nullSuite = asRecipient(f, c -> c.putNull("suite"));

        assertRefused(numericVersion, f.capsaId, Suite.VALIDATION_ERROR, Suite.VERSION_TYPE_MESSAGE);
        assertRefused(numericSuite, f.capsaId, Suite.VALIDATION_ERROR, Suite.VERSION_TYPE_MESSAGE);
        assertRefused(nullSuite, f.capsaId, Suite.VALIDATION_ERROR, Suite.VERSION_TYPE_MESSAGE);
    }

    @Test
    void decrypt_legacySignatureMember_winsOverAMalformedVersion() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            c.put("version", 3);
            c.putObject("signature");
        });

        assertRefused(f, thrown, Suite.UNSUPPORTED_SUITE);
    }

    @Test
    void decrypt_oldShape_isReportedBeforeMissingCreatorSigningKeys() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            c.remove("version");
            c.remove("creatorSigningKeys");
        });

        assertRefused(f, thrown, Suite.UNSUPPORTED_SUITE);
    }

    // The creator signing keys

    @Test
    void decrypt_creatorKeyBundleMember_isRefusedEvenBesideValidSigningKeys() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> c.set("creatorKeyBundle",
                MAPPER.valueToTree(f.creator.getPublicKeyBundle())));

        assertRefused(f, thrown, Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void decrypt_creatorKeyBundleWithoutSigningKeys_isInvalidNotMissing() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            c.set("creatorKeyBundle", MAPPER.valueToTree(f.creator.getPublicKeyBundle()));
            c.remove("creatorSigningKeys");
        });

        assertRefused(f, thrown, Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void decrypt_noCreatorSigningKeysMember_isSignatureKeyMissing() {
        Fixture f = BASE;

        assertRefused(f, asRecipient(f, c -> c.remove("creatorSigningKeys")), Suite.SIGNATURE_KEY_MISSING);
    }

    @Test
    void decrypt_creatorSigningKeysThatArePresentButNotTheObject_areInvalidNotMissing() {
        Fixture f = BASE;
        String json = response(f, f.recipientId).get("creatorSigningKeys").toString();
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("null", c -> c.putNull("creatorSigningKeys"));
        changes.put("a string holding the JSON", c -> c.put("creatorSigningKeys", json));
        changes.put("a number", c -> c.put("creatorSigningKeys", 7));
        changes.put("an array", c -> c.putArray("creatorSigningKeys"));
        changes.put("an empty object", c -> c.putObject("creatorSigningKeys"));
        changes.put("a suite member", c -> ((ObjectNode) c.get("creatorSigningKeys")).put("suite", Suite.SUITE));
        changes.put("an extra member", c -> ((ObjectNode) c.get("creatorSigningKeys")).put("extra", "x"));
        changes.put("a missing member", c -> ((ObjectNode) c.get("creatorSigningKeys")).remove("encryptionKeysHash"));
        changes.put("a member that is not a string", c -> ((ObjectNode) c.get("creatorSigningKeys"))
                .put("mlDsa87PublicKey", 5));
        changes.put("a hash in uppercase", c -> {
            ObjectNode keys = (ObjectNode) c.get("creatorSigningKeys");
            keys.put("encryptionKeysHash", keys.get("encryptionKeysHash").asText().toUpperCase());
        });
        changes.put("a hash that is too short", c -> {
            ObjectNode keys = (ObjectNode) c.get("creatorSigningKeys");
            keys.put("encryptionKeysHash", keys.get("encryptionKeysHash").asText().substring(1));
        });
        changes.put("an ML-DSA key one character short", c -> {
            ObjectNode keys = (ObjectNode) c.get("creatorSigningKeys");
            String key = keys.get("mlDsa87PublicKey").asText();
            keys.put("mlDsa87PublicKey", key.substring(0, key.length() - 1));
        });
        changes.put("an ECDSA key that is not a point", c -> ((ObjectNode) c.get("creatorSigningKeys"))
                .put("ecdsaP384PublicKey", Base64Url.encode(new byte[97])));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void decrypt_missingCreatorSigningKeys_isReportedBeforeABadSignatureSet() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            c.remove("creatorSigningKeys");
            c.remove("signatures");
        });

        assertRefused(f, thrown, Suite.SIGNATURE_KEY_MISSING);
    }

    @Test
    void decrypt_invalidCreatorSigningKeys_areReportedBeforeABadSignatureSet() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            c.putNull("creatorSigningKeys");
            c.remove("signatures");
        });

        assertRefused(f, thrown, Suite.INVALID_PUBLIC_KEY);
    }

    // Parsing a capsa from text and bytes

    @Test
    void parseCapsaText_duplicateMemberInsideCreatorSigningKeys_isInvalidPublicKey() {
        String text = "{\"creatorSigningKeys\":{\"encryptionKeysHash\":\"00\",\"encryptionKeysHash\":\"00\"}}";
        String id = TestHelpers.generateCapsaId();

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id)), id, Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void parseCapsaText_duplicateMemberInsideALegacyCreatorKeyBundle_isAValidationError() {
        String text = "{\"creatorKeyBundle\":{\"suite\":\"CAPSARA-PQ1\",\"suite\":\"CAPSARA-PQ1\"}}";
        String id = TestHelpers.generateCapsaId();

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id)), id, Suite.VALIDATION_ERROR,
                Suite.DUPLICATE_MEMBER_MESSAGE);
    }

    @Test
    void parseCapsaText_duplicateMemberInsideASignatureElement_isInvalidSignatureSet() {
        String text = "{\"signatures\":[{\"algorithm\":\"x\",\"algorithm\":\"y\"}]}";
        String id = TestHelpers.generateCapsaId();

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id)), id,
                Suite.INVALID_SIGNATURE_SET);
    }

    @Test
    void parseCapsaText_duplicateMemberElsewhere_isAValidationError() {
        String id = TestHelpers.generateCapsaId();

        for (String text : new String[] {
            "{\"id\":\"a\",\"id\":\"b\"}",
            "{\"keychain\":{\"keys\":[{\"iv\":\"x\",\"iv\":\"y\"}]}}",
            "{\"signatures\":[],\"signatures\":[]}",
            "{\"creatorSigningKeys\":{},\"creatorSigningKeys\":{}}",
            "{\"files\":[{\"size\":1,\"size\":2}]}",
        }) {
            assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id)), id,
                    Suite.VALIDATION_ERROR, Suite.DUPLICATE_MEMBER_MESSAGE);
        }
    }

    @Test
    void parseCapsaText_namesAreComparedAfterUnescaping() {
        String id = TestHelpers.generateCapsaId();
        String text = "{\"a\":1,\"\\u0061\":2}";

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id)), id, Suite.VALIDATION_ERROR,
                Suite.DUPLICATE_MEMBER_MESSAGE);
    }

    @Test
    void parseCapsaText_unpairedSurrogateEscape_isAValidationError() {
        String id = TestHelpers.generateCapsaId();
        String text = "{\"metadata\":{\"label\":\"\\ud800\"}}";

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id)), id, Suite.VALIDATION_ERROR,
                Suite.NOT_UNICODE_MESSAGE);
    }

    @Test
    void parseCapsaText_pairedSurrogateEscape_isFine() {
        Object parsed = CapsaDecryptor.parseCapsaText("{\"label\":\"\\ud83d\\ude00\"}",
                TestHelpers.generateCapsaId());

        assertThat(((Map<?, ?>) parsed).get("label")).isEqualTo(new String(Character.toChars(0x1F600)));
    }

    @Test
    void parseCapsaText_stringWithARawLoneSurrogate_isAValidationErrorBeforeParsing() {
        String id = TestHelpers.generateCapsaId();
        String text = "{\"a\":\"" + (char) 0xD800 + "\"}";

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id)), id, Suite.VALIDATION_ERROR,
                Suite.NOT_UNICODE_MESSAGE);
    }

    @Test
    void parseCapsaBody_bytesThatAreNotUtf8_areAValidationError() {
        String id = TestHelpers.generateCapsaId();
        byte[] body = {'{', '"', 'a', '"', ':', '"', (byte) 0xff, '"', '}'};

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaBody(body, id)), id, Suite.VALIDATION_ERROR,
                Suite.NOT_UNICODE_MESSAGE);
    }

    @Test
    void parseCapsaBody_invalidUtf8_isCheckedBeforeTheGrammar() {
        String id = TestHelpers.generateCapsaId();
        byte[] body = {'{', (byte) 0xc0, (byte) 0xaf};

        assertRefused(catchThrowable(() -> CapsaDecryptor.parseCapsaBody(body, id)), id, Suite.VALIDATION_ERROR,
                Suite.NOT_UNICODE_MESSAGE);
    }

    @Test
    void parseCapsaText_textThatIsNotJson_isInvalidResponse() {
        String id = TestHelpers.generateCapsaId();

        for (String text : new String[] {"not json", "", "{} x", "{\"a\":1,", "\uFEFF{}"}) {
            Throwable thrown = catchThrowable(() -> CapsaDecryptor.parseCapsaText(text, id));

            assertThat(thrown).as(text).isInstanceOf(CapsaraCapsaException.class);
            CapsaraCapsaException error = (CapsaraCapsaException) thrown;
            assertThat(error.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(error.getStatusCode()).isZero();
            assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", id));
        }
    }

    @Test
    void parseCapsaText_truncatedTextWithAnEarlierDuplicate_isInvalidResponse() {
        String id = TestHelpers.generateCapsaId();

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.parseCapsaText("{\"a\":1,\"a\":2,", id));

        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        assertThat(((CapsaraCapsaException) thrown).getCode()).isEqualTo("INVALID_RESPONSE");
    }

    @Test
    void parseCapsaText_nestingDeeperThan64_isInvalidResponse() {
        String id = TestHelpers.generateCapsaId();
        String deep = "[".repeat(65) + "]".repeat(65);
        String limit = "[".repeat(64) + "]".repeat(64);

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.parseCapsaText(deep, id));

        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        assertThat(((CapsaraCapsaException) thrown).getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(CapsaDecryptor.parseCapsaText(limit, id)).isInstanceOf(List.class);
    }

    @Test
    void parseCapsaBody_andText_ofAResponse_giveACapsaThatDecrypts() {
        Fixture f = BASE;
        String text = response(f, f.recipientId).toString();

        Object fromText = CapsaDecryptor.parseCapsaText(text, f.capsaId);
        Object fromBody = CapsaDecryptor.parseCapsaBody(text.getBytes(StandardCharsets.UTF_8), f.capsaId);

        for (Object parsed : new Object[] {fromText, fromBody}) {
            DecryptedCapsa result = CapsaDecryptor.decrypt(parsed, f.recipient.getPrivateKeyBundle(), null,
                    f.capsaId, f.recipientId, false);
            assertThat(result.getSubject()).isEqualTo("Quarterly report");
        }
    }

    // The signature set and its encodings

    @Test
    void decrypt_badSignatureSet_isInvalidSignatureSet() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("no signatures", c -> c.remove("signatures"));
        changes.put("null signatures", c -> c.putNull("signatures"));
        changes.put("signatures that are an object", c -> c.putObject("signatures"));
        changes.put("an empty array", c -> c.putArray("signatures"));
        changes.put("one signature", c -> ((ArrayNode) c.get("signatures")).remove(1));
        changes.put("three signatures", c -> ((ArrayNode) c.get("signatures")).add(c.get("signatures").get(0)));
        changes.put("the two swapped", c -> {
            ArrayNode signatures = (ArrayNode) c.get("signatures");
            signatures.insert(0, signatures.remove(1));
        });
        changes.put("the same algorithm twice", c -> ((ObjectNode) c.get("signatures").get(1))
                .put("algorithm", Suite.ALG_ML_DSA));
        changes.put("another algorithm", c -> ((ObjectNode) c.get("signatures").get(1)).put("algorithm", "RS256"));
        changes.put("an extra member in an element", c -> ((ObjectNode) c.get("signatures").get(0))
                .put("extra", "x"));
        changes.put("a missing member in an element", c -> ((ObjectNode) c.get("signatures").get(0))
                .remove("signature"));
        changes.put("a signature that is not a string", c -> ((ObjectNode) c.get("signatures").get(0))
                .put("signature", 5));
        changes.put("an element that is not an object", c -> ((ArrayNode) c.get("signatures")).set(0, txt("x")));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.INVALID_SIGNATURE_SET);
        }
    }

    @Test
    void decrypt_badSignatureEncoding_isInvalidSignatureEncoding() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("an ML-DSA signature one character short", c -> {
            ObjectNode element = (ObjectNode) c.get("signatures").get(0);
            String value = element.get("signature").asText();
            element.put("signature", value.substring(0, value.length() - 1));
        });
        changes.put("an ML-DSA signature with padding", c -> {
            ObjectNode element = (ObjectNode) c.get("signatures").get(0);
            element.put("signature", element.get("signature").asText() + "=");
        });
        changes.put("an ML-DSA signature with a plus sign", c -> {
            ObjectNode element = (ObjectNode) c.get("signatures").get(0);
            element.put("signature", "+" + element.get("signature").asText().substring(1));
        });
        changes.put("an ECDSA signature of 64 bytes", c -> ((ObjectNode) c.get("signatures").get(1))
                .put("signature", Base64Url.encode(new byte[64])));
        changes.put("an ECDSA signature of 98 bytes", c -> ((ObjectNode) c.get("signatures").get(1))
                .put("signature", Base64Url.encode(new byte[98])));
        changes.put("an empty ECDSA signature", c -> ((ObjectNode) c.get("signatures").get(1)).put("signature", ""));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.INVALID_SIGNATURE_ENCODING);
        }
    }

    @Test
    void decrypt_signatureSetIsLookedAtWhole_beforeEitherEncoding() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            ((ObjectNode) c.get("signatures").get(0)).put("signature", "AAAA");
            ((ObjectNode) c.get("signatures").get(1)).put("algorithm", "RS256");
        });

        assertRefused(f, thrown, Suite.INVALID_SIGNATURE_SET);
    }

    @Test
    void decrypt_signatureFaults_comeBeforeFormFaultsOfTheCapsa() {
        Fixture f = BASE;

        Throwable set = asRecipient(f, c -> {
            c.remove("signatures");
            c.put("keyCommitment", "bad");
        });
        Throwable encoding = asRecipient(f, c -> {
            ((ObjectNode) c.get("signatures").get(0)).put("signature", "AAAA");
            c.put("keyCommitment", "bad");
        });

        assertRefused(f, set, Suite.INVALID_SIGNATURE_SET);
        assertRefused(f, encoding, Suite.INVALID_SIGNATURE_ENCODING);
    }

    @Test
    void decrypt_signaturesOfAnotherCapsa_failVerification() {
        Fixture f = BASE;
        Fixture other = fixture(false, true);
        ObjectNode otherCapsa = response(other, other.recipientId);

        Throwable thrown = asRecipient(f, c -> c.set("signatures", otherCapsa.get("signatures")));

        assertRefused(f, thrown, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_keychainEntryMovedInFromAnotherCapsa_failsVerification() {
        Fixture f = BASE;
        Fixture other = fixture(false, true);
        JsonNode moved = entry(response(other, other.recipientId), 0);

        Throwable thrown = asRecipient(f, c -> ((ArrayNode) c.get("keychain").get("keys")).set(0, moved));

        assertRefused(f, thrown, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    // The shape of the capsa and of each keychain entry

    @Test
    void decrypt_formFaults_areValidationErrors() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("no keyCommitment", c -> c.remove("keyCommitment"));
        changes.put("an uppercase keyCommitment", c -> c.put("keyCommitment",
                "A".repeat(64)));
        changes.put("a keyCommitment with a trailing newline", c -> c.put("keyCommitment",
                c.get("keyCommitment").asText() + "\n"));
        changes.put("a malformed creator", c -> c.put("creator", "not a party!"));
        changes.put("an uppercase entry fingerprint", c -> entry(c, 0).put("fingerprint",
                "A".repeat(64)));
        changes.put("an entry without a fingerprint", c -> entry(c, 0).remove("fingerprint"));
        changes.put("a salt of the wrong length", c -> entry(c, 0).put("salt", Base64Url.encode(new byte[15])));
        changes.put("no salt", c -> entry(c, 0).remove("salt"));
        changes.put("a permission listed twice", c -> {
            ArrayNode permissions = entry(c, 0).putArray("permissions");
            permissions.add("read");
            permissions.add("read");
        });
        changes.put("a permission in uppercase", c -> entry(c, 0).putArray("permissions").add("READ"));
        changes.put("an actingFor value listed twice", c -> {
            ArrayNode acting = entry(c, 0).putArray("actingFor");
            acting.add("party_a");
            acting.add("party_a");
        });
        changes.put("no kemCiphertext member", c -> entry(c, 0).remove("kemCiphertext"));
        changes.put("a party that is malformed", c -> entry(c, 0).put("party", "no good"));
        changes.put("a keychain that is not an object", c -> c.putArray("keychain"));
        changes.put("keys that are not an array", c -> ((ObjectNode) c.get("keychain")).putObject("keys"));
        changes.put("a party listed twice", c -> {
            ArrayNode keys = (ArrayNode) c.get("keychain").get("keys");
            keys.add(copyOf(keys.get(0)));
        });
        changes.put("a file that is not an object", c -> ((ArrayNode) c.get("files")).set(0, txt("x")));
        changes.put("a media type with a parameter", c -> file(c, 0).put("mimetype", "text/plain; charset=utf-8"));
        changes.put("an uppercase file hash", c -> file(c, 0).put("hash",
                "A".repeat(64)));
        changes.put("a file ID that is malformed", c -> file(c, 0).put("fileId", "x.enc"));
        changes.put("a file IV of the wrong length", c -> file(c, 0).put("iv", Base64Url.encode(new byte[11])));
        changes.put("a file name tag of the wrong length", c -> file(c, 0).put("filenameAuthTag", "AAAA"));
        changes.put("an empty encrypted file name", c -> file(c, 0).put("encryptedFilename", ""));
        changes.put("a transform with a space", c -> file(c, 0).put("transform", "a b"));
        changes.put("a subject IV of the wrong length", c -> c.put("subjectIV", Base64Url.encode(new byte[11])));
        changes.put("a body that is not a string", c -> c.put("encryptedBody", 5));
        changes.put("a tag of the wrong length", c -> c.put("structuredAuthTag", "AAAA"));
        changes.put("related packages that are not capsa IDs", c -> ((ObjectNode) c.get("metadata"))
                .putArray("relatedPackages").add("nope"));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertShapeRefused(f, thrown);
        }
    }

    @Test
    void decrypt_specificFormFaults_haveTheirOwnMessages() {
        Fixture f = BASE;

        assertRefused(asRecipient(f, c -> c.put("keyCommitment", "xx")), f.capsaId, Suite.VALIDATION_ERROR,
                Suite.KEY_COMMITMENT_MESSAGE);
        assertRefused(asRecipient(f, c -> entry(c, 0).put("salt", "AAAA")), f.capsaId, Suite.VALIDATION_ERROR,
                Suite.SALT_MESSAGE);
        assertRefused(asRecipient(f, c -> entry(c, 0).putArray("permissions").add("read").add("read")), f.capsaId,
                Suite.VALIDATION_ERROR, Suite.DUPLICATE_VALUE_MESSAGE);
        assertRefused(asRecipient(f, c -> file(c, 0).put("size", 0)), f.capsaId, Suite.VALIDATION_ERROR,
                Suite.SIZE_MESSAGE);
        assertRefused(asLocal(f, c -> ((ArrayNode) c.get("keychain").get("keys")).add(copyOf(entry(c, 1)))),
                f.capsaId, Suite.VALIDATION_ERROR, Suite.PARTY_TWICE_MESSAGE);
    }

    @Test
    void decrypt_sizes_areJudgedByValue() {
        Fixture f = BASE;
        long size0 = f.built.getCapsa().getFiles()[0].getSize();
        long original0 = f.built.getCapsa().getFiles()[0].getOriginalSize();
        String text = response(f, f.recipientId).toString();

        for (String form : new String[] {size0 + ".0", size0 + "e0", (size0 * 10) + "e-1", size0 + ".000"}) {
            String changed = withNumber(text, "size", size0, form);
            assertThat(changed).as(form).isNotEqualTo(text);
            DecryptedCapsa result = CapsaDecryptor.decrypt(StrictJson.parse(changed).value(),
                    f.recipient.getPrivateKeyBundle(), null, f.capsaId, f.recipientId, false);
            assertThat(result.getSubject()).isEqualTo("Quarterly report");
        }
        String changed = withNumber(text, "originalSize", original0, original0 + ".0");
        assertThat(changed).isNotEqualTo(text);
        assertThat(CapsaDecryptor.decrypt(StrictJson.parse(changed).value(), f.recipient.getPrivateKeyBundle(),
                null, f.capsaId, f.recipientId, false).getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_sizesThatAreNotWholeNumbersInRange_areRefused() {
        Fixture f = BASE;
        long size0 = f.built.getCapsa().getFiles()[0].getSize();
        String text = response(f, f.recipientId).toString();

        for (String form : new String[] {size0 + ".5", "0", "-1", "9007199254740992", "\"" + size0 + "\"",
            "null", "true"}) {
            String changed = withNumber(text, "size", size0, form);
            assertThat(changed).as(form).isNotEqualTo(text);
            Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(StrictJson.parse(changed).value(),
                    f.recipient.getPrivateKeyBundle(), null, f.capsaId, f.recipientId, false));
            assertRefused(thrown, f.capsaId, Suite.VALIDATION_ERROR, Suite.SIZE_MESSAGE);
        }
    }

    @Test
    void decrypt_totalOfTheFileSizesAboveTheLimit_isRefused() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            file(c, 0).put("size", 9007199254740991L);
            file(c, 1).put("size", 1);
        });

        assertRefused(thrown, f.capsaId, Suite.VALIDATION_ERROR, Suite.SIZE_MESSAGE);
    }

    @Test
    void decrypt_totalOfTheFileSizesAtTheLimit_passesTheFormChecks() {
        Fixture f = BASE;

        Throwable thrown = asRecipient(f, c -> {
            file(c, 0).put("size", 9007199254740990L);
            file(c, 1).put("size", 1);
        });

        assertRefused(thrown, f.capsaId, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_compressionMembers_mustBeTogetherOrAbsent() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("compressed without an algorithm", c -> file(c, 0).remove("compressionAlgorithm"));
        changes.put("compressed without an original size", c -> file(c, 0).remove("originalSize"));
        changes.put("an algorithm that is not gzip", c -> file(c, 0).put("compressionAlgorithm", "bzip2"));
        changes.put("compressed that is not a boolean", c -> file(c, 0).put("compressed", "true"));
        changes.put("an algorithm without being compressed", c -> file(c, 1).put("compressionAlgorithm", "gzip"));
        changes.put("an original size without being compressed", c -> file(c, 1).put("originalSize", 3));
        changes.put("compressed false beside the compression members", c -> file(c, 0).put("compressed", false));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            assertShapeRefused(f, asRecipient(f, change.getValue()));
        }
    }

    @Test
    void decrypt_entryKeyMaterialFaults_haveTheirOwnCodes() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> invalidKey = new LinkedHashMap<>();
        invalidKey.put("an IV of 11 bytes", c -> entry(c, 0).put("iv", Base64Url.encode(new byte[11])));
        invalidKey.put("an IV of 16 bytes", c -> entry(c, 0).put("iv", Base64Url.encode(new byte[16])));
        invalidKey.put("an empty IV", c -> entry(c, 0).put("iv", ""));
        invalidKey.put("a wrapped key of 47 bytes", c -> entry(c, 0).put("encryptedKey",
                Base64Url.encode(new byte[47])));
        invalidKey.put("a wrapped key of 512 bytes", c -> entry(c, 0).put("encryptedKey",
                Base64Url.encode(new byte[512])));
        invalidKey.put("a wrapped key one character short", c -> entry(c, 0).put("encryptedKey",
                entry(c, 0).get("encryptedKey").asText().substring(1)));
        for (Map.Entry<String, Consumer<ObjectNode>> change : invalidKey.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.INVALID_ENCRYPTED_KEY);
        }

        Map<String, Consumer<ObjectNode>> invalidKem = new LinkedHashMap<>();
        invalidKem.put("a truncated ciphertext", c -> entry(c, 0).put("kemCiphertext",
                entry(c, 0).get("kemCiphertext").asText().substring(4)));
        invalidKem.put("the ML-KEM part alone", c -> entry(c, 0).put("kemCiphertext",
                Base64Url.encode(new byte[1568])));
        invalidKem.put("a ciphertext with padding", c -> entry(c, 0).put("kemCiphertext",
                entry(c, 0).get("kemCiphertext").asText() + "="));
        for (Map.Entry<String, Consumer<ObjectNode>> change : invalidKem.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.INVALID_KEM_CIPHERTEXT);
        }

        assertRefused(f, asRecipient(f, c -> entry(c, 0).put("encryptedKey", "")), Suite.INVALID_KEYCHAIN);
        assertRefused(f, asRecipient(f, c -> entry(c, 0).put("kemCiphertext", "")), Suite.INVALID_KEYCHAIN);
    }

    @Test
    void decrypt_formFaultInALaterEntry_winsOverAKeyMaterialFaultInAnEarlierOne() {
        Fixture f = BASE;

        Throwable thrown = asLocal(f, c -> {
            entry(c, 0).put("kemCiphertext", "AAAA");
            entry(c, 2).put("salt", "AAAA");
        });

        assertRefused(thrown, f.capsaId, Suite.VALIDATION_ERROR, Suite.SALT_MESSAGE);
    }

    @Test
    void decrypt_keyMaterialFaults_areReportedInArrayOrder() {
        Fixture f = BASE;

        Throwable first = asLocal(f, c -> {
            entry(c, 0).put("kemCiphertext", "AAAA");
            entry(c, 1).put("iv", "AAAA");
        });
        Throwable second = asLocal(f, c -> {
            entry(c, 0).put("iv", "AAAA");
            entry(c, 1).put("kemCiphertext", "AAAA");
        });

        assertRefused(f, first, Suite.INVALID_KEM_CIPHERTEXT);
        assertRefused(f, second, Suite.INVALID_ENCRYPTED_KEY);
    }

    @Test
    void decrypt_keyMaterialFaults_areCheckedBeforeTheCallerIsLookedUpOrAPrivateKeyBundleIsLoaded() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        entry(capsa, 0).put("encryptedKey", Base64Url.encode(new byte[47]));

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(capsa), "not a bundle", null,
                f.capsaId, "party_nobody", false));

        assertRefused(f, thrown, Suite.INVALID_ENCRYPTED_KEY);
    }

    // The creator and the signatures

    @Test
    void decrypt_creatorEntryWithAnotherFingerprint_isAFingerprintMismatch() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.creatorId);
        entry(capsa, 0).put("fingerprint", flipHex(entry(capsa, 0).get("fingerprint").asText()));

        assertRefused(f, refusalOf(f, capsa, f.creator, f.creatorId, false), Suite.FINGERPRINT_MISMATCH);
    }

    @Test
    void decrypt_signingKeysOfAnotherBundle_areAFingerprintMismatchWhenTheCreatorEntryIsPresent() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.creatorId);
        ObjectNode keys = (ObjectNode) capsa.get("creatorSigningKeys");
        keys.put("mlDsa87PublicKey", f.recipient.getPublicKeyBundle().getMlDsa87PublicKey());
        keys.put("ecdsaP384PublicKey", f.recipient.getPublicKeyBundle().getEcdsaP384PublicKey());

        assertRefused(f, refusalOf(f, capsa, f.creator, f.creatorId, false), Suite.FINGERPRINT_MISMATCH);
    }

    @Test
    void decrypt_changedEncryptionKeysHash_isAFingerprintMismatchWhenTheCreatorEntryIsPresent() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.creatorId);
        ObjectNode keys = (ObjectNode) capsa.get("creatorSigningKeys");
        keys.put("encryptionKeysHash", flipHex(keys.get("encryptionKeysHash").asText()));

        assertRefused(f, refusalOf(f, capsa, f.creator, f.creatorId, false), Suite.FINGERPRINT_MISMATCH);
    }

    @Test
    void decrypt_changedSigningKeys_failTheSignaturesWhenTheCreatorEntryIsAbsent() {
        Fixture f = BASE;

        Throwable otherBundle = asRecipient(f, c -> {
            ObjectNode keys = (ObjectNode) c.get("creatorSigningKeys");
            keys.put("mlDsa87PublicKey", f.recipient.getPublicKeyBundle().getMlDsa87PublicKey());
            keys.put("ecdsaP384PublicKey", f.recipient.getPublicKeyBundle().getEcdsaP384PublicKey());
        });
        Throwable otherHash = asRecipient(f, c -> {
            ObjectNode keys = (ObjectNode) c.get("creatorSigningKeys");
            keys.put("encryptionKeysHash", flipHex(keys.get("encryptionKeysHash").asText()));
        });

        assertRefused(f, otherBundle, Suite.SIGNATURE_VERIFICATION_FAILED);
        assertRefused(f, otherHash, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_fingerprintMismatch_isReportedBeforeAMissingDigestsList() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.creatorId);
        entry(capsa, 0).put("fingerprint", flipHex(entry(capsa, 0).get("fingerprint").asText()));
        ((ObjectNode) capsa.get("keychain")).remove("digests");

        assertRefused(f, refusalOf(f, capsa, f.creator, f.creatorId, false), Suite.FINGERPRINT_MISMATCH);
    }

    @Test
    void decrypt_formFaults_comeBeforeFingerprintMismatch() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.creatorId);
        entry(capsa, 0).put("fingerprint", flipHex(entry(capsa, 0).get("fingerprint").asText()));
        capsa.put("keyCommitment", "bad");

        assertShapeRefused(f, refusalOf(f, capsa, f.creator, f.creatorId, false));
    }

    @Test
    void decrypt_everySignedMember_failsVerificationWhenChanged() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("encryptedSubject", c -> c.put("encryptedSubject", flip(c.get("encryptedSubject").asText())));
        changes.put("subjectIV", c -> c.put("subjectIV", flip(c.get("subjectIV").asText())));
        changes.put("subjectAuthTag", c -> c.put("subjectAuthTag", flip(c.get("subjectAuthTag").asText())));
        changes.put("encryptedBody", c -> c.put("encryptedBody", flip(c.get("encryptedBody").asText())));
        changes.put("bodyIV", c -> c.put("bodyIV", flip(c.get("bodyIV").asText())));
        changes.put("bodyAuthTag", c -> c.put("bodyAuthTag", flip(c.get("bodyAuthTag").asText())));
        changes.put("encryptedStructured", c -> c.put("encryptedStructured",
                flip(c.get("encryptedStructured").asText())));
        changes.put("structuredIV", c -> c.put("structuredIV", flip(c.get("structuredIV").asText())));
        changes.put("structuredAuthTag", c -> c.put("structuredAuthTag",
                flip(c.get("structuredAuthTag").asText())));
        changes.put("file mimetype", c -> file(c, 0).put("mimetype", "text/csv"));
        changes.put("file size", c -> file(c, 0).put("size", file(c, 0).get("size").asLong() + 1));
        changes.put("second file size", c -> file(c, 1).put("size", file(c, 1).get("size").asLong() + 1));
        changes.put("file ID", c -> file(c, 0).put("fileId", flipAt(file(c, 0).get("fileId").asText(), 5)));
        changes.put("file hash", c -> file(c, 0).put("hash", flipHex(file(c, 0).get("hash").asText())));
        changes.put("file IV", c -> file(c, 0).put("iv", flip(file(c, 0).get("iv").asText())));
        changes.put("file name IV", c -> file(c, 0).put("filenameIV", flip(file(c, 0).get("filenameIV").asText())));
        changes.put("encrypted file name", c -> file(c, 0).put("encryptedFilename",
                flip(file(c, 0).get("encryptedFilename").asText())));
        changes.put("file name tag", c -> file(c, 0).put("filenameAuthTag",
                flip(file(c, 0).get("filenameAuthTag").asText())));
        changes.put("file tag", c -> file(c, 0).put("authTag", flip(file(c, 0).get("authTag").asText())));
        changes.put("original size", c -> file(c, 0).put("originalSize", file(c, 0).get("originalSize").asLong() + 1));
        changes.put("transform", c -> file(c, 1).put("transform", "resize"));
        changes.put("file order", c -> {
            ArrayNode files = (ArrayNode) c.get("files");
            files.insert(0, files.remove(1));
        });
        changes.put("a removed file", c -> ((ArrayNode) c.get("files")).remove(1));
        changes.put("related packages", c -> ((ObjectNode) c.get("metadata")).putArray("relatedPackages")
                .add(TestHelpers.generateCapsaId()));
        changes.put("removed related packages", c -> ((ObjectNode) c.get("metadata")).remove("relatedPackages"));
        changes.put("key commitment", c -> c.put("keyCommitment", flipHex(c.get("keyCommitment").asText())));
        changes.put("creator", c -> c.put("creator", "party_other"));
        changes.put("entry party", c -> entry(c, 0).put("party", "party_other"));
        changes.put("entry fingerprint", c -> entry(c, 0).put("fingerprint",
                flipHex(entry(c, 0).get("fingerprint").asText())));
        changes.put("entry salt", c -> entry(c, 0).put("salt", flip(entry(c, 0).get("salt").asText())));
        changes.put("entry KEM ciphertext", c -> entry(c, 0).put("kemCiphertext",
                flip(entry(c, 0).get("kemCiphertext").asText())));
        changes.put("entry permissions", c -> entry(c, 0).putArray("permissions").add("delegate"));
        changes.put("entry actingFor", c -> entry(c, 0).putArray("actingFor").add("party_other"));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.SIGNATURE_VERIFICATION_FAILED);
        }
    }

    @Test
    void decrypt_delegateEntryMembers_failVerificationWhenChanged() {
        Fixture f = BASE;
        ObjectNode permissions = response(f, f.delegateId);
        entry(permissions, 0).putArray("permissions").add("read");
        ObjectNode acting = response(f, f.delegateId);
        entry(acting, 0).putArray("actingFor").add("party_other");

        assertRefused(f, refusalOf(f, permissions, f.delegate, f.delegateId, false),
                Suite.SIGNATURE_VERIFICATION_FAILED);
        assertRefused(f, refusalOf(f, acting, f.delegate, f.delegateId, false),
                Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_entryMembersInAnotherOrder_stillVerify() {
        Fixture f = BASE;
        CapsaBuilder builder = BuilderVectorHooks.newBuilder(f.creatorId, f.creator.getPrivateKeyBundle(), null);
        builder.addRecipient(f.recipientId);
        builder.withExpiration(OffsetDateTime.now().plusDays(7)).withBody("two permissions");
        BuiltCapsa built = BuilderVectorHooks.build(builder, new PartyKey[] {
            TestHelpers.createMockPartyKey(f.creatorId, f.creator),
            TestHelpers.createMockPartyKey(f.recipientId, f.recipient),
        });
        ObjectNode capsa = (ObjectNode) StrictJson.toJsonNode(TestHelpers.localTree(built, f.creatorId, f.creator));
        // Member order in the entry's JSON object is not significant: permissions first, party last
        ObjectNode recipientEntry = entry(capsa, 1);
        ObjectNode reordered = recipientEntry.objectNode();
        reordered.set("permissions", recipientEntry.get("permissions"));
        recipientEntry.fields().forEachRemaining(member -> {
            if (!"permissions".equals(member.getKey()) && !"party".equals(member.getKey())) {
                reordered.set(member.getKey(), member.getValue());
            }
        });
        reordered.set("party", recipientEntry.get("party"));
        ((ArrayNode) capsa.get("keychain").get("keys")).set(1, reordered);

        DecryptedCapsa result = CapsaDecryptor.decrypt(tree(capsa), f.recipient.getPrivateKeyBundle(), null,
                built.getCapsa().getPackageId(), f.recipientId, true);

        assertThat(result.getBody()).isEqualTo("two permissions");
    }

    // Keychain digests

    @Test
    void decrypt_digestsThatAreMissingOrMalformed_failVerification() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("missing", c -> ((ObjectNode) c.get("keychain")).remove("digests"));
        changes.put("null", c -> ((ObjectNode) c.get("keychain")).putNull("digests"));
        changes.put("a string", c -> ((ObjectNode) c.get("keychain")).put("digests", "x"));
        changes.put("empty", c -> ((ObjectNode) c.get("keychain")).putArray("digests"));
        changes.put("not hex", c -> ((ArrayNode) c.get("keychain").get("digests")).set(0, txt("xyz")));
        changes.put("a number", c -> ((ArrayNode) c.get("keychain").get("digests")).set(0, num(5)));
        changes.put("listed twice", c -> {
            ArrayNode digests = (ArrayNode) c.get("keychain").get("digests");
            digests.add(digests.get(0));
        });
        changes.put("reordered", c -> {
            ArrayNode digests = (ArrayNode) c.get("keychain").get("digests");
            digests.insert(0, digests.remove(2));
        });
        changes.put("with an extra digest", c -> ((ArrayNode) c.get("keychain").get("digests"))
                .add("a".repeat(64)));
        changes.put("without a digest", c -> ((ArrayNode) c.get("keychain").get("digests")).remove(2));
        changes.put("not covering the returned entry", c -> {
            ArrayNode digests = (ArrayNode) c.get("keychain").get("digests");
            for (int i = 0; i < digests.size(); i++) {
                digests.set(i, txt("b".repeat(64)));
            }
        });
        changes.put("more than a hundred", c -> {
            ArrayNode digests = (ArrayNode) c.get("keychain").get("digests");
            for (int i = 0; i < 100; i++) {
                digests.add(String.format("%064x", i));
            }
        });
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            Throwable thrown = asRecipient(f, change.getValue());
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.SIGNATURE_VERIFICATION_FAILED);
        }
    }

    @Test
    void decrypt_localCapsaThatStatesDigests_isRefused() {
        Fixture f = BASE;
        ObjectNode capsa = local(f);
        ArrayNode digests = ((ObjectNode) capsa.get("keychain")).putArray("digests");
        digests.add("a".repeat(64));

        assertRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, true), Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_localCapsaThatStatesDigestsOfAnyType_isRefused() {
        Fixture f = BASE;
        ObjectNode capsa = local(f);
        ((ObjectNode) capsa.get("keychain")).putNull("digests");

        assertRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, true), Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_fetchedCapsaTreatedAsLocal_isRefused() {
        Fixture f = BASE;

        assertRefused(f, refusalOf(f, response(f, f.recipientId), f.recipient, f.recipientId, true),
                Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_localCapsaTreatedAsFetched_isRefused() {
        Fixture f = BASE;

        assertRefused(f, refusalOf(f, local(f), f.recipient, f.recipientId, false),
                Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    // The caller's entry

    @Test
    void decrypt_partyWins_overActingFor() {
        Fixture f = BASE;
        ObjectNode capsa = local(f);
        // The delegate entry also names the recipient in actingFor, but the recipient's own entry is used
        DecryptedCapsa result = open(f, capsa, f.recipient, f.recipientId, true);

        assertThat(result.getSubject()).isEqualTo("Quarterly report");
        assertKeyNotAvailable(f, refusalOf(f, local(f), f.delegate, f.recipientId, true));
    }

    @Test
    void decrypt_callerThatOnlyActsForAnEntry_usesTheDelegateEntry() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.delegateId);

        DecryptedCapsa result = open(f, capsa, f.delegate, f.recipientId, false);

        assertThat(result.getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_unknownParty_isNotInTheKeychain() {
        Fixture f = BASE;

        Throwable thrown = refusalOf(f, response(f, f.recipientId), f.recipient, "party_nobody", false);

        assertRefused(f, thrown, Suite.NOT_IN_KEYCHAIN);
    }

    @Test
    void decrypt_noParty_usesTheOnlyEntry() {
        Fixture f = BASE;

        assertThat(open(f, response(f, f.recipientId), f.recipient, null, false).getSubject())
                .isEqualTo("Quarterly report");
        assertThat(open(f, response(f, f.recipientId), f.recipient, "", false).getSubject())
                .isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_noPartyAndSeveralEntries_isNotGuessed() {
        Fixture f = BASE;

        assertRefused(f, refusalOf(f, local(f), f.recipient, null, true), Suite.PRIVATE_KEY_NOT_AVAILABLE);
    }

    @Test
    void decrypt_emptyKeychain_isNotInTheKeychain() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        ((ArrayNode) capsa.get("keychain").get("keys")).removeAll();

        assertRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, false), Suite.NOT_IN_KEYCHAIN);
        assertRefused(f, refusalOf(f, capsa, f.recipient, null, false), Suite.NOT_IN_KEYCHAIN);
    }

    @Test
    void decrypt_delegatedRecipient_hasNoEncryptedKey() {
        Fixture f = fixture(true, true);

        Throwable thrown = refusalOf(f, response(f, f.recipientId), f.recipient, f.recipientId, false);

        assertRefused(f, thrown, Suite.NO_ENCRYPTED_KEY);
    }

    @Test
    void decrypt_delegatedRecipient_opensForItsDelegate() {
        Fixture f = fixture(true, true);

        DecryptedCapsa result = open(f, response(f, f.delegateId), f.delegate, f.delegateId, false);
        DecryptedCapsa viaActingFor = open(f, response(f, f.delegateId), f.delegate, f.recipientId, false);

        assertThat(result.getSubject()).isEqualTo("Quarterly report");
        assertThat(viaActingFor.getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_delegatedRecipientEntry_hasEmptyKeyMembers() {
        Fixture f = fixture(true, true);

        ObjectNode capsa = local(f);

        assertThat(entry(capsa, 1).get("encryptedKey").asText()).isEmpty();
        assertThat(entry(capsa, 1).get("kemCiphertext").asText()).isEmpty();
    }

    // Private key bundles

    @Test
    void decrypt_entryWrappedToAnEarlierBundle_opensWithItAsAPreviousKey() {
        Fixture f = BASE;
        GeneratedKeyBundle current = KeyGenerator.generateKeyBundle();

        DecryptedCapsa result = CapsaDecryptor.decrypt(tree(response(f, f.recipientId)),
                current.getPrivateKeyBundle(), List.of(f.recipient.getPrivateKeyBundle()), f.capsaId,
                f.recipientId, false);

        assertThat(result.getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_currentBundleThatMatches_isUsedWhateverThePreviousOnesAre() {
        Fixture f = BASE;

        DecryptedCapsa result = CapsaDecryptor.decrypt(tree(response(f, f.recipientId)),
                f.recipient.getPrivateKeyBundle(), List.of(KeyGenerator.generateKeyBundle().getPrivateKeyBundle()),
                f.capsaId, f.recipientId, false);

        assertThat(result.getSubject()).isEqualTo("Quarterly report");
    }

    @Test
    void decrypt_noBundleMatchingTheEntry_isPrivateKeyNotAvailable() {
        Fixture f = BASE;
        GeneratedKeyBundle other = KeyGenerator.generateKeyBundle();

        Throwable none = catchThrowable(() -> CapsaDecryptor.decrypt(tree(response(f, f.recipientId)),
                other.getPrivateKeyBundle(), null, f.capsaId, f.recipientId, false));
        Throwable onlyUnrelated = catchThrowable(() -> CapsaDecryptor.decrypt(tree(response(f, f.recipientId)),
                other.getPrivateKeyBundle(), List.of(KeyGenerator.generateKeyBundle().getPrivateKeyBundle()),
                f.capsaId, f.recipientId, false));
        Throwable creatorsBundle = refusalOf(f, response(f, f.recipientId), f.creator, f.recipientId, false);

        assertKeyNotAvailable(f, none);
        assertKeyNotAvailable(f, onlyUnrelated);
        assertKeyNotAvailable(f, creatorsBundle);
    }

    @Test
    void decrypt_invalidPrivateKeyBundles_areRefused() {
        Fixture f = BASE;
        List<String> bad = new ArrayList<>(Arrays.asList("not a bundle", "", "{}", "[]", null));
        for (String text : bad) {
            Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(response(f, f.recipientId)), text,
                    null, f.capsaId, f.recipientId, false));
            assertThat(thrown).as(String.valueOf(text)).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.INVALID_PRIVATE_KEY);
        }
    }

    @Test
    void decrypt_invalidPreviousPrivateKeyBundle_isRefusedEvenWhenTheCurrentOneOpensTheCapsa() {
        Fixture f = BASE;

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(response(f, f.recipientId)),
                f.recipient.getPrivateKeyBundle(), List.of("garbage"), f.capsaId, f.recipientId, false));

        assertRefused(f, thrown, Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void decrypt_invalidPrivateKeyBundle_isReportedAfterTheSignatures() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        capsa.put("keyCommitment", flipHex(capsa.get("keyCommitment").asText()));

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(capsa), "garbage", null, f.capsaId,
                f.recipientId, false));

        assertRefused(f, thrown, Suite.SIGNATURE_VERIFICATION_FAILED);
    }

    @Test
    void decrypt_invalidPrivateKeyBundle_isReportedBeforeTheCallerIsLookedUp() {
        Fixture f = BASE;

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(tree(response(f, f.recipientId)), "garbage",
                null, f.capsaId, "party_nobody", false));

        assertRefused(f, thrown, Suite.INVALID_PRIVATE_KEY);
    }

    // Unwrapping the master key

    @Test
    void unwrapEntry_withTheEntrysOwnValues_returnsTheMasterKey() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        LoadedPrivateKeyBundle bundle = KeyBundles.loadPrivateBundle(f.recipient.getPrivateKeyBundle());

        byte[] masterKey = unwrap(f, capsa, f.recipientId, bundle);

        assertThat(masterKey).isEqualTo(masterKeyOf(f));
    }

    private static byte[] unwrap(Fixture f, ObjectNode capsa, String party, LoadedPrivateKeyBundle bundle) {
        ObjectNode entry = entry(capsa, 0);
        return CapsaDecryptor.unwrapEntry(f.capsaId, party, entry.get("fingerprint").asText(),
                Bytes.b64uStrict(entry.get("kemCiphertext").asText(), Suite.KEM_CIPHERTEXT),
                Bytes.b64uStrict(entry.get("iv").asText(), Suite.IV),
                Bytes.b64uStrict(entry.get("encryptedKey").asText(), Suite.ENCRYPTED_KEY), bundle);
    }

    @Test
    void unwrapEntry_withAnotherPartyCapsaFingerprintOrBundle_failsToOpen() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        LoadedPrivateKeyBundle bundle = KeyBundles.loadPrivateBundle(f.recipient.getPrivateKeyBundle());
        LoadedPrivateKeyBundle other = KeyBundles.loadPrivateBundle(f.creator.getPrivateKeyBundle());
        ObjectNode entry = entry(capsa, 0);

        assertThatThrownBy(() -> unwrap(f, capsa, "party_other", bundle)).isInstanceOf(SuiteException.class)
                .hasFieldOrPropertyWithValue("code", Suite.KEY_DECRYPTION_FAILED);
        assertThatThrownBy(() -> CapsaDecryptor.unwrapEntry(TestHelpers.generateCapsaId(), f.recipientId,
                entry.get("fingerprint").asText(),
                Bytes.b64uStrict(entry.get("kemCiphertext").asText(), Suite.KEM_CIPHERTEXT),
                Bytes.b64uStrict(entry.get("iv").asText(), Suite.IV),
                Bytes.b64uStrict(entry.get("encryptedKey").asText(), Suite.ENCRYPTED_KEY), bundle))
                .isInstanceOf(SuiteException.class)
                .hasFieldOrPropertyWithValue("code", Suite.KEY_DECRYPTION_FAILED);
        assertThatThrownBy(() -> CapsaDecryptor.unwrapEntry(f.capsaId, f.recipientId, "c".repeat(64),
                Bytes.b64uStrict(entry.get("kemCiphertext").asText(), Suite.KEM_CIPHERTEXT),
                Bytes.b64uStrict(entry.get("iv").asText(), Suite.IV),
                Bytes.b64uStrict(entry.get("encryptedKey").asText(), Suite.ENCRYPTED_KEY), bundle))
                .isInstanceOf(SuiteException.class)
                .hasFieldOrPropertyWithValue("code", Suite.KEY_DECRYPTION_FAILED);
        assertThatThrownBy(() -> unwrap(f, capsa, f.recipientId, other)).isInstanceOf(SuiteException.class)
                .hasFieldOrPropertyWithValue("code", Suite.KEY_DECRYPTION_FAILED);
    }

    @Test
    void unwrapEntry_ephemeralPointThatIsNotOnTheCurve_isAnInvalidKemCiphertext() {
        Fixture f = BASE;
        ObjectNode entry = entry(response(f, f.recipientId), 0);
        byte[] kem = Bytes.b64uStrict(entry.get("kemCiphertext").asText(), Suite.KEM_CIPHERTEXT);
        Arrays.fill(kem, Suite.ML_KEM_CIPHERTEXT, kem.length, (byte) 0);
        LoadedPrivateKeyBundle bundle = KeyBundles.loadPrivateBundle(f.recipient.getPrivateKeyBundle());

        assertThatThrownBy(() -> CapsaDecryptor.unwrapEntry(f.capsaId, f.recipientId,
                entry.get("fingerprint").asText(), kem, Bytes.b64uStrict(entry.get("iv").asText(), Suite.IV),
                Bytes.b64uStrict(entry.get("encryptedKey").asText(), Suite.ENCRYPTED_KEY), bundle))
                .isInstanceOf(SuiteException.class)
                .hasFieldOrPropertyWithValue("code", Suite.INVALID_KEM_CIPHERTEXT);
    }

    @Test
    void decrypt_entryIvAndWrappedKey_areNotSigned_aChangeFailsWhenTheKeyIsUnwrapped() {
        Fixture f = BASE;

        Throwable iv = asRecipient(f, c -> entry(c, 0).put("iv", flip(entry(c, 0).get("iv").asText())));
        Throwable wrapped = asRecipient(f, c -> entry(c, 0).put("encryptedKey",
                flip(entry(c, 0).get("encryptedKey").asText())));

        assertRefused(f, iv, Suite.KEY_DECRYPTION_FAILED);
        assertRefused(f, wrapped, Suite.KEY_DECRYPTION_FAILED);
    }

    @Test
    void decrypt_keyCommitmentThatIsNotTheMasterKeys_failsTheKeyDecryption() {
        Fixture f = BASE;
        ObjectNode capsa = local(f);
        capsa.put("keyCommitment", flipHex(capsa.get("keyCommitment").asText()));
        resign(capsa, f.creator);

        assertRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, true), Suite.KEY_DECRYPTION_FAILED);
    }

    // The content

    @Test
    void decrypt_contentThatDoesNotOpen_isRefusedEvenWhenSignedByTheCreator() {
        Fixture f = BASE;
        Map<String, Consumer<ObjectNode>> changes = new LinkedHashMap<>();
        changes.put("a subject tag", c -> c.put("subjectAuthTag", flip(c.get("subjectAuthTag").asText())));
        changes.put("a body ciphertext", c -> c.put("encryptedBody", flip(c.get("encryptedBody").asText())));
        changes.put("a structured tag", c -> c.put("structuredAuthTag", flip(c.get("structuredAuthTag").asText())));
        changes.put("a file name tag", c -> file(c, 1).put("filenameAuthTag",
                flip(file(c, 1).get("filenameAuthTag").asText())));
        for (Map.Entry<String, Consumer<ObjectNode>> change : changes.entrySet()) {
            ObjectNode capsa = local(f);
            change.getValue().accept(capsa);
            resign(capsa, f.creator);
            Throwable thrown = refusalOf(f, capsa, f.recipient, f.recipientId, true);
            assertThat(thrown).as(change.getKey()).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.CONTENT_DECRYPTION_FAILED);
        }
    }

    @Test
    void decrypt_textThatIsNotUtf8_isRefusedNotRepaired() {
        Fixture f = BASE;
        byte[] masterKey = masterKeyOf(f);

        for (String field : new String[] {"subject", "body"}) {
            ObjectNode capsa = local(f);
            putText(capsa, field, NOT_UTF8, masterKey);
            resign(capsa, f.creator);
            assertRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, true),
                    Suite.CONTENT_DECRYPTION_FAILED);
        }
    }

    @Test
    void decrypt_fileNameThatIsNotUtf8_isRefused() {
        Fixture f = BASE;
        byte[] masterKey = masterKeyOf(f);
        ObjectNode capsa = local(f);
        byte[] iv = TestHelpers.generateTestIV();
        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(NOT_UTF8, masterKey, iv);
        file(capsa, 0).put("encryptedFilename", Base64Url.encode(encrypted.getCiphertext()));
        file(capsa, 0).put("filenameIV", Base64Url.encode(iv));
        file(capsa, 0).put("filenameAuthTag", Base64Url.encode(encrypted.getAuthTag()));
        resign(capsa, f.creator);

        assertRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, true), Suite.CONTENT_DECRYPTION_FAILED);
    }

    @Test
    void decrypt_structuredDataThatIsNotAJsonObject_isRefused() {
        Fixture f = BASE;
        byte[] masterKey = masterKeyOf(f);

        for (String structured : new String[] {"not json", "[1,2]", "5", "null", "\"text\"", "true"}) {
            ObjectNode capsa = local(f);
            putText(capsa, "structured", structured.getBytes(StandardCharsets.UTF_8), masterKey);
            resign(capsa, f.creator);
            Throwable thrown = refusalOf(f, capsa, f.recipient, f.recipientId, true);
            assertThat(thrown).as(structured).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.CONTENT_DECRYPTION_FAILED);
        }
    }

    @Test
    void decrypt_structuredDataThatIsAJsonObject_isReturned() {
        Fixture f = BASE;
        byte[] masterKey = masterKeyOf(f);
        ObjectNode capsa = local(f);
        putText(capsa, "structured", "{\"a\":{\"b\":[1,2]}}".getBytes(StandardCharsets.UTF_8), masterKey);
        resign(capsa, f.creator);
        ObjectNode empty = local(f);
        putText(empty, "structured", "{}".getBytes(StandardCharsets.UTF_8), masterKey);
        resign(empty, f.creator);

        assertThat(open(f, capsa, f.recipient, f.recipientId, true).getStructured()).containsKey("a");
        assertThat(open(f, empty, f.recipient, f.recipientId, true).getStructured()).isEmpty();
    }

    @Test
    void decrypt_structuredDataThatIsNotExactlyOneStrictJsonObject_isRefused() {
        Fixture f = BASE;
        byte[] masterKey = masterKeyOf(f);
        String[] refused = {
            "{\"a\":1} garbage",
            "{\"a\":1}{\"b\":2}",
            "{\"a\":1,\"a\":2}",
            "{\"a\":{\"b\":1,\"b\":2}}",
            "{\"a\":\"\\ud800\"}",
            "{\"a\":\"\\udc00x\"}",
            "{\"a\":1,}",
            "{\"a\":1e400}",
            "{\"a\":-1e999}",
            "\ufeff{\"a\":1}",
            "{\"a\":".repeat(65) + "1" + "}".repeat(65),
        };

        for (String structured : refused) {
            ObjectNode capsa = local(f);
            putText(capsa, "structured", structured.getBytes(StandardCharsets.UTF_8), masterKey);
            resign(capsa, f.creator);
            Throwable thrown = refusalOf(f, capsa, f.recipient, f.recipientId, true);
            assertThat(thrown).as(structured).isInstanceOf(CapsaraCapsaException.class);
            assertRefused(thrown, f.capsaId, Suite.CONTENT_DECRYPTION_FAILED);
        }
    }

    @Test
    void decrypt_structuredDataThatIsNotValidUtf8_isRefused() {
        Fixture f = BASE;
        ObjectNode capsa = local(f);
        putText(capsa, "structured", new byte[] {'{', '"', 'a', '"', ':', '"', (byte) 0xff, '"', '}'},
                masterKeyOf(f));
        resign(capsa, f.creator);

        assertRefused(f, refusalOf(f, capsa, f.recipient, f.recipientId, true), Suite.CONTENT_DECRYPTION_FAILED);
    }

    @Test
    void decrypt_structuredDataNestedToTheLimit_isReturned() {
        Fixture f = BASE;
        ObjectNode capsa = local(f);
        // Sixty-four containers deep is allowed; a sixty-fifth is refused above
        String structured = "{\"a\":".repeat(64) + "1" + "}".repeat(64);
        putText(capsa, "structured", structured.getBytes(StandardCharsets.UTF_8), masterKeyOf(f));
        resign(capsa, f.creator);

        assertThat(open(f, capsa, f.recipient, f.recipientId, true).getStructured()).containsKey("a");
    }

    @Test
    void decrypt_totalSizeMember_isNeverUsedForTheStatsButMustBeASize() {
        Fixture f = BASE;
        long expected = 0;
        for (EncryptedFileData data : f.built.getFiles()) {
            expected += data.getMetadata().getSize();
        }

        for (String raw : new String[] {"7", "0", "1000.0", "1e3", "1" + "0".repeat(6)}) {
            Object received = withTotalSize(f, raw);
            DecryptedCapsa result = CapsaDecryptor.decrypt(received, PrivateKeyRing.load(
                    f.recipient.getPrivateKeyBundle(), null), f.capsaId, f.recipientId, false);

            assertThat(result.getSubject()).as(raw).isEqualTo("Quarterly report");
            assertThat(result.getStats().getTotalSize()).as(raw).isEqualTo(expected);
        }
        for (String raw : new String[] {"\"x\"", "{\"a\":1}", "[1]", "true", "null", "-5", "1.5",
            "123456789012345678901234567890"}) {
            Object received = withTotalSize(f, raw);

            Throwable thrown = catchThrowable(() -> CapsaDecryptor.decrypt(received, PrivateKeyRing.load(
                    f.recipient.getPrivateKeyBundle(), null), f.capsaId, f.recipientId, false));

            assertThat(thrown).as(raw).isInstanceOf(CapsaraCapsaException.class);
            assertThat(((CapsaraCapsaException) thrown).getCode()).as(raw).isEqualTo("INVALID_RESPONSE");
            assertThat(((CapsaraCapsaException) thrown).getDetails()).as(raw).isEqualTo(java.util.Map.of(
                    "capsaId", f.capsaId, "reason", "MALFORMED_CAPSA", "member", "totalSize"));
        }
    }

    /** The recipient's response with the totalSize member replaced by the given JSON. */
    private static Object withTotalSize(Fixture f, String raw) {
        ObjectNode capsa = response(f, f.recipientId);
        capsa.remove("totalSize");
        String text = capsa.toString();
        return StrictJson.parse(text.substring(0, text.length() - 1) + ",\"totalSize\":" + raw + "}").value();
    }

    @Test
    void capsaModel_readsAWholeNonNegativeTotalSizeAndRefusesAnythingElse() throws Exception {
        for (String raw : new String[] {"7", "0"}) {
            Capsa capsa = CapsaDecryptor.toCapsa(withTotalSize(BASE, raw), BASE.capsaId);

            assertThat(capsa.getTotalSize()).as(raw).isEqualTo(Long.parseLong(raw));
        }
        for (String raw : new String[] {"\"x\"", "{\"a\":1}", "[1]", "null"}) {
            assertThat(catchThrowable(() -> CapsaDecryptor.toCapsa(withTotalSize(BASE, raw), BASE.capsaId)))
                    .as(raw).isInstanceOf(CapsaraCapsaException.class);
        }
        ObjectNode without = response(BASE, BASE.recipientId);
        without.remove("totalSize");
        assertThat(catchThrowable(() -> CapsaDecryptor.toCapsa(StrictJson.parse(without.toString()).value(),
                BASE.capsaId))).isInstanceOf(CapsaraCapsaException.class);
    }

    // verifyCreatorSignature

    @Test
    void verifyCreatorSignature_returnsTheCreatorFingerprint_withoutAPrivateKey() {
        Fixture f = BASE;

        assertThat(CapsaDecryptor.verifyCreatorSignature(tree(response(f, f.recipientId)), f.capsaId, false))
                .isEqualTo(f.creator.getPublicKeyFingerprint());
        assertThat(CapsaDecryptor.verifyCreatorSignature(tree(local(f)), f.capsaId, true))
                .isEqualTo(f.creator.getPublicKeyFingerprint());
    }

    @Test
    void verifyCreatorSignature_refusesWhatDecryptRefuses() {
        Fixture f = BASE;
        ObjectNode tampered = response(f, f.recipientId);
        tampered.put("encryptedBody", flip(tampered.get("encryptedBody").asText()));
        String other = TestHelpers.generateCapsaId();

        Throwable signature = catchThrowable(() -> CapsaDecryptor.verifyCreatorSignature(tree(tampered),
                f.capsaId, false));
        Throwable wrongId = catchThrowable(() -> CapsaDecryptor.verifyCreatorSignature(
                tree(response(f, f.recipientId)), other, false));
        Throwable missingKeys = catchThrowable(() -> CapsaDecryptor.verifyCreatorSignature(
                tree(removing(response(f, f.recipientId), "creatorSigningKeys")), f.capsaId, false));

        assertRefused(f, signature, Suite.SIGNATURE_VERIFICATION_FAILED);
        assertRefused(wrongId, other, Suite.SIGNATURE_VERIFICATION_FAILED);
        assertRefused(f, missingKeys, Suite.SIGNATURE_KEY_MISSING);
    }

    private static ObjectNode removing(ObjectNode node, String member) {
        node.remove(member);
        return node;
    }

    // decryptFileBlob

    private static CachedFileMetadata meta(Fixture f, int index) {
        return CachedFileMetadata.from(f.built.getCapsa().getFiles()[index]);
    }

    private static byte[] blob(Fixture f, int index) {
        return f.built.getFiles()[index].getData();
    }

    private static void assertFileRefused(Throwable thrown, Fixture f, int index, String code) {
        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        CapsaraCapsaException error = (CapsaraCapsaException) thrown;
        assertThat(error.getCode()).isEqualTo(code);
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getMessage()).isEqualTo(Suite.messageFor(code));
        assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", f.capsaId, "fileId",
                f.built.getCapsa().getFiles()[index].getFileId()));
    }

    @Test
    void decryptFileBlob_compressedFile_isDecryptedAndDecompressed() {
        Fixture f = BASE;

        assertThat(meta(f, 0).isCompressed()).isTrue();
        assertThat(CapsaDecryptor.decryptFileBlob(masterKeyOf(f), meta(f, 0), blob(f, 0), f.capsaId,
                CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE)).isEqualTo(f.file0Content);
    }

    @Test
    void decryptFileBlob_uncompressedFile_isDecrypted() {
        Fixture f = BASE;

        assertThat(meta(f, 1).isCompressed()).isFalse();
        assertThat(CapsaDecryptor.decryptFileBlob(masterKeyOf(f), meta(f, 1), blob(f, 1), f.capsaId,
                CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE)).isEqualTo(f.file1Content);
    }

    @Test
    void decryptFileBlob_defaultLimit_isOneGibibyte() {
        assertThat(CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE).isEqualTo(1024L * 1024 * 1024);
    }

    @Test
    void decryptFileBlob_blobWithAFlippedByte_isAHashMismatch() {
        Fixture f = BASE;
        for (int index = 0; index < 2; index++) {
            byte[] changed = blob(f, index).clone();
            changed[changed.length / 2] ^= 1;
            final int file = index;

            Throwable thrown = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(masterKeyOf(f), meta(f, file),
                    changed, f.capsaId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE));

            assertFileRefused(thrown, f, index, Suite.FILE_HASH_MISMATCH);
        }
    }

    @Test
    void decryptFileBlob_truncatedLongerOrForeignBlob_isAHashMismatch() {
        Fixture f = BASE;
        byte[] key = masterKeyOf(f);
        byte[] truncated = Arrays.copyOf(blob(f, 1), blob(f, 1).length - 1);
        byte[] longer = Arrays.copyOf(blob(f, 1), blob(f, 1).length + 1);

        for (byte[] bad : new byte[][] {truncated, longer, blob(f, 0), new byte[0]}) {
            Throwable thrown = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(key, meta(f, 1), bad,
                    f.capsaId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE));
            assertFileRefused(thrown, f, 1, Suite.FILE_HASH_MISMATCH);
        }
    }

    @Test
    void decryptFileBlob_hashIsCheckedBeforeDecryption() {
        Fixture f = BASE;
        byte[] wrongKey = TestHelpers.generateTestMasterKey();
        byte[] changed = blob(f, 1).clone();
        changed[0] ^= 1;

        Throwable badBlob = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(wrongKey, meta(f, 1), changed,
                f.capsaId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE));
        Throwable badKey = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(wrongKey, meta(f, 1), blob(f, 1),
                f.capsaId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE));

        assertFileRefused(badBlob, f, 1, Suite.FILE_HASH_MISMATCH);
        assertFileRefused(badKey, f, 1, Suite.DOWNLOAD_FAILED);
    }

    @Test
    void decryptFileBlob_wrongTagOrMalformedIvOrTag_isADownloadFailure() {
        Fixture f = BASE;
        byte[] key = masterKeyOf(f);
        CachedFileMetadata wrongTag = meta(f, 1);
        wrongTag.setAuthTag(flip(wrongTag.getAuthTag()));
        CachedFileMetadata badIv = meta(f, 1);
        badIv.setIv("!!");
        CachedFileMetadata noTag = meta(f, 1);
        noTag.setAuthTag("");

        for (CachedFileMetadata bad : new CachedFileMetadata[] {wrongTag, badIv, noTag}) {
            Throwable thrown = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(key, bad, blob(f, 1),
                    f.capsaId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE));
            assertFileRefused(thrown, f, 1, Suite.DOWNLOAD_FAILED);
        }
    }

    @Test
    void decryptFileBlob_decompressedSizeThatDiffersFromTheSignedOne_isADownloadFailure() {
        Fixture f = BASE;
        byte[] key = masterKeyOf(f);
        long original = meta(f, 0).getOriginalSize();
        CachedFileMetadata smaller = meta(f, 0);
        smaller.setOriginalSize(original - 1);
        CachedFileMetadata larger = meta(f, 0);
        larger.setOriginalSize(original + 1);
        CachedFileMetadata missing = meta(f, 0);
        missing.setOriginalSize(null);

        for (CachedFileMetadata bad : new CachedFileMetadata[] {smaller, larger, missing}) {
            Throwable thrown = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(key, bad, blob(f, 0),
                    f.capsaId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE));
            assertFileRefused(thrown, f, 0, Suite.DOWNLOAD_FAILED);
        }
    }

    @Test
    void decryptFileBlob_receiverMaximum_appliesToTheSignedOriginalSize() {
        Fixture f = BASE;
        byte[] key = masterKeyOf(f);
        long original = meta(f, 0).getOriginalSize();

        Throwable over = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(key, meta(f, 0), blob(f, 0),
                f.capsaId, original - 1));

        assertFileRefused(over, f, 0, Suite.DOWNLOAD_FAILED);
        assertThat(CapsaDecryptor.decryptFileBlob(key, meta(f, 0), blob(f, 0), f.capsaId, original))
                .isEqualTo(f.file0Content);
    }

    @Test
    void decryptFileBlob_receiverMaximum_doesNotApplyToAFileThatIsNotCompressed() {
        Fixture f = BASE;

        assertThat(CapsaDecryptor.decryptFileBlob(masterKeyOf(f), meta(f, 1), blob(f, 1), f.capsaId, 1))
                .isEqualTo(f.file1Content);
    }

    @Test
    void decryptFileBlob_plainFileThatClaimsToBeCompressed_isADownloadFailure() {
        Fixture f = BASE;
        CachedFileMetadata claim = meta(f, 1);
        claim.setCompressed(true);
        claim.setOriginalSize(3L);

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.decryptFileBlob(masterKeyOf(f), claim, blob(f, 1),
                f.capsaId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE));

        assertFileRefused(thrown, f, 1, Suite.DOWNLOAD_FAILED);
    }

    @Test
    void decryptFileBlob_compressedFileThatClaimsToBePlain_isNotDecompressed() {
        Fixture f = BASE;
        CachedFileMetadata claim = meta(f, 0);
        claim.setCompressed(false);

        byte[] result = CapsaDecryptor.decryptFileBlob(masterKeyOf(f), claim, blob(f, 0), f.capsaId,
                CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE);

        assertThat(result).isNotEqualTo(f.file0Content);
        assertThat(CompressionProvider.decompress(result)).isEqualTo(f.file0Content);
    }

    @Test
    void decryptFileBlob_isGivenTheMetadataOfTheVerifiedCapsa() {
        Fixture f = BASE;
        EncryptedFile file = f.built.getCapsa().getFiles()[0];

        CachedFileMetadata cached = CachedFileMetadata.from(file);

        assertThat(cached.getFileId()).isEqualTo(file.getFileId());
        assertThat(cached.getHash()).isEqualTo(file.getHash());
        assertThat(cached.getSize()).isEqualTo(file.getSize());
        assertThat(cached.getOriginalSize()).isEqualTo(file.getOriginalSize());
    }

    // decryptFilename

    @Test
    void decryptFilename_ofTheBuiltFiles_returnsTheirNames() {
        Fixture f = BASE;
        byte[] key = masterKeyOf(f);
        EncryptedFile first = f.built.getCapsa().getFiles()[0];
        EncryptedFile second = f.built.getCapsa().getFiles()[1];

        assertThat(CapsaDecryptor.decryptFilename(first.getEncryptedFilename(), key, first.getFilenameIV(),
                first.getFilenameAuthTag())).isEqualTo(f.file0Name);
        assertThat(CapsaDecryptor.decryptFilename(second.getEncryptedFilename(), key, second.getFilenameIV(),
                second.getFilenameAuthTag())).isEqualTo(f.file1Name);
    }

    @Test
    void decryptFilename_withAnotherKeyOrAChangedValue_throws() {
        Fixture f = BASE;
        byte[] key = masterKeyOf(f);
        EncryptedFile file = f.built.getCapsa().getFiles()[0];
        String name = file.getEncryptedFilename();
        String iv = file.getFilenameIV();
        String tag = file.getFilenameAuthTag();

        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(name, TestHelpers.generateTestMasterKey(), iv, tag))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("Failed to decrypt filename");
        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(flip(name), key, iv, tag))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(name, key, flip(iv), tag))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(name, key, iv, flip(tag)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void decryptFilename_withMissingOrNonCanonicalValues_throws() {
        Fixture f = BASE;
        byte[] key = masterKeyOf(f);
        EncryptedFile file = f.built.getCapsa().getFiles()[0];
        String name = file.getEncryptedFilename();
        String iv = file.getFilenameIV();
        String tag = file.getFilenameAuthTag();

        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(name, key, iv, null))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(name, key, iv, ""))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(name, key, iv, tag + "="))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename("", key, iv, tag))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(null, key, iv, tag))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void decryptFilename_ofBytesThatAreNotUtf8_throws() {
        byte[] key = TestHelpers.generateTestMasterKey();
        byte[] iv = TestHelpers.generateTestIV();
        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(NOT_UTF8, key, iv);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFilename(Base64Url.encode(encrypted.getCiphertext()), key,
                Base64Url.encode(iv), Base64Url.encode(encrypted.getAuthTag())))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("UTF-8");
    }

    @Test
    void decryptFilename_roundTripsAnyName() {
        byte[] key = TestHelpers.generateTestMasterKey();
        for (String original : new String[] {"document.pdf", "\u6587\u6863-\u6863\u6848.pdf",
            "\u00dcn\u00efc\u00f6d\u00e9 \ud83d\ude00.txt", "a"}) {
            byte[] iv = TestHelpers.generateTestIV();
            AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(
                    original.getBytes(StandardCharsets.UTF_8), key, iv);

            assertThat(CapsaDecryptor.decryptFilename(Base64Url.encode(encrypted.getCiphertext()), key,
                    Base64Url.encode(iv), Base64Url.encode(encrypted.getAuthTag()))).isEqualTo(original);
        }
    }

    // toCapsa

    @Test
    void toCapsa_bindsAParsedResponse() {
        Fixture f = BASE;

        Capsa capsa = CapsaDecryptor.toCapsa(tree(response(f, f.recipientId)), f.capsaId);

        assertThat(capsa.getId()).isEqualTo(f.capsaId);
        assertThat(capsa.getCreator()).isEqualTo(f.creatorId);
        assertThat(capsa.getVersion()).isEqualTo("3.0.0");
        assertThat(capsa.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(capsa.getKeyCommitment()).isEqualTo(f.built.getCapsa().getKeyCommitment());
        assertThat(capsa.getSignatures()).hasSize(2);
        assertThat(capsa.getKeychain().getKeys()).hasSize(1);
        assertThat(capsa.getKeychain().getDigests()).hasSize(3);
        assertThat(capsa.getCreatorSigningKeys().getMlDsa87PublicKey())
                .isEqualTo(f.creator.getPublicKeyBundle().getMlDsa87PublicKey());
        assertThat(capsa.getFiles()).hasSize(2);
    }

    @Test
    void toCapsa_numberWrittenInExponentForm_bindsAsAnInteger() {
        Fixture f = BASE;
        long size0 = f.built.getCapsa().getFiles()[0].getSize();
        String text = withNumber(response(f, f.recipientId).toString(), "size", size0, size0 + "e0");

        Capsa capsa = CapsaDecryptor.toCapsa(StrictJson.parse(text).value(), f.capsaId);

        assertThat(capsa.getFiles()[0].getSize()).isEqualTo(size0);
    }

    @Test
    void toCapsa_valueThatIsNotAnObject_isInvalidResponse() {
        String id = TestHelpers.generateCapsaId();

        for (Object value : new Object[] {new ArrayList<>(), "x", StrictJson.NULL, null}) {
            Throwable thrown = catchThrowable(() -> CapsaDecryptor.toCapsa(value, id));
            assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
            CapsaraCapsaException error = (CapsaraCapsaException) thrown;
            assertThat(error.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(error.getStatusCode()).isZero();
            assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", id));
            assertThat(error.getMessage()).isEqualTo("Invalid response from the API for capsa " + id + ".");
        }
    }

    @Test
    void toCapsa_memberOfTheWrongType_isInvalidResponse() {
        Fixture f = BASE;
        ObjectNode capsa = response(f, f.recipientId);
        capsa.put("keychain", 5);

        Throwable thrown = catchThrowable(() -> CapsaDecryptor.toCapsa(tree(capsa), f.capsaId));

        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        assertThat(((CapsaraCapsaException) thrown).getCode()).isEqualTo("INVALID_RESPONSE");
    }
}
