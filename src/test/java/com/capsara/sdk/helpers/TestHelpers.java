package com.capsara.sdk.helpers;

import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.EncryptedFileData;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.Digests;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.internal.utils.IdGenerator;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;

/**
 * Test helper utilities for SDK tests.
 */
public final class TestHelpers {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper MAPPER = JsonMapper.getInstance();

    private TestHelpers() {
        // Utility class
    }

    /**
     * Generate a test AES-256 master key.
     */
    public static byte[] generateTestMasterKey() {
        return SecureMemory.generateMasterKey();
    }

    /**
     * Generate a test IV (12 bytes for AES-GCM).
     */
    public static byte[] generateTestIV() {
        return SecureMemory.generateIv();
    }

    /**
     * Generate a test party ID.
     */
    public static String generatePartyId() {
        return "party_" + IdGenerator.generate(21);
    }

    /**
     * Generate a test capsa ID: "capsa_" and 22 URL-safe characters, the only form the SDK accepts.
     */
    public static String generateCapsaId() {
        return "capsa_" + IdGenerator.generate(22);
    }

    /**
     * Generate a test file ID: "file_", URL-safe characters and ".enc".
     */
    public static String generateFileId() {
        return "file_" + IdGenerator.generate(16) + ".enc";
    }

    /**
     * Create a party key record for a key bundle, as the key service returns it.
     */
    public static PartyKey createMockPartyKey(String partyId, GeneratedKeyBundle keyBundle) {
        PartyKey partyKey = new PartyKey();
        partyKey.setId(partyId);
        partyKey.setPublicKeyBundle(keyBundle.getPublicKeyBundle());
        partyKey.setFingerprint(keyBundle.getPublicKeyFingerprint());
        return partyKey;
    }

    /**
     * Create a party key record using the primary shared fixture.
     */
    public static PartyKey createMockPartyKey(String partyId) {
        return createMockPartyKey(partyId, SharedKeyFixture.getPrimaryKeyBundle());
    }

    /**
     * The body of a party keys response holding the given records: {@code {"parties":[...]}}.
     */
    public static byte[] partyKeysBody(PartyKey... partyKeys) {
        try {
            return MAPPER.writeValueAsBytes(Map.of("parties", List.of(partyKeys)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The JSON text of a built capsa as the server would return it to one party: the upload body with
     * {@code id} in place of {@code packageId}, {@code creator}, {@code creatorSigningKeys} made from the
     * creator's bundle, timestamps and status, and the keychain cut down to the caller's entries with the
     * digests of every entry beside them.
     *
     * @param built          the built capsa
     * @param creatorPartyId the creator's party ID
     * @param creatorKeys    the creator's key bundle
     * @param callerPartyId  the party the response is for; its own entry is returned, or, when it has
     *                       none, the entries that act for it
     */
    public static String responseJson(BuiltCapsa built, String creatorPartyId, GeneratedKeyBundle creatorKeys,
            String callerPartyId) {
        ObjectNode capsa = complete(built, creatorPartyId, creatorKeys);
        ObjectNode keychain = (ObjectNode) capsa.get("keychain");
        ArrayNode all = (ArrayNode) keychain.get("keys");
        Map<?, ?> tree = (Map<?, ?>) StrictJson.parse(capsa.toString()).value();
        ArrayNode digests = MAPPER.createArrayNode();
        for (Object entry : (List<?>) ((Map<?, ?>) tree.get("keychain")).get("keys")) {
            digests.add(Digests.entryDigest((String) tree.get("id"), creatorPartyId, (Map<?, ?>) entry));
        }
        ArrayNode own = MAPPER.createArrayNode();
        ArrayNode acting = MAPPER.createArrayNode();
        for (int i = 0; i < all.size(); i++) {
            if (callerPartyId.equals(all.get(i).get("party").asText())) {
                own.add(all.get(i));
            } else if (all.get(i).has("actingFor") && all.get(i).get("actingFor").toString()
                    .contains("\"" + callerPartyId + "\"")) {
                acting.add(all.get(i));
            }
        }
        keychain.set("keys", own.size() > 0 ? own : acting);
        keychain.set("digests", digests);
        return capsa.toString();
    }

    /** {@link #responseJson} as UTF-8 bytes, the way a response body arrives. */
    public static byte[] responseBody(BuiltCapsa built, String creatorPartyId, GeneratedKeyBundle creatorKeys,
            String callerPartyId) {
        return responseJson(built, creatorPartyId, creatorKeys, callerPartyId).getBytes(StandardCharsets.UTF_8);
    }

    /** {@link #responseJson} parsed the way the SDK parses a response, for the decryptor. */
    public static Object responseTree(BuiltCapsa built, String creatorPartyId, GeneratedKeyBundle creatorKeys,
            String callerPartyId) {
        return StrictJson.parse(responseJson(built, creatorPartyId, creatorKeys, callerPartyId)).value();
    }

    /**
     * A built capsa in the local shape, parsed: its complete keychain, no {@code keychain.digests}, with
     * {@code id}, {@code creator} and {@code creatorSigningKeys}. Only the decryptor's local entry point
     * accepts it.
     */
    public static Object localTree(BuiltCapsa built, String creatorPartyId, GeneratedKeyBundle creatorKeys) {
        return StrictJson.parse(complete(built, creatorPartyId, creatorKeys).toString()).value();
    }

    private static ObjectNode complete(BuiltCapsa built, String creatorPartyId, GeneratedKeyBundle creatorKeys) {
        ObjectNode upload = MAPPER.valueToTree(built.getCapsa());
        ObjectNode capsa = MAPPER.createObjectNode();
        capsa.put("id", upload.get("packageId").asText());
        capsa.put("createdAt", "2026-01-01T00:00:00.000Z");
        capsa.put("updatedAt", "2026-01-01T00:00:00.000Z");
        capsa.put("status", "active");
        capsa.put("creator", creatorPartyId);
        ObjectNode signingKeys = capsa.putObject("creatorSigningKeys");
        signingKeys.put("mlDsa87PublicKey", creatorKeys.getPublicKeyBundle().getMlDsa87PublicKey());
        signingKeys.put("ecdsaP384PublicKey", creatorKeys.getPublicKeyBundle().getEcdsaP384PublicKey());
        signingKeys.put("encryptionKeysHash", Bytes.hex(KeyBundles.encryptionKeysHash(
                KeyBundles.validatePublicBundle(creatorKeys.getPublicKeyBundle().toMap()))));
        upload.remove("packageId");
        capsa.setAll(upload);
        long totalSize = 0;
        for (EncryptedFileData file : built.getFiles()) {
            totalSize += file.getMetadata().getSize();
        }
        capsa.put("totalSize", totalSize);
        return capsa;
    }

    /**
     * Assert that a builder refused with a code of its own: status 0 and, when a reason is given, exactly
     * {@code details.reason}; with no reason, no details.
     *
     * @param thrown the refusal
     * @param code   the expected code
     * @param reason the expected {@code details.reason}, or null for none
     */
    public static void assertRefusedWith(Throwable thrown, String code, String reason) {
        org.assertj.core.api.Assertions.assertThat(thrown)
                .isExactlyInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class);
        com.capsara.sdk.exceptions.CapsaraException error = (com.capsara.sdk.exceptions.CapsaraException) thrown;
        org.assertj.core.api.Assertions.assertThat(error.getCode()).isEqualTo(code);
        org.assertj.core.api.Assertions.assertThat(error.getStatusCode()).isZero();
        if (reason == null) {
            org.assertj.core.api.Assertions.assertThat(error.getDetails()).isNull();
        } else {
            org.assertj.core.api.Assertions.assertThat(error.getDetails())
                    .isEqualTo(java.util.Map.of("reason", reason));
        }
    }

    /**
     * Assert that a builder refused with BUILD_FAILED and the given reason.
     */
    public static void assertBuildFailed(Throwable thrown, String reason) {
        org.assertj.core.api.Assertions.assertThat(thrown)
                .isExactlyInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class);
        com.capsara.sdk.exceptions.CapsaraException error = (com.capsara.sdk.exceptions.CapsaraException) thrown;
        org.assertj.core.api.Assertions.assertThat(error.getCode()).isEqualTo("BUILD_FAILED");
        org.assertj.core.api.Assertions.assertThat(error.getStatusCode()).isZero();
        org.assertj.core.api.Assertions.assertThat(error.getDetails()).isEqualTo(java.util.Map.of("reason", reason));
    }

    /**
     * Generate random bytes.
     */
    public static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }
}
