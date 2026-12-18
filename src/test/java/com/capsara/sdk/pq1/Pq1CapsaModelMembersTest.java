package com.capsara.sdk.pq1;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaKeychain;
import com.capsara.sdk.models.CapsaSignature;
import com.capsara.sdk.models.CreatorSigningKeys;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.KeychainEntry;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * The capsa models read with the plain mapper: a member the server always writes fails to read when it is
 * absent or null, and a member it may leave out reads as null when it is absent. The valid JSON of each model
 * is taken from the base response of the shared raw-capsa vectors.
 */
class Pq1CapsaModelMembersTest {

    private static final ObjectMapper MAPPER = JsonMapper.forCapsaModels();

    private static JsonNode base() throws IOException {
        JsonNode reference = ParityVectors.load().get("rawCapsa").get("base");
        for (Object item : Pq1VectorSupport.vectors("capsa.json", "capsa")) {
            Map<String, Object> vector = Pq1VectorSupport.obj(item);
            if (reference.get("id").asText().equals(vector.get("id"))) {
                Object response = Pq1VectorSupport.list(vector.get("responses")).get(reference.get("response").asInt());
                return StrictJson.toJsonNode(Pq1VectorSupport.obj(response).get("capsa"));
            }
        }
        throw new AssertionError("the base vector of the raw capsa section");
    }

    /** Every member of the list, removed and then set to null in turn, fails to read; the model reads whole. */
    private static <T> void requiredMembers(Class<T> type, JsonNode valid, List<String> required) throws Exception {
        assertThat(MAPPER.readValue(valid.toString(), type)).as("the valid " + type.getSimpleName()).isNotNull();
        for (String member : required) {
            ObjectNode removed = valid.deepCopy();
            removed.remove(member);
            assertThatThrownBy(() -> MAPPER.readValue(removed.toString(), type))
                    .as(type.getSimpleName() + " without " + member).isInstanceOf(JsonMappingException.class);
            ObjectNode nulled = valid.deepCopy();
            nulled.putNull(member);
            assertThatThrownBy(() -> MAPPER.readValue(nulled.toString(), type))
                    .as(type.getSimpleName() + " with " + member + " null").isInstanceOf(JsonProcessingException.class);
        }
    }

    /** Every optional member, removed in turn, reads as null and the model still reads. */
    private static <T> void optionalMembers(Class<T> type, JsonNode valid, Map<String, Function<T, Object>> optional)
            throws Exception {
        for (Map.Entry<String, Function<T, Object>> member : optional.entrySet()) {
            ObjectNode removed = valid.deepCopy();
            removed.remove(member.getKey());
            T read = MAPPER.readValue(removed.toString(), type);
            assertThat(member.getValue().apply(read)).as(type.getSimpleName() + " without " + member.getKey())
                    .isNull();
        }
    }

    private static <T> Map<String, Function<T, Object>> optional(Object... pairs) {
        Map<String, Function<T, Object>> map = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            @SuppressWarnings("unchecked")
            Function<T, Object> read = (Function<T, Object>) pairs[i + 1];
            map.put((String) pairs[i], read);
        }
        return map;
    }

    /** The model reads the valid JSON with one member set to the given JSON, or refuses it. */
    private static <T> boolean reads(Class<T> type, JsonNode valid, String member, String json) throws Exception {
        ObjectNode changed = valid.deepCopy();
        changed.set(member, MAPPER.readTree(json));
        try {
            MAPPER.readValue(changed.toString(), type);
            return true;
        } catch (JsonProcessingException e) {
            return false;
        }
    }

    @Test
    void membersOfTheWrongTypeAreRefusedAndSizesHaveTheirLimits() throws Exception {
        JsonNode capsa = base();
        JsonNode entry = capsa.get("keychain").get("keys").get(0);
        JsonNode file = capsa.get("files").get(0);
        for (String member : Arrays.asList("party", "fingerprint", "encryptedKey", "kemCiphertext", "iv", "salt")) {
            assertThat(reads(KeychainEntry.class, entry, member, "7")).as("entry " + member + " as a number").isFalse();
            assertThat(reads(KeychainEntry.class, entry, member, "true")).as("entry " + member + " as true").isFalse();
        }
        for (String member : Arrays.asList("fileId", "encryptedFilename", "filenameIV", "filenameAuthTag", "iv",
                "authTag", "mimetype", "hash", "hashAlgorithm")) {
            assertThat(reads(EncryptedFile.class, file, member, "7")).as("file " + member + " as a number").isFalse();
            assertThat(reads(EncryptedFile.class, file, member, "true")).as("file " + member + " as true").isFalse();
        }
        for (String member : Arrays.asList("algorithm", "signature")) {
            assertThat(reads(CapsaSignature.class, capsa.get("signatures").get(0), member, "7")).as(member).isFalse();
        }
        assertThat(reads(KeychainEntry.class, entry, "revoked", "\"true\"")).as("revoked as text").isFalse();
        assertThat(reads(EncryptedFile.class, file, "compressed", "\"true\"")).as("compressed as text").isFalse();
        assertThat(reads(EncryptedFile.class, file, "size", "0")).as("file size 0").isFalse();
        assertThat(reads(EncryptedFile.class, file, "originalSize", "0")).as("file originalSize 0").isFalse();
        assertThat(reads(EncryptedFile.class, file, "size", "1")).as("file size 1").isTrue();
        assertThat(reads(EncryptedFile.class, file, "originalSize", "1")).as("file originalSize 1").isTrue();
        assertThat(reads(Capsa.class, capsa, "totalSize", "0")).as("totalSize 0").isTrue();
    }

    @Test
    void capsa() throws Exception {
        JsonNode valid = base();
        requiredMembers(Capsa.class, valid, Arrays.asList("id", "createdAt", "updatedAt", "creator", "keyCommitment",
                "totalSize", "signatures", "keychain", "files", "accessControl"));
        optionalMembers(Capsa.class, valid, optional(
                "status", (Function<Capsa, Object>) Capsa::getStatus,
                "creatorSigningKeys", (Function<Capsa, Object>) Capsa::getCreatorSigningKeys,
                "encryptedStructured", (Function<Capsa, Object>) Capsa::getEncryptedStructured,
                "structuredIV", (Function<Capsa, Object>) Capsa::getStructuredIV,
                "structuredAuthTag", (Function<Capsa, Object>) Capsa::getStructuredAuthTag,
                "encryptedSubject", (Function<Capsa, Object>) Capsa::getEncryptedSubject,
                "subjectIV", (Function<Capsa, Object>) Capsa::getSubjectIV,
                "subjectAuthTag", (Function<Capsa, Object>) Capsa::getSubjectAuthTag,
                "encryptedBody", (Function<Capsa, Object>) Capsa::getEncryptedBody,
                "bodyIV", (Function<Capsa, Object>) Capsa::getBodyIV,
                "bodyAuthTag", (Function<Capsa, Object>) Capsa::getBodyAuthTag,
                "metadata", (Function<Capsa, Object>) Capsa::getMetadata));
    }

    @Test
    void capsaKeychain() throws Exception {
        JsonNode valid = base().get("keychain");
        requiredMembers(CapsaKeychain.class, valid, Arrays.asList("keys"));
        optionalMembers(CapsaKeychain.class, valid,
                optional("digests", (Function<CapsaKeychain, Object>) CapsaKeychain::getDigests));
    }

    @Test
    void keychainEntry() throws Exception {
        JsonNode valid = base().get("keychain").get("keys").get(0);
        requiredMembers(KeychainEntry.class, valid, Arrays.asList("party", "fingerprint", "encryptedKey",
                "kemCiphertext", "iv", "salt", "permissions"));
        optionalMembers(KeychainEntry.class, valid, optional(
                "actingFor", (Function<KeychainEntry, Object>) KeychainEntry::getActingFor,
                "revoked", (Function<KeychainEntry, Object>) KeychainEntry::getRevoked));
    }

    @Test
    void encryptedFile() throws Exception {
        JsonNode valid = base().get("files").get(0);
        requiredMembers(EncryptedFile.class, valid, Arrays.asList("fileId", "encryptedFilename", "filenameIV",
                "filenameAuthTag", "iv", "authTag", "mimetype", "hash", "hashAlgorithm", "size"));
        optionalMembers(EncryptedFile.class, valid, optional(
                "expiresAt", (Function<EncryptedFile, Object>) EncryptedFile::getExpiresAt,
                "compressed", (Function<EncryptedFile, Object>) EncryptedFile::getCompressed,
                "compressionAlgorithm", (Function<EncryptedFile, Object>) EncryptedFile::getCompressionAlgorithm,
                "originalSize", (Function<EncryptedFile, Object>) EncryptedFile::getOriginalSize,
                "transform", (Function<EncryptedFile, Object>) EncryptedFile::getTransform));
    }

    @Test
    void capsaSignature() throws Exception {
        requiredMembers(CapsaSignature.class, base().get("signatures").get(0),
                Arrays.asList("algorithm", "signature"));
    }

    @Test
    void creatorSigningKeys() throws Exception {
        requiredMembers(CreatorSigningKeys.class, base().get("creatorSigningKeys"),
                Arrays.asList("mlDsa87PublicKey", "ecdsaP384PublicKey", "encryptionKeysHash"));
    }
}
