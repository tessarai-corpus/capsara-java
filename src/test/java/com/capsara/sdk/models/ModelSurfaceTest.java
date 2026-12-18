package com.capsara.sdk.models;

import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaUploadData;
import com.capsara.sdk.internal.json.JsonMapper;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Models expose only what the API supports. */
class ModelSurfaceTest {

    @Test
    void capsaStatus_hasNoLegalHold_andAStatusItDoesNotKnowIsUnknown() {
        assertThat(CapsaStatus.values()).extracting(CapsaStatus::getValue)
                .containsExactly("active", "soft_deleted", "expired", "unknown");
        assertThat(CapsaStatus.fromString("legal_hold")).isEqualTo(CapsaStatus.UNKNOWN);
        assertThat(CapsaStatus.fromString("")).isEqualTo(CapsaStatus.UNKNOWN);
        assertThat(CapsaStatus.fromString("unknown")).isEqualTo(CapsaStatus.UNKNOWN);
        assertThat(CapsaStatus.fromString("soft_deleted")).isEqualTo(CapsaStatus.SOFT_DELETED);
        assertThat(CapsaStatus.fromString("active")).isEqualTo(CapsaStatus.ACTIVE);
        assertThat(CapsaStatus.fromString("expired")).isEqualTo(CapsaStatus.EXPIRED);
        // The text is compared exactly: another casing is a status this SDK does not know
        assertThat(CapsaStatus.fromString("Soft_Deleted")).isEqualTo(CapsaStatus.UNKNOWN);
        assertThat(CapsaStatus.fromString("ACTIVE")).isEqualTo(CapsaStatus.UNKNOWN);
        assertThat(CapsaStatus.fromString(" active")).isEqualTo(CapsaStatus.UNKNOWN);
        assertThat(CapsaStatus.fromString(null)).isNull();
    }

    /** A complete capsa response (the first response of the shared capsa vector) with the given status, or none. */
    private static com.fasterxml.jackson.databind.node.ObjectNode completeCapsa(String status) {
        Object capsa = com.capsara.sdk.pq1.Pq1VectorSupport.obj(com.capsara.sdk.pq1.Pq1VectorSupport.list(
                com.capsara.sdk.pq1.Pq1VectorSupport.obj(
                        com.capsara.sdk.pq1.Pq1VectorSupport.vectors("capsa.json", "capsa").get(0))
                        .get("responses")).get(0)).get("capsa");
        com.fasterxml.jackson.databind.node.ObjectNode node =
                (com.fasterxml.jackson.databind.node.ObjectNode) com.capsara.sdk.internal.json.StrictJson
                        .toJsonNode(capsa);
        node.remove("status");
        if (status != null) {
            node.put("status", status);
        }
        return node;
    }

    @Test
    void status_isReadAsTheEnumOnTheRecordAndTheSummary() throws Exception {
        Capsa expired = JsonMapper.getInstance().treeToValue(completeCapsa("expired"), Capsa.class);
        Capsa later = JsonMapper.getInstance().treeToValue(completeCapsa("archived"), Capsa.class);
        Capsa none = JsonMapper.getInstance().treeToValue(completeCapsa(null), Capsa.class);
        CapsaSummary summary = JsonMapper.getInstance().readValue(
                "{\"id\":\"capsa_1\",\"status\":\"soft_deleted\",\"totalSize\":4096}", CapsaSummary.class);

        assertThat(expired.getStatus()).isEqualTo(CapsaStatus.EXPIRED);
        assertThat(later.getStatus()).isEqualTo(CapsaStatus.UNKNOWN);
        assertThat(none.getStatus()).isNull();
        assertThat(summary.getStatus()).isEqualTo(CapsaStatus.SOFT_DELETED);
        // A list entry that carries a totalSize is read, and the entry keeps no such member
        assertThat(JsonMapper.getInstance().valueToTree(summary).has("totalSize")).isFalse();
        assertThat(Arrays.stream(CapsaSummary.class.getMethods()).map(Method::getName))
                .doesNotContain("getTotalSize", "setTotalSize");
        assertThat(JsonMapper.getInstance().valueToTree(summary).get("status").asText()).isEqualTo("soft_deleted");
    }

    @Test
    void decryptedCapsa_hasNoPublicWayToReadOrSetItsKeyOrItsFields() {
        List<String> names = Arrays.stream(DecryptedCapsa.class.getMethods()).map(Method::getName)
                .collect(java.util.stream.Collectors.toList());

        assertThat(names).contains("clearMasterKey", "getStats", "getStatus")
                .doesNotContain("getMasterKey", "setMasterKey", "getStatusValue", "getTotalSize", "getFileCount")
                .noneMatch(name -> name.startsWith("set"));
        assertThat(DecryptedCapsa.class.getConstructors()).isEmpty();
        assertThat(Arrays.stream(CapsaStats.class.getMethods()).map(Method::getName))
                .contains("getTotalSize", "getFileCount", "getLastAccessedAt");
    }

    @Test
    void sendFailure_namesItsMessageError() throws Exception {
        SendFailure failure = new SendFailure();
        failure.setIndex(2);
        failure.setCode("BUILD_FAILED");
        failure.setError("no recipient");

        JsonNode written = JsonMapper.getInstance().valueToTree(failure);

        assertThat(failure.getError()).isEqualTo("no recipient");
        assertThat(written.get("error").asText()).isEqualTo("no recipient");
        assertThat(written.has("message")).isFalse();
        assertThat(Arrays.stream(SendFailure.class.getMethods()).map(Method::getName))
                .doesNotContain("getMessage", "setMessage");
        assertThat(SendResult.class.getMethod("getErrors").getGenericReturnType().getTypeName())
                .isEqualTo("java.util.List<com.capsara.sdk.models.SendFailure>");
        assertThat(SendResult.class.getMethod("getCreated").getGenericReturnType().getTypeName())
                .isEqualTo("java.util.List<com.capsara.sdk.models.CreatedCapsa>");
    }

    @Test
    void auditEntry_carriesNoIdOrPackageId_andIgnoresThemIfSent() throws Exception {
        assertThat(Arrays.stream(AuditEntry.class.getMethods()).map(Method::getName))
                .contains("getAction", "getParty", "getTimestamp")
                .doesNotContain("getId", "setId", "getPackageId", "setPackageId");

        AuditEntry entry = JsonMapper.getInstance().readValue(
                "{\"id\":\"x\",\"packageId\":\"capsa_1\",\"action\":\"accessed\",\"party\":\"party_a\"}",
                AuditEntry.class);

        assertThat(entry.getAction()).isEqualTo("accessed");
        assertThat(entry.getParty()).isEqualTo("party_a");
    }

    @Test
    void createAuditEntryRequest_carriesOnBehalfOfButDoesNotSerializeIt() throws Exception {
        CreateAuditEntryRequest entry = new CreateAuditEntryRequest("processed", null);
        assertThat(entry.getOnBehalfOf()).isNull();

        entry.setOnBehalfOf(OnBehalfOf.parties("party_a"));

        assertThat(entry.getOnBehalfOf().getPartyIds()).containsExactly("party_a");
        assertThat(JsonMapper.getInstance().valueToTree(entry).has("onBehalfOf")).isFalse();
    }

    @Test
    void createAuditEntryResponse_readsSuccess() throws Exception {
        assertThat(JsonMapper.getInstance().readValue("{\"success\":true}", CreateAuditEntryResponse.class)
                .isSuccess()).isTrue();
        assertThat(new CreateAuditEntryResponse().isSuccess()).isFalse();
    }

    @Test
    void rotateKeyOptions_holdTheCallbackAndTheReason() {
        RotateKeyOptions options = new RotateKeyOptions();
        assertThat(options.getOnKeyBundleGenerated()).isNull();
        assertThat(options.getReason()).isNull();
        java.util.function.Consumer<GeneratedKeyBundle> callback = bundle -> { };

        options.setOnKeyBundleGenerated(callback);
        options.setReason("scheduled");

        assertThat(options.getOnKeyBundleGenerated()).isSameAs(callback);
        assertThat(options.getReason()).isEqualTo("scheduled");
    }

    @Test
    void systemLimits_alwaysCarryAValue_andTheDefaultsSaySo() {
        SystemLimits defaults = SystemLimits.DEFAULT;

        assertThat(defaults.isFromDefaults()).isTrue();
        assertThat(defaults.getMaxRequestSize()).isEqualTo(2147483648L);
        assertThat(defaults.getMaxRequestFieldBytes()).isEqualTo(67108864L);
        assertThat(defaults.getMaxFilesPerRequest()).isEqualTo(500);
        assertThat(defaults.getMaxCapsasPerRequest()).isEqualTo(500);
        assertThat(defaults.getMaxExpirationDays()).isEqualTo(3650d);
        assertThat(new SystemLimits().isFromDefaults()).isFalse();
        assertThat(Arrays.stream(SystemLimits.class.getMethods()).map(Method::getName))
                .doesNotContain("effectiveMaxExpirationDays");
        assertThat(SystemLimits.class.getConstructors()).hasSize(1);
    }

    @Test
    void fileInput_isMadeFromBytes_andCompressionCanOnlyBeTurnedOff() {
        FileInput input = FileInput.fromBytes(new byte[] {1, 2, 3}, "a.bin", "application/octet-stream");

        assertThat(input.getFilename()).isEqualTo("a.bin");
        assertThat(input.getMimetype()).isEqualTo("application/octet-stream");
        assertThat(input.getCompress()).isNull();
        assertThat(input.withoutCompression()).isSameAs(input);
        assertThat(input.getCompress()).isFalse();
        assertThat(FileInput.fromBytes(new byte[] {1}, "b.bin").getMimetype()).isNull();
        assertThat(Arrays.stream(FileInput.class.getMethods()).map(Method::getName))
                .doesNotContain("fromData", "withCompression");
    }

    @Test
    void onBehalfOf_statesItsPartyIds() {
        assertThat(OnBehalfOf.parties("party_a", "party_b").getPartyIds()).containsExactly("party_a", "party_b");
        assertThat(OnBehalfOf.parties("party_a").isAll()).isFalse();
        assertThat(OnBehalfOf.all().isAll()).isTrue();
        assertThat(OnBehalfOf.all().getPartyIds()).isEmpty();
        assertThat(Arrays.stream(OnBehalfOf.class.getMethods()).map(Method::getName))
                .doesNotContain("getParties", "key");
    }

    @Test
    void listFilters_haveNoLegalHoldFilter() {
        assertThat(Arrays.stream(CapsaListFilters.class.getMethods()).map(Method::getName))
                .noneMatch(name -> name.toLowerCase().contains("legalhold"));
    }

    @Test
    void keyHistoryEntry_exposesTheApiFields() {
        assertThat(Arrays.stream(KeyHistoryEntry.class.getMethods()).map(Method::getName))
                .contains("getKeyFingerprint", "getRotatedAt", "getRotatedBy", "getReason", "getEnvelopesAffected")
                .doesNotContain("getPublicKey", "getRevokedAt", "isActive");
    }

    @Test
    void partyInfo_carriesNoKey_andIgnoresOneTheServerMightSend() throws Exception {
        assertThat(Arrays.stream(PartyInfo.class.getMethods()).map(Method::getName))
                .contains("getId", "getEmail", "getName", "getKind")
                .doesNotContain("getPublicKey", "setPublicKey", "getPublicKeyFingerprint",
                        "setPublicKeyFingerprint");

        AuthResponse response = JsonMapper.getInstance().readValue(
                "{\"party\":{\"id\":\"party_1\",\"email\":\"a@b.c\",\"name\":\"n\",\"kind\":\"agent\","
                        + "\"publicKey\":\"x\",\"publicKeyFingerprint\":\"fp\"},\"accessToken\":\"t\"}",
                AuthResponse.class);

        assertThat(response.getParty().getId()).isEqualTo("party_1");
        assertThat(response.getParty().getKind()).isEqualTo("agent");
        assertThat(response.getAccessToken()).isEqualTo("t");
    }

    @Test
    void partyKey_exposesOnlyTheApiFields() {
        assertThat(Arrays.stream(PartyKey.class.getMethods()).map(Method::getName))
                .contains("getId", "getPublicKeyBundle", "getFingerprint", "getIsDelegate")
                .doesNotContain("getEmail", "setEmail", "getPublicKey");
    }

    @Test
    void partyKey_ignoresAnEmailTheServerMightSend() throws Exception {
        PartyKey key = JsonMapper.getInstance().readValue(
                "{\"id\":\"party_1\",\"email\":\"a@b.c\",\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\"},"
                        + "\"fingerprint\":\"fp\"}", PartyKey.class);
        assertThat(key.getId()).isEqualTo("party_1");
        assertThat(key.getFingerprint()).isEqualTo("fp");
        assertThat(key.getPublicKeyBundle().getSuite()).isEqualTo("CAPSARA-PQ1");
    }

    @Test
    void publicKeyInfo_holdsABundleNotAPem() {
        assertThat(Arrays.stream(PublicKeyInfo.class.getMethods()).map(Method::getName))
                .contains("getPublicKeyBundle", "getKeyFingerprint", "getCreatedAt", "isActive")
                .doesNotContain("getPublicKey");
    }

    @Test
    void keyRotationResult_returnsTheKeyBundle() {
        assertThat(Arrays.stream(KeyRotationResult.class.getMethods()).map(Method::getName))
                .contains("getKeyBundle", "getServerInfo")
                .doesNotContain("getKeyPair");
    }

    @Test
    void generatedKeyBundle_exposesTheBundlesAndTheFingerprint() {
        GeneratedKeyBundle generated = com.capsara.sdk.CapsaraClient.generateKeyBundle();

        assertThat(generated.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(generated.getPublicKeyBundle()).isNotNull();
        assertThat(generated.getPrivateKeyBundle()).startsWith("{");
        assertThat(generated.getPublicKeyFingerprint()).matches("[0-9a-f]{64}");
        assertThat(Arrays.stream(GeneratedKeyBundle.class.getMethods()).map(Method::getName))
                .doesNotContain("getPublicKey", "getPrivateKey", "getFingerprint", "getKeySize");
    }

    @Test
    void decryptedCapsa_exposesTheSuiteFieldsAndNoSingleSignature() {
        assertThat(Arrays.stream(DecryptedCapsa.class.getMethods()).map(Method::getName))
                .contains("getCreatorKeyFingerprint", "getVersion", "getSuite", "getSignatures")
                .doesNotContain("getSignature", "getCreatorPublicKey");
    }

    @Test
    void capsaSignature_holdsOnlyTheAlgorithmAndTheSignature() throws Exception {
        CapsaSignature signature = new CapsaSignature("ML-DSA-87", "abc");

        JsonNode json = JsonMapper.getInstance().valueToTree(signature);

        assertThat(json.fieldNames()).toIterable().containsExactlyInAnyOrder("algorithm", "signature");
        assertThat(JsonMapper.getInstance().treeToValue(json, CapsaSignature.class).getAlgorithm())
                .isEqualTo("ML-DSA-87");
    }

    @Test
    void capsa_bindsTheSuiteMembers() throws Exception {
        String json = "{\"id\":\"capsa_x\",\"createdAt\":\"t\",\"updatedAt\":\"t\",\"creator\":\"p\","
                + "\"totalSize\":0,\"files\":[],\"accessControl\":{},"
                + "\"version\":\"3.0.0\",\"suite\":\"CAPSARA-PQ1\","
                + "\"keyCommitment\":\"" + "a".repeat(64) + "\","
                + "\"creatorSigningKeys\":{\"mlDsa87PublicKey\":\"m\",\"ecdsaP384PublicKey\":\"e\","
                + "\"encryptionKeysHash\":\"h\"},"
                + "\"signatures\":[{\"algorithm\":\"ML-DSA-87\",\"signature\":\"s1\"},"
                + "{\"algorithm\":\"ECDSA-P384-SHA384\",\"signature\":\"s2\"}],"
                + "\"keychain\":{\"keys\":[{\"party\":\"p\",\"encryptedKey\":\"ek\",\"kemCiphertext\":\"kc\","
                + "\"iv\":\"iv\",\"salt\":\"sl\",\"fingerprint\":\"fp\",\"permissions\":[\"read\"]}],"
                + "\"digests\":[\"d1\",\"d2\"]}}";

        Capsa capsa = JsonMapper.getInstance().readValue(json, Capsa.class);

        assertThat(capsa.getVersion()).isEqualTo("3.0.0");
        assertThat(capsa.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(capsa.getKeyCommitment()).hasSize(64);
        assertThat(capsa.getCreatorSigningKeys().getMlDsa87PublicKey()).isEqualTo("m");
        assertThat(capsa.getCreatorSigningKeys().getEcdsaP384PublicKey()).isEqualTo("e");
        assertThat(capsa.getCreatorSigningKeys().getEncryptionKeysHash()).isEqualTo("h");
        assertThat(capsa.getSignatures()).extracting(CapsaSignature::getAlgorithm)
                .containsExactly("ML-DSA-87", "ECDSA-P384-SHA384");
        assertThat(capsa.getKeychain().getDigests()).containsExactly("d1", "d2");
        KeychainEntry entry = capsa.getKeychain().getKeys()[0];
        assertThat(entry.getKemCiphertext()).isEqualTo("kc");
        assertThat(entry.getSalt()).isEqualTo("sl");
        assertThat(entry.getEncryptedKey()).isEqualTo("ek");
    }

    @Test
    void capsa_hasNoCreatorPublicKeyOrSingleSignatureAndKeychainHasNoAlgorithm() throws Exception {
        assertThat(Arrays.stream(Capsa.class.getMethods()).map(Method::getName))
                .doesNotContain("getCreatorPublicKey", "getSignature", "setSignature");
        assertThat(Arrays.stream(CapsaKeychain.class.getMethods()).map(Method::getName))
                .doesNotContain("getAlgorithm", "setAlgorithm");

        Capsa capsa = new Capsa();
        capsa.setKeychain(new CapsaKeychain());
        JsonNode json = JsonMapper.getInstance().valueToTree(capsa);

        assertThat(json.has("signature")).isFalse();
        assertThat(json.has("creatorPublicKey")).isFalse();
        assertThat(json.get("keychain").has("algorithm")).isFalse();
    }

    @Test
    void uploadData_serializesWithoutSignatureDeliveryPriorityOrKeychainAlgorithm() throws Exception {
        CapsaUploadData data = new CapsaUploadData();
        data.setPackageId("capsa_x");
        data.setVersion("3.0.0");
        data.setSuite("CAPSARA-PQ1");
        data.setKeyCommitment("a".repeat(64));
        data.setSignatures(new CapsaSignature[]{new CapsaSignature("ML-DSA-87", "s")});
        data.setKeychain(new CapsaKeychain());

        JsonNode json = JsonMapper.getInstance().valueToTree(data);

        assertThat(json.get("version").asText()).isEqualTo("3.0.0");
        assertThat(json.get("suite").asText()).isEqualTo("CAPSARA-PQ1");
        assertThat(json.get("keyCommitment").asText()).hasSize(64);
        assertThat(json.get("signatures")).hasSize(1);
        assertThat(json.has("signature")).isFalse();
        assertThat(json.has("deliveryPriority")).isFalse();
        assertThat(json.has("algorithm")).isFalse();
        assertThat(json.get("keychain").has("algorithm")).isFalse();
        assertThat(Arrays.stream(CapsaUploadData.class.getMethods()).map(Method::getName))
                .doesNotContain("getSignature", "getDeliveryPriority");
    }

    @Test
    void recipientKeyFingerprints_areNotPartOfTheCreatedCapsaJson() throws Exception {
        CreatedCapsa created = new CreatedCapsa();
        created.setPackageId("capsa_x");
        created.setRecipientKeyFingerprints(List.of(new RecipientKeyFingerprint("party_a", "ab")));

        JsonNode written = JsonMapper.getInstance().valueToTree(created);
        CreatedCapsa read = JsonMapper.getInstance().readValue(
                "{\"packageId\":\"capsa_y\",\"recipientKeyFingerprints\":[{\"party\":\"p\",\"fingerprint\":\"f\"}]}",
                CreatedCapsa.class);

        assertThat(written.has("recipientKeyFingerprints")).isFalse();
        assertThat(read.getRecipientKeyFingerprints()).isEmpty();
        assertThat(created.getRecipientKeyFingerprints()).extracting(RecipientKeyFingerprint::getParty)
                .containsExactly("party_a");
    }
}
