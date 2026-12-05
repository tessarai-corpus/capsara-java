package com.capsara.sdk.models;

import com.capsara.sdk.builder.BuiltCapsa;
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
    void capsaStatus_hasNoLegalHold() {
        assertThat(CapsaStatus.values()).extracting(CapsaStatus::getValue)
                .containsExactly("active", "soft_deleted", "expired");
        assertThat(CapsaStatus.fromString("legal_hold")).isNull();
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
        String json = "{\"id\":\"capsa_x\",\"version\":\"3.0.0\",\"suite\":\"CAPSARA-PQ1\","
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
        BuiltCapsa.CapsaUploadData data = new BuiltCapsa.CapsaUploadData();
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
        assertThat(Arrays.stream(BuiltCapsa.CapsaUploadData.class.getMethods()).map(Method::getName))
                .doesNotContain("getSignature", "getDeliveryPriority");
    }

    @Test
    void recipientKeyFingerprints_areNotPartOfTheCreatedCapsaJson() throws Exception {
        SendResult.CreatedCapsa created = new SendResult.CreatedCapsa();
        created.setPackageId("capsa_x");
        created.setRecipientKeyFingerprints(List.of(new RecipientKeyFingerprint("party_a", "ab")));

        JsonNode written = JsonMapper.getInstance().valueToTree(created);
        SendResult.CreatedCapsa read = JsonMapper.getInstance().readValue(
                "{\"packageId\":\"capsa_y\",\"recipientKeyFingerprints\":[{\"party\":\"p\",\"fingerprint\":\"f\"}]}",
                SendResult.CreatedCapsa.class);

        assertThat(written.has("recipientKeyFingerprints")).isFalse();
        assertThat(read.getRecipientKeyFingerprints()).isEmpty();
        assertThat(created.getRecipientKeyFingerprints()).extracting(RecipientKeyFingerprint::getParty)
                .containsExactly("party_a");
    }
}
