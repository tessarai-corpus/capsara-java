package com.capsara.sdk.golden;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PublicKeyBundle;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Golden tests for key bundle generation, fingerprint matching, and the public and private bundle formats.
 */
class AccountGoldenTest {

    private static GeneratedKeyBundle keyBundle;

    @BeforeAll
    static void setUp() {
        keyBundle = SharedKeyFixture.getPrimaryKeyBundle();
    }

    // Key Bundle Generation Tests

    @Test
    void generateKeyBundle_producesValidKeyComponents() {
        assertThat(keyBundle.getPublicKeyBundle()).isNotNull();
        assertThat(keyBundle.getPrivateKeyBundle()).isNotNull().isNotEmpty();
        assertThat(keyBundle.getPublicKeyFingerprint()).isNotNull().isNotEmpty();
        assertThat(keyBundle.getSuite()).isEqualTo("CAPSARA-PQ1");
    }

    @Test
    void generateKeyBundle_publicBundleHasTheFourKeysAtTheirEncodedLengths() {
        PublicKeyBundle bundle = keyBundle.getPublicKeyBundle();

        assertThat(bundle.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(bundle.getMlKem1024PublicKey()).hasSize(2091).matches("[A-Za-z0-9_-]+");
        assertThat(bundle.getEcdhP384PublicKey()).hasSize(130).matches("[A-Za-z0-9_-]+");
        assertThat(bundle.getMlDsa87PublicKey()).hasSize(3456).matches("[A-Za-z0-9_-]+");
        assertThat(bundle.getEcdsaP384PublicKey()).hasSize(130).matches("[A-Za-z0-9_-]+");
        assertThat(bundle.toMap().keySet()).containsExactly("suite", "mlKem1024PublicKey", "ecdhP384PublicKey",
                "mlDsa87PublicKey", "ecdsaP384PublicKey");
    }

    @Test
    void generateKeyBundle_privateBundleIsAPlaintextJsonFile() throws Exception {
        JsonNode text = JsonMapper.getInstance().readTree(keyBundle.getPrivateKeyBundle());

        assertThat(text.isObject()).isTrue();
        assertThat(text.get("type").asText()).isEqualTo("capsara-private-key-bundle");
        assertThat(text.get("suite").asText()).isEqualTo("CAPSARA-PQ1");
        assertThat(text.has("mlKem1024Seed")).isTrue();
        assertThat(text.has("ecdhP384PrivateKey")).isTrue();
        assertThat(text.has("mlDsa87Seed")).isTrue();
        assertThat(text.has("ecdsaP384PrivateKey")).isTrue();
        assertThat(keyBundle.getPrivateKeyBundle()).doesNotContain("-----BEGIN");
    }

    @Test
    void generateKeyBundle_everyCallMakesNewKeys() {
        GeneratedKeyBundle other = CapsaraClient.generateKeyBundle();

        assertThat(other.getPublicKeyFingerprint()).isNotEqualTo(keyBundle.getPublicKeyFingerprint());
        assertThat(other.getPrivateKeyBundle()).isNotEqualTo(keyBundle.getPrivateKeyBundle());
    }

    @Test
    void generateKeyBundleAsync_producesAUsableBundle() {
        GeneratedKeyBundle generated = CapsaraClient.generateKeyBundleAsync().join();

        assertThat(KeyGenerator.calculateFingerprint(generated.getPublicKeyBundle()))
                .isEqualTo(generated.getPublicKeyFingerprint());
    }

    // Fingerprint Tests

    @Test
    void fingerprint_isSixtyFourCharHexString() {
        assertThat(keyBundle.getPublicKeyFingerprint()).hasSize(64);
        assertThat(keyBundle.getPublicKeyFingerprint()).matches("[0-9a-f]{64}");
    }

    @Test
    void calculateFingerprint_matchesGeneratedFingerprint() {
        String recalculated = KeyGenerator.calculateFingerprint(keyBundle.getPublicKeyBundle());

        assertThat(recalculated).isEqualTo(keyBundle.getPublicKeyFingerprint());
    }

    @Test
    void calculateFingerprintFromPrivateKey_matchesTheFingerprintOfThePublicBundle() {
        String derived = KeyGenerator.calculateFingerprintFromPrivateKey(keyBundle.getPrivateKeyBundle());

        assertThat(derived).isEqualTo(keyBundle.getPublicKeyFingerprint());
    }

    @Test
    void calculateFingerprint_changesWithAnyKeyOfTheBundle() {
        PublicKeyBundle primary = keyBundle.getPublicKeyBundle();
        PublicKeyBundle other = SharedKeyFixture.getSecondaryKeyBundle().getPublicKeyBundle();
        PublicKeyBundle swappedSigningKey = new PublicKeyBundle(primary.getMlKem1024PublicKey(),
                primary.getEcdhP384PublicKey(), primary.getMlDsa87PublicKey(), other.getEcdsaP384PublicKey());

        assertThat(KeyGenerator.calculateFingerprint(swappedSigningKey))
                .isNotEqualTo(keyBundle.getPublicKeyFingerprint());
    }

    // Refused input

    @Test
    void calculateFingerprint_ofABundleWithAnExtraMember_isInvalidPublicKey() throws Exception {
        ObjectNode node = (ObjectNode) JsonMapper.getInstance().valueToTree(keyBundle.getPublicKeyBundle());
        node.put("extra", "x");
        PublicKeyBundle withExtra = JsonMapper.getInstance().treeToValue(node, PublicKeyBundle.class);

        assertThatThrownBy(() -> KeyGenerator.calculateFingerprint(withExtra))
                .isInstanceOfSatisfying(SuiteException.class,
                        e -> assertThat(e.getCode()).isEqualTo(Suite.INVALID_PUBLIC_KEY));
    }

    @Test
    void calculateFingerprint_ofNull_isInvalidPublicKey() {
        assertThatThrownBy(() -> KeyGenerator.calculateFingerprint(null))
                .isInstanceOfSatisfying(SuiteException.class,
                        e -> assertThat(e.getCode()).isEqualTo(Suite.INVALID_PUBLIC_KEY));
    }

    @Test
    void calculateFingerprintFromPrivateKey_ofAnRsaPemOrAnEmptyString_isInvalidPrivateKey() {
        String pkcs8Pem = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----";
        for (String unusable : new String[]{"", pkcs8Pem}) {
            assertThatThrownBy(() -> KeyGenerator.calculateFingerprintFromPrivateKey(unusable))
                    .isInstanceOfSatisfying(SuiteException.class,
                            e -> assertThat(e.getCode()).isEqualTo(Suite.INVALID_PRIVATE_KEY));
        }
    }
}
