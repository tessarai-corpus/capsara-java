package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.RawPublic;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PublicKeyBundle;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeyGeneratorTest {

    private static final ObjectMapper MAPPER = JsonMapper.getInstance();

    private static void assertSuite(ThrowingCallable call, String code) {
        assertThatThrownBy(call).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getCode()).isEqualTo(code));
    }

    @Test
    void generateKeyBundle_namesTheSuiteAndGivesAFingerprint() {
        GeneratedKeyBundle generated = KeyGenerator.generateKeyBundle();
        assertThat(generated.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(generated.getPublicKeyBundle().getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(generated.getPublicKeyFingerprint()).matches("[a-f0-9]{64}");
        assertThat(generated.getPrivateKeyBundle()).isNotBlank();
    }

    @Test
    void generateKeyBundle_givesPublicKeysOfTheFixedEncodedLengths() {
        PublicKeyBundle publicBundle = KeyGenerator.generateKeyBundle().getPublicKeyBundle();
        assertThat(publicBundle.getMlKem1024PublicKey()).hasSize(2091);
        assertThat(publicBundle.getEcdhP384PublicKey()).hasSize(130);
        assertThat(publicBundle.getMlDsa87PublicKey()).hasSize(3456);
        assertThat(publicBundle.getEcdsaP384PublicKey()).hasSize(130);
        assertThat(Bytes.b64uStrict(publicBundle.getMlKem1024PublicKey(), Suite.ML_KEM_PUBLIC)).isNotNull();
        assertThat(Bytes.b64uStrict(publicBundle.getEcdhP384PublicKey(), Suite.P384_PUBLIC)).isNotNull();
        assertThat(Bytes.b64uStrict(publicBundle.getMlDsa87PublicKey(), Suite.ML_DSA_PUBLIC)).isNotNull();
        assertThat(Bytes.b64uStrict(publicBundle.getEcdsaP384PublicKey(), Suite.P384_PUBLIC)).isNotNull();
    }

    @Test
    void generateKeyBundle_givesAPublicBundleThatValidates() {
        GeneratedKeyBundle generated = KeyGenerator.generateKeyBundle();
        RawPublic keys = KeyBundles.validatePublicBundle(generated.getPublicKeyBundle().toMap());
        assertThat(KeyBundles.fingerprintOf(keys)).isEqualTo(generated.getPublicKeyFingerprint());
    }

    @Test
    void generateKeyBundle_givesDistinctKeysEachCall() {
        GeneratedKeyBundle first = KeyGenerator.generateKeyBundle();
        GeneratedKeyBundle second = KeyGenerator.generateKeyBundle();
        assertThat(first.getPublicKeyFingerprint()).isNotEqualTo(second.getPublicKeyFingerprint());
        assertThat(first.getPrivateKeyBundle()).isNotEqualTo(second.getPrivateKeyBundle());
        PublicKeyBundle a = first.getPublicKeyBundle();
        PublicKeyBundle b = second.getPublicKeyBundle();
        assertThat(a.getMlKem1024PublicKey()).isNotEqualTo(b.getMlKem1024PublicKey());
        assertThat(a.getEcdhP384PublicKey()).isNotEqualTo(b.getEcdhP384PublicKey());
        assertThat(a.getMlDsa87PublicKey()).isNotEqualTo(b.getMlDsa87PublicKey());
        assertThat(a.getEcdsaP384PublicKey()).isNotEqualTo(b.getEcdsaP384PublicKey());
    }

    @Test
    void generateKeyBundle_neverUsesTheSameP384KeyTwiceInOneBundle() {
        PublicKeyBundle publicBundle = KeyGenerator.generateKeyBundle().getPublicKeyBundle();
        assertThat(publicBundle.getEcdhP384PublicKey()).isNotEqualTo(publicBundle.getEcdsaP384PublicKey());
    }

    @Test
    void generateKeyBundleAsync_givesAWorkingBundle() throws Exception {
        CompletableFuture<GeneratedKeyBundle> future = KeyGenerator.generateKeyBundleAsync();
        GeneratedKeyBundle generated = future.get(60, TimeUnit.SECONDS);
        assertThat(KeyGenerator.calculateFingerprint(generated.getPublicKeyBundle()))
                .isEqualTo(generated.getPublicKeyFingerprint());
        assertThat(KeyGenerator.calculateFingerprintFromPrivateKey(generated.getPrivateKeyBundle()))
                .isEqualTo(generated.getPublicKeyFingerprint());
    }

    @Test
    void generateKeyBundleAsync_givesDistinctBundlesWhenRunTogether() throws Exception {
        List<CompletableFuture<GeneratedKeyBundle>> futures = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            futures.add(KeyGenerator.generateKeyBundleAsync());
        }
        List<String> fingerprints = new ArrayList<>();
        for (CompletableFuture<GeneratedKeyBundle> future : futures) {
            fingerprints.add(future.get(60, TimeUnit.SECONDS).getPublicKeyFingerprint());
        }
        assertThat(fingerprints).doesNotHaveDuplicates();
    }

    @Test
    void calculateFingerprint_agreesWithThePrivateBundleAndTheGeneratedFingerprint() {
        GeneratedKeyBundle generated = KeyGenerator.generateKeyBundle();
        String fromPublic = KeyGenerator.calculateFingerprint(generated.getPublicKeyBundle());
        String fromPrivate = KeyGenerator.calculateFingerprintFromPrivateKey(generated.getPrivateKeyBundle());
        assertThat(fromPublic).isEqualTo(generated.getPublicKeyFingerprint()).isEqualTo(fromPrivate);
    }

    @Test
    void calculateFingerprint_isTheSameForABundleThatWentThroughJson() throws Exception {
        GeneratedKeyBundle generated = KeyGenerator.generateKeyBundle();
        String json = MAPPER.writeValueAsString(generated.getPublicKeyBundle());
        PublicKeyBundle read = MAPPER.readValue(json, PublicKeyBundle.class);
        assertThat(KeyGenerator.calculateFingerprint(read)).isEqualTo(generated.getPublicKeyFingerprint());
        assertThat(read.toMap()).containsKeys("suite", "mlKem1024PublicKey", "ecdhP384PublicKey",
                "mlDsa87PublicKey", "ecdsaP384PublicKey");
    }

    @Test
    void calculateFingerprint_refusesABundleThatDoesNotValidate() throws Exception {
        assertSuite(() -> KeyGenerator.calculateFingerprint(null), Suite.INVALID_PUBLIC_KEY);
        PublicKeyBundle truncated = new PublicKeyBundle("AAAA", "AAAA", "AAAA", "AAAA");
        assertSuite(() -> KeyGenerator.calculateFingerprint(truncated), Suite.INVALID_PUBLIC_KEY);
        PublicKeyBundle notAnObject = MAPPER.readValue("\"text\"", PublicKeyBundle.class);
        assertSuite(() -> KeyGenerator.calculateFingerprint(notAnObject), Suite.INVALID_PUBLIC_KEY);
        PublicKeyBundle withExtra = MAPPER.readValue(
                MAPPER.writeValueAsString(KeyGenerator.generateKeyBundle().getPublicKeyBundle())
                        .replace("{", "{\"extra\":1,"), PublicKeyBundle.class);
        assertSuite(() -> KeyGenerator.calculateFingerprint(withExtra), Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void calculateFingerprintFromPrivateKey_refusesATextThatIsNotAPrivateBundle() {
        assertSuite(() -> KeyGenerator.calculateFingerprintFromPrivateKey(null), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> KeyGenerator.calculateFingerprintFromPrivateKey(""), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> KeyGenerator.calculateFingerprintFromPrivateKey("-----BEGIN PRIVATE KEY-----"),
                Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> KeyGenerator.calculateFingerprintFromPrivateKey("{}"), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void publicBundleOf_writesTheFourKeysAsBase64urlInTheWireOrder() {
        GeneratedKeyBundle generated = KeyGenerator.generateKeyBundle();
        RawPublic keys = KeyBundles.validatePublicBundle(generated.getPublicKeyBundle().toMap());
        PublicKeyBundle rebuilt = KeyGenerator.publicBundleOf(keys);
        assertThat(rebuilt.toMap()).isEqualTo(generated.getPublicKeyBundle().toMap());
        assertThat(new ArrayList<>(rebuilt.toMap().keySet())).containsExactly("suite", "mlKem1024PublicKey",
                "ecdhP384PublicKey", "mlDsa87PublicKey", "ecdsaP384PublicKey");
        assertThat(rebuilt.getMlKem1024PublicKey()).isEqualTo(Bytes.b64u(keys.getMlKem()));
    }
}
