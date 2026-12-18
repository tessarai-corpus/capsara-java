package com.capsara.sdk.crypto;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.CompressionProvider;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.OffsetDateTime;
import java.util.Iterator;
import java.util.Map;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The gzip-only-if-smaller rule against the shared parity vectors: data of at least the threshold
 * size is gzipped, and the gzip is kept only when it is smaller than the original. Data that already
 * looks compressed or encrypted is not gzipped at all.
 */
class GzipVectorsTest {

    private static final String CREATOR_ID = "party_gzip_creator";
    private static final String RECIPIENT_ID = "party_gzip_recipient";

    private static Stream<JsonNode> cases() throws IOException {
        return StreamSupport.stream(ParityVectors.load().get("gzip").get("cases").spliterator(), false);
    }

    private static JsonNode caseNamed(String name) throws IOException {
        return cases().filter(c -> c.get("name").asText().equals(name)).findFirst().orElseThrow();
    }

    private static byte[] dataOf(JsonNode vectorCase) throws IOException {
        return ParityVectors.gzipCaseData(ParityVectors.load(), vectorCase);
    }

    private static JsonNode entropy() throws IOException {
        return ParityVectors.load().get("gzip").get("entropy");
    }

    @TestFactory
    Stream<DynamicTest> looksDense_matchesEachVector() throws IOException {
        return cases().map(vectorCase -> DynamicTest.dynamicTest("dense: " + vectorCase.get("name").asText(), () -> {
            byte[] data = dataOf(vectorCase);
            String precheck = vectorCase.get("precheck").asText();

            assertThat(data.length < CompressionProvider.SAMPLE_SIZE).isEqualTo("none".equals(precheck));
            assertThat(CompressionProvider.looksDense(data)).isEqualTo("skip".equals(precheck));
            assertThat(precheck).isIn("none", "skip", "try");
        }));
    }

    @Test
    void denseData_isLeftAloneEvenWhenGzipWouldShrinkIt() throws IOException {
        byte[] data = dataOf(caseNamed("sample at the limit"));

        assertThat(CompressionProvider.compress(data).length).isLessThan(data.length);
        assertThat(CompressionProvider.compressIfBeneficial(data).wasCompressed()).isFalse();
    }

    @Test
    void scoreTerm_matchesEachPoint() throws IOException {
        JsonNode points = entropy().get("points");
        assertThat(points.size()).isPositive();
        for (JsonNode point : points) {
            assertThat(CompressionProvider.scoreTerm(point.get(0).asInt())).isEqualTo(point.get(1).asLong());
        }
    }

    @Test
    void scoreTerms_ofEveryCountHashToTheVectorValue() throws IOException, NoSuchAlgorithmException {
        ByteBuffer table = ByteBuffer.allocate((CompressionProvider.SAMPLE_SIZE + 1) * 8);
        for (int count = 0; count <= CompressionProvider.SAMPLE_SIZE; count++) {
            table.putLong(CompressionProvider.scoreTerm(count));
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(table.array())) {
            hex.append(String.format("%02x", b));
        }
        assertThat(hex.toString()).isEqualTo(entropy().get("tableSha256").asText());
    }

    @Test
    void namedWindows_scoreAsTheVectorsSay() throws IOException {
        JsonNode entropy = entropy();
        Iterator<Map.Entry<String, JsonNode>> windows = entropy.get("windows").fields();
        while (windows.hasNext()) {
            Map.Entry<String, JsonNode> window = windows.next();
            assertThat(window.getValue().size()).isEqualTo(256);
            byte[] data = ParityVectors.windowBytes(window.getValue());
            assertThat(data.length).isEqualTo(CompressionProvider.SAMPLE_SIZE);
            assertThat(CompressionProvider.sampleScore(data, 0))
                    .isEqualTo(entropy.get("scores").get(window.getKey()).asLong());
        }
        assertThat(entropy.get("scores").get("at").asLong()).isEqualTo(CompressionProvider.DENSE_SCORE_LIMIT);
        assertThat(entropy.get("scores").get("above").asLong()).isGreaterThan(CompressionProvider.DENSE_SCORE_LIMIT);
    }

    @Test
    void vectors_stateTheRuleTheCodeApplies() throws IOException {
        JsonNode entropy = entropy();
        assertThat(entropy.get("sampleSize").asInt()).isEqualTo(CompressionProvider.SAMPLE_SIZE);
        assertThat(entropy.get("limit").asLong()).isEqualTo(CompressionProvider.DENSE_SCORE_LIMIT);
        assertThat(entropy.get("samplesNeeded").asInt()).isEqualTo(2);
    }

    @TestFactory
    Stream<DynamicTest> compressIfBeneficial_matchesEachVector() throws IOException {
        return cases().map(vectorCase -> DynamicTest.dynamicTest("gzip: " + vectorCase.get("name").asText(), () -> {
            byte[] data = dataOf(vectorCase);
            boolean expectCompressed = vectorCase.get("compressed").asBoolean();

            CompressionProvider.CompressionResult result = CompressionProvider.compressIfBeneficial(data);

            assertThat(result.wasCompressed()).isEqualTo(expectCompressed);
            assertThat(result.getOriginalSize()).isEqualTo(data.length);
            if (expectCompressed) {
                assertThat(result.getCompressionAlgorithm()).isEqualTo("gzip");
                assertThat(result.getData().length).isLessThan(data.length);
            } else {
                assertThat(result.getCompressionAlgorithm()).isNull();
                assertThat(result.getData()).isEqualTo(data);
            }
        }));
    }

    @Test
    void randomVector_isIncompressible() throws IOException {
        byte[] data = dataOf(caseNamed("random 1 KiB"));

        assertThat(CompressionProvider.compress(data).length).isGreaterThanOrEqualTo(data.length);
    }

    @Test
    void build_randomFile_hasNoCompressionMetadata() throws IOException {
        byte[] data = dataOf(caseNamed("random 1 KiB"));
        GeneratedKeyBundle creator = SharedKeyFixture.getPrimaryKeyBundle();
        GeneratedKeyBundle recipient = SharedKeyFixture.getSecondaryKeyBundle();

        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR_ID, creator.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addFile(data, "random.bin", "application/octet-stream");

            BuiltCapsa built = BuilderVectorHooks.build(builder, new PartyKey[] {
                    TestHelpers.createMockPartyKey(CREATOR_ID, creator),
                    TestHelpers.createMockPartyKey(RECIPIENT_ID, recipient)});

            EncryptedFile file = built.getCapsa().getFiles()[0];
            assertThat(file.getCompressed()).isNull();
            assertThat(file.getCompressionAlgorithm()).isNull();
            assertThat(file.getOriginalSize()).isNull();
        }
    }
}
