package com.capsara.sdk.crypto;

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
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The gzip-only-if-smaller rule against the shared parity vectors: data of at least the threshold
 * size is gzipped, and the gzip is kept only when it is smaller than the original.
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

    private static byte[] dataOf(JsonNode vectorCase) {
        if ("repeat".equals(vectorCase.get("kind").asText())) {
            byte[] data = new byte[vectorCase.get("length").asInt()];
            Arrays.fill(data, (byte) vectorCase.get("byte").asInt());
            return data;
        }
        return Base64.getDecoder().decode(vectorCase.get("data").asText());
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

        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, creator.getPrivateKeyBundle(), null)) {
            builder.setExpiresAt(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addFile(data, "random.bin", "application/octet-stream");

            BuiltCapsa built = builder.build(new PartyKey[] {
                    TestHelpers.createMockPartyKey(CREATOR_ID, creator),
                    TestHelpers.createMockPartyKey(RECIPIENT_ID, recipient)});

            EncryptedFile file = built.getCapsa().getFiles()[0];
            assertThat(file.getCompressed()).isNull();
            assertThat(file.getCompressionAlgorithm()).isNull();
            assertThat(file.getOriginalSize()).isNull();
        }
    }
}
