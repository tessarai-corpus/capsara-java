package com.capsara.sdk.helpers;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/** Loads the shared parity vectors. */
class ParityVectorsTest {

    @Test
    void loadsTheSharedParityVectors() throws IOException {
        JsonNode vectors = ParityVectors.load();
        assertThat(vectors.get("version").asInt()).isEqualTo(1);
        assertThat(vectors.get("defaults").get("retry").get("maxRetries").asInt()).isEqualTo(3);
    }

    @Test
    void userAgentPattern_allowsAPreReleaseVersion() throws IOException {
        Pattern pattern = Pattern.compile(ParityVectors.load().get("userAgent").get("pattern").asText());

        assertThat("Capsara-SDK-java/3.0.0-rc.2 (Java 17.0.1; Linux)").matches(pattern);
        assertThat("Capsara-SDK-java/3.0.0 (Java 17.0.1; Linux)").matches(pattern);
        assertThat("Capsara-SDK-java/3.0 (Java 17.0.1; Linux)").doesNotMatch(pattern);
    }

    @Test
    void partyKeyRecords_carryAPublicKeyBundle() throws IOException {
        JsonNode valid = ParityVectors.load().get("partyKeys").get("valid");

        for (JsonNode party : valid.get("parties")) {
            assertThat(party.get("publicKeyBundle").get("suite").asText()).isEqualTo("CAPSARA-PQ1");
            assertThat(party.has("publicKey")).isFalse();
        }
    }

    @Test
    void wireKeychainEntry_listsTheSuiteMembers() throws IOException {
        JsonNode keys = ParityVectors.load().get("wire").get("keychainEntryKeys");

        assertThat(keys).extracting(JsonNode::asText).containsExactly("party", "encryptedKey", "kemCiphertext", "iv",
                "salt", "fingerprint", "permissions", "actingFor");
    }

    @Test
    void theFixture_isTheTypeScriptFixtureByteForByte() throws IOException {
        java.nio.file.Path typescript = java.nio.file.Paths.get("..", "typescript", "tests", "fixtures",
                "parity-vectors.json");
        org.junit.jupiter.api.Assumptions.assumeTrue(java.nio.file.Files.exists(typescript),
                "the TypeScript SDK is not beside this one");

        try (java.io.InputStream in = ParityVectors.class.getResourceAsStream("/parity-vectors.json")) {
            assertThat(in.readAllBytes()).isEqualTo(java.nio.file.Files.readAllBytes(typescript));
        }
    }
}
