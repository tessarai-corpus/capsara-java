package com.capsara.sdk.helpers;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;

/**
 * Loads the shared parity vectors from parity-vectors.json on the test classpath.
 */
public final class ParityVectors {

    private ParityVectors() {
        // Utility class
    }

    /**
     * Read and parse the shared parity vectors.
     *
     * @return the parsed document
     * @throws IOException if the resource is missing or is not valid JSON
     */
    public static JsonNode load() throws IOException {
        try (InputStream in = ParityVectors.class.getResourceAsStream("/parity-vectors.json")) {
            if (in == null) {
                throw new IOException("parity-vectors.json is not on the test classpath");
            }
            return new ObjectMapper().readTree(in);
        }
    }
}
