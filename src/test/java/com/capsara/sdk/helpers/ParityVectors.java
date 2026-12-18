package com.capsara.sdk.helpers;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Base64;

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

    /**
     * The payload a gzip vector describes.
     *
     * @param vectors    the parsed document
     * @param vectorCase one case of its gzip group
     * @return the bytes
     */
    public static byte[] gzipCaseData(JsonNode vectors, JsonNode vectorCase) {
        String kind = vectorCase.get("kind").asText();
        switch (kind) {
            case "repeat":
                return repeated(vectorCase.get("byte").asInt(), vectorCase.get("length").asInt());
            case "base64":
                return Base64.getDecoder().decode(vectorCase.get("data").asText());
            case "parts":
                ByteArrayOutputStream joined = new ByteArrayOutputStream();
                for (JsonNode part : vectorCase.get("parts")) {
                    byte[] bytes = gzipPartBytes(vectors, part);
                    joined.write(bytes, 0, bytes.length);
                }
                return joined.toByteArray();
            default:
                throw new IllegalArgumentException("Unknown gzip case kind: " + kind);
        }
    }

    /**
     * The payload of the gzip vector of that name.
     *
     * @param name the name of a case of the gzip group
     * @return the bytes
     * @throws IOException if the vectors cannot be read
     */
    public static byte[] gzipCaseNamed(String name) throws IOException {
        JsonNode vectors = load();
        for (JsonNode vectorCase : vectors.get("gzip").get("cases")) {
            if (vectorCase.get("name").asText().equals(name)) {
                return gzipCaseData(vectors, vectorCase);
            }
        }
        throw new IllegalArgumentException("Unknown gzip case: " + name);
    }

    /**
     * The bytes a set of 256 byte counts stands for: each value repeated its count, in order.
     *
     * @param counts the count of each byte value
     * @return the bytes
     */
    public static byte[] windowBytes(JsonNode counts) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (int value = 0; value < counts.size(); value++) {
            for (int n = counts.get(value).asInt(); n > 0; n--) {
                bytes.write(value);
            }
        }
        return bytes.toByteArray();
    }

    private static byte[] gzipPartBytes(JsonNode vectors, JsonNode part) {
        if (part.has("window")) {
            JsonNode counts = vectors.get("gzip").get("entropy").get("windows").get(part.get("window").asText());
            if (counts == null) {
                throw new IllegalArgumentException("Unknown gzip window: " + part);
            }
            byte[] bytes = windowBytes(counts);
            return part.has("length") ? Arrays.copyOf(bytes, part.get("length").asInt()) : bytes;
        }
        if (part.has("repeat")) {
            return repeated(part.get("repeat").asInt(), part.get("length").asInt());
        }
        if (part.has("lcg")) {
            byte[] bytes = new byte[part.get("length").asInt()];
            int x = (int) part.get("lcg").asLong();
            for (int at = 0; at < bytes.length; at++) {
                x = x * 1664525 + 1013904223;
                bytes[at] = (byte) (x >>> 24);
            }
            return bytes;
        }
        throw new IllegalArgumentException("Unknown gzip part: " + part);
    }

    private static byte[] repeated(int value, int length) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
