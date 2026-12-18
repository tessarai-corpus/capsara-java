package com.capsara.sdk.pq1;

import static org.assertj.core.api.Assertions.assertThat;

import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.json.FixtureJson;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Loading and comparison helpers for the CAPSARA-PQ1 vector tests.
 *
 * <p>The vector files are found under {@code src/test/resources/pq1}, relative to the Maven working
 * directory ({@code java/}). A missing or empty file, or a file of the wrong kind, fails its test.
 * Nothing is skipped.
 *
 * <p>Every file is parsed with the SDK's own strict JSON parser and its trees (maps, lists, strings,
 * {@link StrictJson.Num}, booleans and {@link StrictJson#NULL}) go to the SDK as they are.
 */
public final class Pq1VectorSupport {

    /** The vector directory, relative to the working directory Maven runs the tests in. */
    public static final Path DIR = Paths.get("src", "test", "resources", "pq1");

    /**
     * How many vectors each file this module runs must hold. A file with another count fails its test, so
     * a regenerated vector set cannot gain or lose a vector unnoticed: the numbers are changed here, by
     * hand, when the vectors are.
     */
    private static final Map<String, Integer> VECTORS_PER_FILE = new LinkedHashMap<>();

    /** How many vectors of {@code negative.json} an SDK runs for each operation: 299 in all. */
    private static final Map<String, Integer> SDK_VECTORS_PER_OPERATION = new LinkedHashMap<>();

    static {
        VECTORS_PER_FILE.put("canonical-string.json", 13);
        VECTORS_PER_FILE.put("capsa.json", 4);
        VECTORS_PER_FILE.put("combiner.json", 5);
        VECTORS_PER_FILE.put("entry-digest.json", 15);
        VECTORS_PER_FILE.put("file-digest.json", 14);
        VECTORS_PER_FILE.put("fingerprint.json", 4);
        VECTORS_PER_FILE.put("kem-decaps.json", 8);
        VECTORS_PER_FILE.put("kem-draft-b3.json", 10);
        VECTORS_PER_FILE.put("key-commitment.json", 4);
        VECTORS_PER_FILE.put("negative.json", 532);
        VECTORS_PER_FILE.put("private-bundle.json", 5);
        VECTORS_PER_FILE.put("signatures.json", 15);
        VECTORS_PER_FILE.put("text-digest.json", 11);
        VECTORS_PER_FILE.put("verify-capsa.json", 212);
        VECTORS_PER_FILE.put("wrap.json", 5);

        SDK_VECTORS_PER_OPERATION.put("verify-bundle", 27);
        SDK_VECTORS_PER_OPERATION.put("load-private-bundle", 22);
        SDK_VECTORS_PER_OPERATION.put("decrypt-capsa", 160);
        SDK_VECTORS_PER_OPERATION.put("decrypt-file", 14);
        SDK_VECTORS_PER_OPERATION.put("unwrap", 1);
        SDK_VECTORS_PER_OPERATION.put("build", 69);
        SDK_VECTORS_PER_OPERATION.put("call", 6);
    }

    private Pq1VectorSupport() {
        // Utility class
    }

    /** The pinned per-operation counts of SDK vectors in the negative file. */
    public static Map<String, Integer> sdkVectorsPerOperation() {
        return SDK_VECTORS_PER_OPERATION;
    }

    /** The body of a test that checks one vector and records its mismatches in a {@link Failures}. */
    @FunctionalInterface
    public interface Body {
        /**
         * Check one vector.
         *
         * @param vector the vector object
         * @param vid    the vector's id
         * @param f      where mismatches are recorded
         * @throws Exception any failure; it is recorded against the vector
         */
        void run(Map<String, Object> vector, String vid, Failures f) throws Exception;
    }

    /** Collects the mismatches of a whole file so one run reports every failing vector. */
    public static final class Failures {
        private final List<String> lines = new ArrayList<>();

        /** Record one mismatch. */
        public void add(String line) {
            lines.add(line);
        }

        /** The recorded mismatches. */
        public List<String> lines() {
            return lines;
        }

        /** Record a mismatch when two values differ. */
        public void same(String vid, String what, Object got, Object want) {
            if (!Objects.equals(got, want)) {
                lines.add(vid + ": " + what + ": got " + got + ", want " + want);
            }
        }

        /** Record a mismatch when two byte strings differ. */
        public void sameBytes(String vid, String what, byte[] got, byte[] want) {
            if (!Arrays.equals(got, want)) {
                lines.add(vid + ": " + what + ": got " + (got == null ? null : Bytes.hex(got)) + ", want "
                        + (want == null ? null : Bytes.hex(want)));
            }
        }

        /** Record a mismatch when a condition does not hold. */
        public void isTrue(String vid, String what, boolean condition) {
            if (!condition) {
                lines.add(vid + ": " + what);
            }
        }

        /** Fail once, with every recorded mismatch, if there is any. */
        public void finish(String name, int total) {
            assertThat(lines).as(lines.size() + " of " + total + " " + name + " vectors failed:\n"
                    + String.join("\n", lines)).isEmpty();
        }
    }

    /** The vectors of one file. A missing or empty file, or one of another kind, fails the test. */
    public static List<Object> vectors(String file, String kind) {
        Path path = DIR.resolve(file);
        String text;
        try {
            text = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new AssertionError(path.toAbsolutePath().normalize() + ": " + e, e);
        }
        Map<String, Object> document = obj(FixtureJson.parse(text));
        assertThat(document.get("schema")).as(file + ": schema").isEqualTo("capsara-pq1-vectors/1");
        assertThat(document.get("suite")).as(file + ": suite").isEqualTo("CAPSARA-PQ1");
        assertThat(document.get("kind")).as(file + ": kind").isEqualTo(kind);
        Object list = document.get("vectors");
        assertThat(list).as(file + ": vectors is an array").isInstanceOf(List.class);
        List<Object> vectors = list(list);
        assertThat(vectors).as(file + " has no vectors").isNotEmpty();
        assertThat(VECTORS_PER_FILE).as(file + " has no expected count").containsKey(file);
        assertThat(vectors).as(file + ": number of vectors").hasSize(VECTORS_PER_FILE.get(file));
        return vectors;
    }

    /** Runs a body over every vector of a file and fails once with all mismatches. */
    public static void runFile(String file, String kind, Body body) {
        List<Object> vectors = vectors(file, kind);
        Failures failures = new Failures();
        for (Object vector : vectors) {
            Map<String, Object> map = obj(vector);
            String vid = str(map, "id");
            try {
                body.run(map, vid, failures);
            } catch (Exception | AssertionError e) {
                failures.add(vid + ": " + e);
            }
        }
        failures.finish(file, vectors.size());
    }

    /** The bytes of a file named by a vector, relative to the vector directory. */
    public static byte[] readBlob(String relative) {
        Path path = DIR.resolve(relative);
        try {
            return Files.readAllBytes(path);
        } catch (IOException e) {
            throw new AssertionError(path.toAbsolutePath().normalize() + ": " + e, e);
        }
    }

    // ---- tree helpers ----

    /** A parsed JSON object. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> obj(Object value) {
        assertThat(value).as("an object").isInstanceOf(Map.class);
        return (Map<String, Object>) value;
    }

    /** A parsed JSON array. */
    @SuppressWarnings("unchecked")
    public static List<Object> list(Object value) {
        assertThat(value).as("an array").isInstanceOf(List.class);
        return (List<Object>) value;
    }

    /** True for a missing member or a JSON null. */
    public static boolean absent(Object value) {
        return value == null || value == StrictJson.NULL;
    }

    /** A string member; a missing member or one of another type fails. */
    public static String str(Map<String, Object> object, String name) {
        Object value = object.get(name);
        assertThat(value).as("member " + name + " is a string").isInstanceOf(String.class);
        return (String) value;
    }

    /** A string value, or null for a missing member or a JSON null. */
    public static String strOrNull(Object value) {
        return absent(value) ? null : (String) value;
    }

    /** An integer member. */
    public static long integer(Map<String, Object> object, String name) {
        Object value = object.get(name);
        assertThat(value).as("member " + name + " is a number").isInstanceOf(StrictJson.Num.class);
        return Long.parseLong(((StrictJson.Num) value).token());
    }

    /** A lowercase hex member as bytes. */
    public static byte[] bytes(Map<String, Object> object, String name) {
        return Bytes.unhex(str(object, name));
    }

    /** An array of strings. */
    public static List<String> strings(Object value) {
        List<String> out = new ArrayList<>();
        for (Object item : list(value)) {
            assertThat(item).as("a list of strings").isInstanceOf(String.class);
            out.add((String) item);
        }
        return out;
    }

    // ---- JSON text and comparison ----

    /** Writes a parsed tree back as JSON text: numbers keep their token, strings are escaped. */
    public static String toJson(Object value) {
        StringBuilder out = new StringBuilder();
        write(out, value);
        return out.toString();
    }

    private static void write(StringBuilder out, Object value) {
        if (value instanceof Map) {
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                writeString(out, (String) entry.getKey());
                out.append(':');
                write(out, entry.getValue());
            }
            out.append('}');
        } else if (value instanceof List) {
            out.append('[');
            boolean first = true;
            for (Object item : (List<?>) value) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                write(out, item);
            }
            out.append(']');
        } else if (value instanceof String) {
            writeString(out, (String) value);
        } else if (value instanceof StrictJson.Num) {
            out.append(((StrictJson.Num) value).token());
        } else if (value instanceof Boolean) {
            out.append(value);
        } else {
            out.append("null");
        }
    }

    private static void writeString(StringBuilder out, String text) {
        out.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        out.append('"');
    }

    /**
     * Whether a parsed tree and a Java value (maps, lists, numbers as the SDK's JSON mapper reads them)
     * hold the same JSON. Numbers compare by value, so 1 and 1.0 are equal.
     */
    public static boolean sameJson(Object tree, Object javaValue) {
        JsonNode left = StrictJson.toJsonNode(tree);
        JsonNode right = JsonMapper.getInstance().valueToTree(javaValue);
        return nodesEqual(left, right);
    }

    private static boolean nodesEqual(JsonNode a, JsonNode b) {
        if (a.isNumber() && b.isNumber()) {
            return a.decimalValue().compareTo(b.decimalValue()) == 0;
        }
        if (a.isObject() && b.isObject()) {
            if (a.size() != b.size()) {
                return false;
            }
            Iterator<Map.Entry<String, JsonNode>> fields = a.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                JsonNode other = b.get(field.getKey());
                if (other == null || !nodesEqual(field.getValue(), other)) {
                    return false;
                }
            }
            return true;
        }
        if (a.isArray() && b.isArray()) {
            if (a.size() != b.size()) {
                return false;
            }
            for (int i = 0; i < a.size(); i++) {
                if (!nodesEqual(a.get(i), b.get(i))) {
                    return false;
                }
            }
            return true;
        }
        return a.equals(b);
    }
}
