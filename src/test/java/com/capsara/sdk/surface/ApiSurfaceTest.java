package com.capsara.sdk.surface;

import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The public API matches the API surface manifest, a copy of which this module carries in
 * src/test/resources/api-surface.json. The test reads the compiled classes outside the
 * internal packages by reflection and fails on any difference, in either direction.
 *
 * <p>surface-baseline.json (next to this class in src/test/resources) lists known differences still
 * to be closed; a listed difference that no longer occurs fails the test too, so the list only
 * shrinks. SURFACE_DUMP=&lt;file&gt; writes the surface; SURFACE_WRITE_BASELINE=1 rewrites the
 * baseline from the differences found.
 *
 * <p>The manifest also forbids any public member named for a master key or private key material,
 * apart from the few it names. That check reads the real API and ignores the baseline.
 */
class ApiSurfaceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final Path BASELINE = Paths.get("src", "test", "resources", "surface-baseline.json");

    private static List<String> missing;
    private static List<String> extra;
    private static List<String> knownMissing;
    private static List<String> knownExtra;
    private static List<String> forbidden;

    @BeforeAll
    static void compare() throws Exception {
        List<String> actual = SurfaceExtractor.extract();
        JsonNode manifest = readManifest();
        List<String> expected = manifestLines(manifest);
        forbidden = forbiddenLines(actual, manifest);

        String dump = System.getenv("SURFACE_DUMP");
        if (dump != null && !dump.isEmpty()) {
            Files.write(Paths.get(dump), actual);
        }

        Set<String> actualSet = new HashSet<>(actual);
        Set<String> expectedSet = new HashSet<>(expected);
        missing = expected.stream().filter(l -> !actualSet.contains(l)).collect(Collectors.toList());
        extra = actual.stream().filter(l -> !expectedSet.contains(l)).collect(Collectors.toList());

        if ("1".equals(System.getenv("SURFACE_WRITE_BASELINE"))) {
            Map<String, List<String>> baseline = new LinkedHashMap<>();
            baseline.put("missing", missing);
            baseline.put("extra", extra);
            DefaultPrettyPrinter printer = new DefaultPrettyPrinter()
                    .withArrayIndenter(new DefaultIndenter("  ", "\n"))
                    .withObjectIndenter(new DefaultIndenter("  ", "\n"));
            String json = MAPPER.writer(printer).writeValueAsString(baseline);
            Files.write(BASELINE, (json + "\n").getBytes(StandardCharsets.UTF_8));
        }

        knownMissing = new ArrayList<>();
        knownExtra = new ArrayList<>();
        if (Files.exists(BASELINE)) {
            JsonNode known = MAPPER.readTree(BASELINE.toFile());
            known.path("missing").forEach(n -> knownMissing.add(n.asText()));
            known.path("extra").forEach(n -> knownExtra.add(n.asText()));
        }
    }

    @Test
    void hasEveryTypeAndMemberTheManifestLists() {
        assertEquals(List.of(), missing.stream().filter(l -> !knownMissing.contains(l)).collect(Collectors.toList()));
    }

    @Test
    void hasNoPublicTypeOrMemberTheManifestDoesNotList() {
        assertEquals(List.of(), extra.stream().filter(l -> !knownExtra.contains(l)).collect(Collectors.toList()));
    }

    @Test
    void hasNoPublicMemberThatReadsOrWritesAMasterKeyOrPrivateKeyMaterial() {
        assertEquals(List.of(), forbidden);
    }

    @Test
    void listsInTheBaselineOnlyDifferencesThatStillOccur() {
        assertEquals(List.of(), knownMissing.stream().filter(l -> !missing.contains(l)).collect(Collectors.toList()));
        assertEquals(List.of(), knownExtra.stream().filter(l -> !extra.contains(l)).collect(Collectors.toList()));
    }

    private static JsonNode readManifest() throws IOException {
        try (InputStream in = ApiSurfaceTest.class.getResourceAsStream("/api-surface.json")) {
            return MAPPER.readTree(in);
        }
    }

    /**
     * The public lines the forbidden-members rule refuses: a type or member named for a master key
     * or private key material that the rule does not name. Only the name counts, so a parameter or
     * a return type is not looked at.
     */
    private static List<String> forbiddenLines(List<String> actual, JsonNode manifest) {
        JsonNode rule = manifest.path("forbiddenMembers");
        List<String> patterns = new ArrayList<>();
        rule.path("patterns").forEach(n -> patterns.add(n.asText()));
        if (patterns.isEmpty()) {
            throw new IllegalStateException("the manifest has no forbidden-members rule");
        }
        Set<String> permittedOwners = new HashSet<>();
        Set<String> permittedLines = new HashSet<>();
        for (String list : List.of("exceptions", "outsideTheRule")) {
            for (JsonNode entry : rule.path(list)) {
                permit(manifest, entry, permittedOwners, permittedLines);
            }
        }
        List<String> refused = new ArrayList<>();
        for (String line : actual) {
            int at = line.indexOf("::");
            String owner;
            String name;
            if (line.startsWith("type ")) {
                owner = line.substring(5).split("[ <]", 2)[0];
                name = owner;
            } else if (at < 0) {
                owner = "";
                name = line;
            } else {
                owner = line.substring(0, at);
                name = owner + "::" + nameOf(line.substring(at + 2));
            }
            String normalized = name.toLowerCase(Locale.ROOT).replace("_", "");
            if (patterns.stream().anyMatch(normalized::contains)
                    && !permittedOwners.contains(owner) && !permittedLines.contains(line)) {
                refused.add(line);
            }
        }
        return refused;
    }

    /** Adds what one entry of the rule permits: a whole type, or the signatures of one member. */
    private static void permit(JsonNode manifest, JsonNode entry, Set<String> owners, Set<String> lines) {
        for (JsonNode type : manifest.path("types")) {
            JsonNode owner = type.path("names").path("java");
            if (!owner.isTextual() || !type.path("name").asText().equals(entry.path("type").asText())) {
                continue;
            }
            if (!entry.has("member")) {
                owners.add(owner.asText());
                continue;
            }
            for (JsonNode member : type.path("members")) {
                if (member.path("name").asText().equals(entry.path("member").asText())) {
                    member.path("java").forEach(sig -> lines.add(owner.asText() + "::" + sig.asText()));
                }
            }
        }
    }

    /** A signature up to its parameters or type: the part that names the member. */
    private static String nameOf(String signature) {
        for (int i = 1; i < signature.length(); i++) {
            if ("(:<=".indexOf(signature.charAt(i)) >= 0) {
                return signature.substring(0, i);
            }
        }
        return signature;
    }

    private static List<String> manifestLines(JsonNode manifest) {
        List<String> lines = new ArrayList<>();
        for (JsonNode type : manifest.path("types")) {
            JsonNode name = type.path("names").path("java");
            if (!name.isTextual()) {
                continue;
            }
            String owner = name.asText();
            lines.add("type " + owner + " " + type.path("decl").path("java").asText());
            for (JsonNode member : type.path("members")) {
                for (JsonNode sig : member.path("java")) {
                    lines.add(owner + "::" + sig.asText());
                }
            }
        }
        lines.sort(String::compareTo);
        return lines;
    }
}
