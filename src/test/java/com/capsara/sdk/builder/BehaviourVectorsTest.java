package com.capsara.sdk.builder;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.MutableClock;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.cache.CapsaCache;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.services.DownloadService;
import com.capsara.sdk.models.AuditEntry;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.CapsaListResponse;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.CapsaStatus;
import com.capsara.sdk.models.CapsaSummary;
import com.capsara.sdk.models.CreateAuditEntryRequest;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.ExpectedCreatorKey;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.GetAuditEntriesResponse;
import com.capsara.sdk.models.KeychainEntry;
import com.capsara.sdk.models.OnBehalfOf;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.RotateKeyOptions;
import com.capsara.sdk.models.SystemLimits;
import com.capsara.sdk.models.VerifyCapsaOptions;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Runs the shared behaviour rows of the parity vectors against the SDK: what each call refuses and when, what it
 * defaults to, what it normalizes and what it counts once. Every row that applies to Java is its own test.
 */
class BehaviourVectorsTest {

    private static final String LANGUAGE = "java";
    private static final String CREATOR_ID = "party_creator_test123";
    private static final String RECIPIENT_ID = "party_recipient";
    private static final String LOGIN_OK = "{\"party\":{\"id\":\"party_me\",\"email\":\"a@b.c\",\"name\":\"Me\","
            + "\"kind\":\"user\"},\"accessToken\":\"access-1\",\"refreshToken\":\"refresh-1\",\"expiresIn\":900}";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final Set<String> ROW_KEYS = Set.of("id", "area", "members", "rule", "when", "op", "languages",
            "without", "expectedFail", "limits", "ready", "steps", "expect", "file", "value", "baseUrl", "options",
            "setup", "respond", "call", "values", "script", "loginRespond", "downloadRespond", "refreshRespond",
            "session", "env", "capsa", "items", "blobs", "onBehalfOf", "privateKey", "capsaId",
            "filesServed", "filesValues");

    private static final Set<String> STEP_KEYS = Set.of("do", "id", "ids", "text", "inDays", "days", "metadata",
            "thenMutate", "data", "key", "value", "depth", "size", "filename", "mimetype", "file", "files", "exists",
            "count", "content", "clearSource", "fails");

    private static final Set<String> CALL_KEYS = Set.of("name", "capsaId", "fileId", "onBehalfOf", "entry",
            "filters", "credentials", "times", "builders", "key", "keys", "callback", "capsaText",
            "expectedCreatorKeyFingerprint", "bundle", "signedSize");

    private static final Set<String> BUILDER_EXPECT_KEYS = Set.of("error", "state", "stateAfter", "built");
    private static final Set<String> CALL_EXPECT_KEYS = Set.of("error", "sent", "request", "requests", "result",
            "statuses", "actions", "builder", "keyBundle", "previousKeysHeld", "callbackError", "callbackCalled",
            "retryMessages", "retryLog", "logWithout", "clientLogIncludes", "refreshes");

    private JsonNode vectors;

    @TestFactory
    Stream<DynamicTest> behaviourRows() throws IOException {
        vectors = ParityVectors.load();
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode row : vectors.path("behaviour").path("rows")) {
            if (!appliesToThisLanguage(row)) {
                continue;
            }
            tests.add(DynamicTest.dynamicTest(row.path("id").asText(), () -> runMarked(row)));
        }
        return tests.stream();
    }

    // ---------------------------------------------------------------------------------------------------
    // Rows
    // ---------------------------------------------------------------------------------------------------

    private static boolean appliesToThisLanguage(JsonNode row) {
        return !row.has("languages") || listsThisLanguage(row.get("languages"));
    }

    private static boolean listsThisLanguage(JsonNode languages) {
        for (JsonNode language : languages) {
            if (LANGUAGE.equals(language.asText())) {
                return true;
            }
        }
        return false;
    }

    /** Runs a row; a row marked as a known difference must fail, and a mark on a row that passes is a failure. */
    private void runMarked(JsonNode row) throws Exception {
        boolean expectedFail = row.has("expectedFail") && listsThisLanguage(row.path("expectedFail").path("languages"));
        if (!expectedFail) {
            runRow(row);
            return;
        }
        boolean failed = false;
        try {
            runRow(row);
        } catch (Exception | AssertionError e) {
            failed = true;
        }
        if (!failed) {
            throw fail("Row " + row.path("id").asText()
                    + " now passes: remove its expectedFail mark.");
        }
    }

    private void runRow(JsonNode row) throws Exception {
        rejectUnknownKeys("row", row, ROW_KEYS);
        String op = row.path("op").asText();
        switch (op) {
            case "builder":
                runBuilder(row);
                break;
            case "fileInput":
                runFileInput(row);
                break;
            case "onBehalfOf":
                runOnBehalfOf(row);
                break;
            case "client.construct":
                runConstruct(row);
                break;
            case "proxy":
                runProxy(row);
                break;
            case "client.call":
                runClientCall(row);
                break;
            case "transport":
                runTransport(row);
                break;
            case "nullArgument":
                runNullArgument(row);
                break;
            case "defaults":
                runDefaults(row);
                break;
            case "withFiles":
                runWithFiles(row);
                break;
            default:
                throw fail("Unknown operation \"" + op + "\"");
        }
    }

    private static AssertionError fail(String message) {
        return new AssertionError(message);
    }

    // ---------------------------------------------------------------------------------------------------
    // Opening a capsa with its files
    // ---------------------------------------------------------------------------------------------------

    /**
     * A getCapsaWithFiles row: a capsa of the shared PQ1 vectors served to the party of the response named, with a
     * download item per file ("link" or "expired") and blob answers per file ("ok", "tampered" or a status), or
     * with "values", one run per downloads member given.
     */
    private void runWithFiles(JsonNode row) throws Exception {
        rejectUnknownKeys("expectation", row.get("expect"),
                Set.of("error", "query", "apiRequests", "blobRequests", "files", "failed"));
        if (!row.has("values") && !row.has("filesValues")) {
            runWithFilesOnce(row, null, null);
            return;
        }
        for (JsonNode value : row.path("values")) {
            try {
                runWithFilesOnce(row, value, null);
            } catch (AssertionError | RuntimeException e) {
                throw new AssertionError("downloads=" + value + ": " + e.getMessage(), e);
            }
        }
        // "filesValues" replaces the files member of the answer
        for (JsonNode value : row.path("filesValues")) {
            try {
                runWithFilesOnce(row, null, value);
            } catch (AssertionError | RuntimeException e) {
                throw new AssertionError("files=" + value + ": " + e.getMessage(), e);
            }
        }
    }

    private void runWithFilesOnce(JsonNode row, JsonNode downloadsValue, JsonNode filesValue) throws Exception {
        JsonNode reference = row.get("capsa");
        JsonNode vector = null;
        try (InputStream in = BehaviourVectorsTest.class.getResourceAsStream("/pq1/capsa.json")) {
            for (JsonNode candidate : MAPPER.readTree(in).get("vectors")) {
                if (candidate.get("id").asText().equals(reference.get("$capsaVector").asText())) {
                    vector = candidate;
                }
            }
        }
        if (vector == null) {
            throw fail("Unknown capsa vector " + reference.get("$capsaVector"));
        }
        JsonNode served = vector.get("responses").get(reference.path("response").asInt(0));
        String partyId = served.get("partyId").asText();
        ObjectNode capsa = (ObjectNode) served.get("capsa").deepCopy();
        List<String> fileIds = new ArrayList<>();
        for (JsonNode file : capsa.get("files")) {
            fileIds.add(file.get("fileId").asText());
        }
        String vectorId = vector.get("id").asText();
        Map<String, byte[]> blobs = new HashMap<>();
        Map<String, Integer> statuses = new HashMap<>();
        for (int i = 0; i < fileIds.size(); i++) {
            JsonNode answer = row.path("blobs").path(i);
            if (answer.isInt()) {
                statuses.put(fileIds.get(i), answer.asInt());
                continue;
            }
            byte[] bytes;
            try (InputStream in = BehaviourVectorsTest.class.getResourceAsStream(
                    "/pq1/" + vectorId + "/" + fileIds.get(i))) {
                bytes = in.readAllBytes();
            }
            if ("tampered".equals(answer.asText("ok"))) {
                bytes[0] = (byte) (bytes[0] ^ 0xff);
            }
            blobs.put(fileIds.get(i), bytes);
        }

        List<String> opens = Collections.synchronizedList(new ArrayList<>());
        int[] counts = new int[2];
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ExecutorService executor = Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable, "behaviour-with-files");
            thread.setDaemon(true);
            return thread;
        });
        server.setExecutor(executor);
        String origin = "http://127.0.0.1:";
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String path = exchange.getRequestURI().getPath();
            int status = 200;
            byte[] body;
            if ("/api/auth/login".equals(path)) {
                body = ("{\"party\":{\"id\":\"" + partyId + "\"},\"accessToken\":\"access-1\","
                        + "\"refreshToken\":\"refresh-1\",\"expiresIn\":900}").getBytes(StandardCharsets.UTF_8);
            } else if (path.startsWith("/blob/")) {
                synchronized (counts) {
                    counts[1]++;
                }
                String fileId = path.substring("/blob/".length());
                if (statuses.containsKey(fileId)) {
                    status = statuses.get(fileId);
                    body = "fault".getBytes(StandardCharsets.UTF_8);
                } else {
                    body = blobs.get(fileId);
                }
            } else {
                synchronized (counts) {
                    counts[0]++;
                }
                String query = exchange.getRequestURI().getRawQuery();
                opens.add(path + "?" + (query == null ? "" : query));
                if (row.has("respond")) {
                    status = row.get("respond").get("status").asInt();
                    body = row.get("respond").get("body").toString().getBytes(StandardCharsets.UTF_8);
                } else {
                    String blobBase = origin + server.getAddress().getPort() + "/blob/";
                    ObjectNode answer = capsa.deepCopy();
                    // "filesServed" lists the capsa's files by index, as the answer gives them
                    if (row.has("filesServed")) {
                        com.fasterxml.jackson.databind.node.ArrayNode listed = MAPPER.createArrayNode();
                        for (JsonNode index : row.get("filesServed")) {
                            listed.add(capsa.get("files").get(index.asInt()).deepCopy());
                        }
                        answer.set("files", listed);
                    }
                    if (filesValue != null) {
                        answer.set("files", filesValue.deepCopy());
                    }
                    answer.set("downloads", downloadsValue != null
                            ? withFilesPlaceholders(downloadsValue, fileIds, blobBase)
                            : withFilesItems(row.path("items"), fileIds, blobBase));
                    body = answer.toString().getBytes(StandardCharsets.UTF_8);
                }
            }
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
            exchange.close();
        });
        server.start();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        CapsaraClient client = new CapsaraClient(origin + server.getAddress().getPort(), options);
        try {
            client.loginAsync(new AuthCredentials(partyId, "pw")).join();
            // The served party's key, none ("privateKey": false), or another vector's party's key
            JsonNode keyOf = row.path("privateKey");
            if (!keyOf.isBoolean()) {
                JsonNode owner = vector;
                String ownerId = partyId;
                if (keyOf.isObject()) {
                    try (InputStream in = BehaviourVectorsTest.class.getResourceAsStream("/pq1/capsa.json")) {
                        for (JsonNode candidate : MAPPER.readTree(in).get("vectors")) {
                            if (candidate.get("id").asText().equals(keyOf.get("$capsaVector").asText())) {
                                owner = candidate;
                            }
                        }
                    }
                    ownerId = keyOf.get("partyId").asText();
                }
                for (JsonNode party : owner.get("parties")) {
                    if (party.get("partyId").asText().equals(ownerId)) {
                        client.setPrivateKey(party.get("privateKeyBundle").asText());
                    }
                }
            }
            OnBehalfOf onBehalfOf = null;
            if (row.has("onBehalfOf")) {
                if ("all".equals(row.get("onBehalfOf").asText())) {
                    onBehalfOf = OnBehalfOf.all();
                } else {
                    List<String> parties = new ArrayList<>();
                    row.get("onBehalfOf").get("parties").forEach(party -> parties.add(party.asText()));
                    onBehalfOf = OnBehalfOf.parties(parties.toArray(new String[0]));
                }
            }
            String capsaId = row.has("capsaId") ? row.get("capsaId").asText() : capsa.get("id").asText();
            OnBehalfOf declared = onBehalfOf;
            Outcome outcome = attempt(() -> client.getCapsaWithFilesAsync(capsaId, declared));
            JsonNode expect = row.get("expect");
            if (!expect.has("error") && outcome.error != null) {
                throw new AssertionError("The call failed: " + outcome.error, outcome.error);
            }
            com.capsara.sdk.models.CapsaWithFiles result = (com.capsara.sdk.models.CapsaWithFiles) outcome.result;
            Iterator<Map.Entry<String, JsonNode>> fields = expect.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                JsonNode value = field.getValue();
                switch (field.getKey()) {
                    case "error":
                        if (outcome.error == null) {
                            throw fail("The call was not refused; expected " + value);
                        }
                        checkError(value, outcome.error);
                        break;
                    case "query": {
                        assertEquals(1, opens.size(), "opens");
                        String open = opens.get(0);
                        assertEquals("/api/capsas/" + capsa.get("id").asText(), open.substring(0, open.indexOf('?')),
                                "path");
                        List<List<String>> pairs = new ArrayList<>();
                        String raw = open.substring(open.indexOf('?') + 1);
                        for (String pair : raw.isEmpty() ? new String[0] : raw.split("&")) {
                            int eq = pair.indexOf('=');
                            pairs.add(List.of(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                                    URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8)));
                        }
                        assertEquals(MAPPER.convertValue(value, List.class), pairs, "query");
                        break;
                    }
                    case "apiRequests":
                        assertEquals(value.asInt(), counts[0], "apiRequests");
                        break;
                    case "blobRequests":
                        assertEquals(value.asInt(), counts[1], "blobRequests");
                        break;
                    case "files": {
                        List<String> wantedIds = new ArrayList<>();
                        List<String> wantedHex = new ArrayList<>();
                        List<String> wantedNames = new ArrayList<>();
                        for (JsonNode index : value) {
                            // Each file returned carries its own file ID
                            wantedIds.add(fileIds.get(index.asInt()));
                            JsonNode file = vector.get("expected").get("files").get(index.asInt());
                            wantedHex.add(file.get("contentHex").asText());
                            wantedNames.add(file.get("filename").asText());
                        }
                        List<String> ids = new ArrayList<>();
                        List<String> hex = new ArrayList<>();
                        List<String> names = new ArrayList<>();
                        for (com.capsara.sdk.models.DecryptedFileResult file : result.getFiles()) {
                            ids.add(file.getFileId());
                            StringBuilder digits = new StringBuilder();
                            for (byte b : file.getData()) {
                                digits.append(String.format("%02x", b));
                            }
                            hex.add(digits.toString());
                            names.add(file.getFilename());
                        }
                        assertEquals(wantedIds, ids, "file IDs");
                        assertEquals(wantedHex, hex, "file contents");
                        assertEquals(wantedNames, names, "file names");
                        break;
                    }
                    case "failed": {
                        List<String> wantedIds = new ArrayList<>();
                        List<String> wantedCodes = new ArrayList<>();
                        for (JsonNode item : value) {
                            wantedIds.add(fileIds.get(item.get("file").asInt()));
                            wantedCodes.add(item.get("code").asText());
                        }
                        List<String> ids = new ArrayList<>();
                        List<String> codes = new ArrayList<>();
                        for (com.capsara.sdk.models.FailedFile failed : result.getFailedFiles()) {
                            ids.add(failed.getFileId());
                            codes.add(failed.getCode());
                        }
                        assertEquals(wantedIds, ids, "failed file IDs");
                        assertEquals(wantedCodes, codes, "failed codes");
                        for (int i = 0; i < value.size(); i++) {
                            if (value.get(i).has("message")) {
                                assertEquals(value.get(i).get("message").asText(),
                                        result.getFailedFiles().get(i).getMessage(), "failed message");
                            }
                        }
                        break;
                    }
                    default:
                        throw fail("Unknown expectation " + field.getKey());
                }
            }
        } finally {
            client.close();
            server.stop(0);
            executor.shutdownNow();
        }
    }

    /** The download items of a row: a link per file, or the expired error item where the row says "expired". */
    private static JsonNode withFilesItems(JsonNode items, List<String> fileIds, String blobBase) {
        com.fasterxml.jackson.databind.node.ArrayNode list = MAPPER.createArrayNode();
        for (int i = 0; i < fileIds.size(); i++) {
            ObjectNode item = list.addObject();
            item.put("fileId", fileIds.get(i));
            if ("expired".equals(items.path(i).asText())) {
                ObjectNode error = item.putObject("error");
                error.put("code", "FILE_EXPIRED");
                error.put("message", "This file has expired");
                error.put("expiredAt", "2026-12-12T08:00:00.000Z");
            } else {
                item.put("downloadUrl", blobBase + fileIds.get(i));
                item.put("expiresAt", "2030-01-01T00:00:00.000Z");
            }
        }
        return list;
    }

    /** A downloads member given by a row, with "$fileN" and "$linkN" replaced by the file ID and its link. */
    private static JsonNode withFilesPlaceholders(JsonNode value, List<String> fileIds, String blobBase)
            throws IOException {
        String text = value.toString();
        java.util.regex.Matcher matcher = Pattern.compile("\"\\$(file|link)(\\d+)\"").matcher(text);
        StringBuilder out = new StringBuilder();
        while (matcher.find()) {
            String fileId = fileIds.get(Integer.parseInt(matcher.group(2)));
            String replacement = "\"" + ("file".equals(matcher.group(1)) ? fileId : blobBase + fileId) + "\"";
            matcher.appendReplacement(out, java.util.regex.Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(out);
        return MAPPER.readTree(out.toString());
    }

    private static void rejectUnknownKeys(String what, JsonNode node, Set<String> known) {
        Iterator<String> names = node.fieldNames();
        while (names.hasNext()) {
            String name = names.next();
            if (!known.contains(name)) {
                throw fail("Unknown " + what + " key \"" + name + "\"");
            }
        }
    }

    private static String whenFor(JsonNode row) {
        JsonNode when = row.path("when");
        return when.isTextual() ? when.asText() : when.path(LANGUAGE).asText();
    }

    // ---------------------------------------------------------------------------------------------------
    // Values
    // ---------------------------------------------------------------------------------------------------

    /** Text: a string (with $creator standing for the creator), long text, or text with an unpaired surrogate. */
    private static String text(JsonNode node) {
        if (node.isTextual()) {
            return "$creator".equals(node.asText()) ? CREATOR_ID : node.asText();
        }
        if (node.isObject()) {
            if (node.has("unpairedSurrogate")) {
                return "a" + '\uD800' + "b";
            }
            if (node.has("repeat")) {
                String prefix = node.has("prefix") ? node.get("prefix").asText() : "";
                return prefix + node.get("repeat").asText().repeat(node.get("count").asInt());
            }
        }
        throw fail("Unknown text value " + node);
    }

    private static List<String> list(JsonNode node) {
        List<String> items = new ArrayList<>();
        if (node.isArray()) {
            for (JsonNode item : node) {
                items.add(text(item));
            }
            return items;
        }
        if (node.isObject() && node.has("sequence")) {
            for (int i = 0; i < node.get("count").asInt(); i++) {
                items.add(node.get("sequence").asText() + i);
            }
            return items;
        }
        if (node.isObject() && node.has("fill")) {
            String item = text(node.get("fill"));
            for (int i = 0; i < node.get("count").asInt(); i++) {
                items.add(item);
            }
            return items;
        }
        throw fail("Unknown list value " + node);
    }

    private static boolean jsonEquals(JsonNode expected, JsonNode actual) {
        if (expected.isNumber() && actual.isNumber()) {
            return expected.decimalValue().compareTo(actual.decimalValue()) == 0;
        }
        if (expected.isObject() && actual.isObject()) {
            if (expected.size() != actual.size()) {
                return false;
            }
            Iterator<String> names = expected.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                if (!actual.has(name) || !jsonEquals(expected.get(name), actual.get(name))) {
                    return false;
                }
            }
            return true;
        }
        if (expected.isArray() && actual.isArray()) {
            if (expected.size() != actual.size()) {
                return false;
            }
            for (int i = 0; i < expected.size(); i++) {
                if (!jsonEquals(expected.get(i), actual.get(i))) {
                    return false;
                }
            }
            return true;
        }
        return expected.equals(actual);
    }

    private static OffsetDateTime inDays(JsonNode node) {
        return OffsetDateTime.now(ZoneOffset.UTC).plusDays(node.asLong());
    }

    private static OffsetDateTime toMinute(OffsetDateTime time) {
        return time.withSecond(0).withNano(0);
    }

    private static Throwable unwrap(Throwable thrown) {
        Throwable current = thrown;
        while ((current instanceof CompletionException || current instanceof ExecutionException)
                && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    /** Checks a refusal against an expected error: the code, the reason in the details, and the details. */
    private static void checkError(JsonNode expected, Throwable thrown) {
        checkError(expected, thrown, null);
    }

    /** As above; the expected message may hold $path, the path the row's last file step used. */
    private static void checkError(JsonNode expected, Throwable thrown, String path) {
        Throwable cause = unwrap(thrown);
        if (!(cause instanceof CapsaraException)) {
            throw new AssertionError("Expected a CapsaraException " + expected + " but got " + cause, cause);
        }
        CapsaraException error = (CapsaraException) cause;
        if (!expected.path("code").asText().equals(error.getCode())) {
            throw new AssertionError("Expected code " + expected.path("code").asText() + " but got "
                    + error.getCode() + ": " + error.getMessage(), error);
        }
        Object details = error.getDetails();
        String reason = details instanceof Map && ((Map<?, ?>) details).get("reason") != null
                ? String.valueOf(((Map<?, ?>) details).get("reason"))
                : null;
        JsonNode expectedReason = expected.path("reason");
        String wanted = expectedReason.isNull() || expectedReason.isMissingNode() ? null : expectedReason.asText();
        if (wanted == null ? reason != null : !wanted.equals(reason)) {
            throw new AssertionError("Expected reason " + wanted + " but got " + reason + " (code "
                    + error.getCode() + ")", error);
        }
        String wantedMessage = expected.has("message")
                ? expected.get("message").asText().replace("$path", path == null ? "$path" : path)
                : null;
        if (wantedMessage != null && !wantedMessage.equals(error.getMessage())) {
            throw new AssertionError("Expected message " + wantedMessage + " but got "
                    + error.getMessage(), error);
        }
        if (expected.has("details")) {
            JsonNode actual = MAPPER.valueToTree(details);
            if (!jsonEquals(expected.get("details"), actual)) {
                throw fail("Expected details " + expected.get("details") + " but got " + actual);
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Keys
    // ---------------------------------------------------------------------------------------------------

    /** The generated key bundles of one row: one name is one bundle. */
    private static final class Keys {
        private final Map<String, GeneratedKeyBundle> byName = new HashMap<>();

        GeneratedKeyBundle bundle(String name) {
            GeneratedKeyBundle known = byName.get(name);
            if (known != null) {
                return known;
            }
            GeneratedKeyBundle fresh;
            switch (byName.size()) {
                case 0:
                    fresh = SharedKeyFixture.getPrimaryKeyBundle();
                    break;
                case 1:
                    fresh = SharedKeyFixture.getSecondaryKeyBundle();
                    break;
                case 2:
                    fresh = SharedKeyFixture.getTertiaryKeyBundle();
                    break;
                default:
                    fresh = CapsaraClient.generateKeyBundle();
                    break;
            }
            byName.put(name, fresh);
            return fresh;
        }

        GeneratedKeyBundle generated(JsonNode key) {
            if (!"generated".equals(key.path("key").asText())) {
                throw fail("Not a generated key " + key);
            }
            return bundle(key.path("name").asText());
        }

        /**
         * A value with every key placeholder replaced: {"$publicBundle": name} is the public bundle of that
         * generated key, {"$fingerprint": name} its fingerprint.
         */
        JsonNode withKeys(JsonNode value) {
            if (value.isArray()) {
                com.fasterxml.jackson.databind.node.ArrayNode items = MAPPER.createArrayNode();
                for (JsonNode item : value) {
                    items.add(withKeys(item));
                }
                return items;
            }
            if (!value.isObject()) {
                return value;
            }
            if (value.has("$publicBundle")) {
                return MAPPER.valueToTree(bundle(value.get("$publicBundle").asText()).getPublicKeyBundle());
            }
            if (value.has("$fingerprint")) {
                return MAPPER.getNodeFactory().textNode(
                        bundle(value.get("$fingerprint").asText()).getPublicKeyFingerprint());
            }
            ObjectNode copy = MAPPER.createObjectNode();
            Iterator<Map.Entry<String, JsonNode>> fields = value.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                copy.set(field.getKey(), withKeys(field.getValue()));
            }
            return copy;
        }

        String privateText(JsonNode key) {
            switch (key.path("key").asText()) {
                case "generated":
                    return generated(key).getPrivateKeyBundle();
                case "text":
                    return key.path("text").asText();
                default:
                    throw fail("Unknown key " + key);
            }
        }

        List<String> privateTexts(JsonNode keys) {
            List<String> texts = new ArrayList<>();
            for (JsonNode key : keys) {
                texts.add(privateText(key));
            }
            return texts;
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Builder
    // ---------------------------------------------------------------------------------------------------

    /** What the steps of one row work on: the builder, its clock and the files the row makes. */
    private static final class BuilderContext implements AutoCloseable {
        final CapsaBuilder builder;
        final MutableClock clock;
        OffsetDateTime lastExpiration;
        String lastPath;
        private Path directory;
        private int counter;

        BuilderContext(CapsaBuilder builder, MutableClock clock) {
            this.builder = builder;
            this.clock = clock;
        }

        /** A path of 16 bytes the runner made, or one that does not exist. */
        String path(boolean exists) throws IOException {
            if (directory == null) {
                directory = Files.createTempDirectory("behaviour-rows");
            }
            Path file = directory.resolve((exists ? "file" : "missing") + (counter++) + ".bin");
            if (exists) {
                byte[] content = new byte[16];
                Arrays.fill(content, (byte) 0x41);
                Files.write(file, content);
            }
            lastPath = file.toString();
            return lastPath;
        }

        @Override
        public void close() throws IOException {
            if (directory == null) {
                return;
            }
            try (Stream<Path> children = Files.list(directory)) {
                for (Path child : (Iterable<Path>) children::iterator) {
                    Files.deleteIfExists(child);
                }
            }
            Files.deleteIfExists(directory);
        }
    }

    private SystemLimits limitsOf(JsonNode row) {
        JsonNode fallback = vectors.path("limits").path("fallback");
        SystemLimits limits = new SystemLimits();
        limits.setMaxFileSize(fallback.get("maxFileSize").asLong());
        limits.setMaxFilesPerCapsa(fallback.get("maxFilesPerCapsa").asInt());
        limits.setMaxTotalSize(fallback.get("maxTotalSize").asLong());
        limits.setMaxRequestSize(fallback.get("maxRequestSize").asLong());
        limits.setMaxRequestFieldBytes(fallback.get("maxRequestFieldBytes").asLong());
        limits.setMaxFilesPerRequest(fallback.get("maxFilesPerRequest").asInt());
        limits.setMaxCapsasPerRequest(fallback.get("maxCapsasPerRequest").asInt());
        limits.setMaxExpirationDays(fallback.get("maxExpirationDays").asDouble());
        limits.setFromDefaults(fallback.get("fromDefaults").asBoolean());
        Iterator<Map.Entry<String, JsonNode>> given = row.path("limits").fields();
        while (given.hasNext()) {
            Map.Entry<String, JsonNode> limit = given.next();
            JsonNode value = limit.getValue();
            switch (limit.getKey()) {
                case "maxFileSize":
                    limits.setMaxFileSize(value.asLong());
                    break;
                case "maxFilesPerCapsa":
                    limits.setMaxFilesPerCapsa(value.asInt());
                    break;
                case "maxTotalSize":
                    limits.setMaxTotalSize(value.asLong());
                    break;
                case "maxRequestSize":
                    limits.setMaxRequestSize(value.asLong());
                    break;
                case "maxRequestFieldBytes":
                    limits.setMaxRequestFieldBytes(value.asLong());
                    break;
                case "maxFilesPerRequest":
                    limits.setMaxFilesPerRequest(value.asInt());
                    break;
                case "maxCapsasPerRequest":
                    limits.setMaxCapsasPerRequest(value.asInt());
                    break;
                case "maxExpirationDays":
                    limits.setMaxExpirationDays(value.asDouble());
                    break;
                default:
                    throw fail("Unknown limit \"" + limit.getKey() + "\"");
            }
        }
        return limits;
    }

    private void runBuilder(JsonNode row) throws Exception {
        rejectUnknownKeys("expectation", row.path("expect"), BUILDER_EXPECT_KEYS);
        MutableClock clock = new MutableClock(Instant.now());
        String when = whenFor(row);
        JsonNode expect = row.path("expect");
        try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, SharedKeyFixture.getPrimaryKeyBundle()
                .getPrivateKeyBundle(), limitsOf(row));
             BuilderContext context = new BuilderContext(builder, clock)) {
            builder.setClock(clock);
            if (row.path("ready").asBoolean(false)) {
                builder.addRecipient(RECIPIENT_ID);
                builder.withSubject("subject");
                context.lastExpiration = OffsetDateTime.now(ZoneOffset.UTC).plusDays(30);
                builder.withExpiration(context.lastExpiration);
            }
            JsonNode steps = row.path("steps");
            boolean refusedAtCall = "call".equals(when) && expect.has("error");
            int plain = refusedAtCall ? steps.size() - 1 : steps.size();
            if (refusedAtCall && steps.size() == 0) {
                throw fail("A row that expects a refusal at the call has no step");
            }
            for (int i = 0; i < plain; i++) {
                applyStep(context, steps.get(i));
            }
            if (refusedAtCall) {
                Throwable refusal = null;
                try {
                    applyStep(context, steps.get(steps.size() - 1));
                } catch (RuntimeException e) {
                    refusal = e;
                }
                if (refusal == null) {
                    throw fail("The last step was not refused; expected " + expect.get("error"));
                }
                checkError(expect.get("error"), refusal, context.lastPath);
            }
            if (expect.has("state")) {
                checkState(expect.get("state"), context);
            }
            if (expect.has("stateAfter")) {
                checkState(expect.get("stateAfter"), context);
            }
            if ("send".equals(when)) {
                sendBuilt(builder, expect);
            } else if (!"call".equals(when)) {
                throw fail("Unknown when \"" + when + "\"");
            } else if (expect.has("built")) {
                throw fail("A row that is not sent expects a built capsa");
            }
        }
    }

    /** Builds the capsa with a key record for the creator and for every recipient that has one. */
    private void sendBuilt(CapsaBuilder builder, JsonNode expect) {
        Set<String> parties = new LinkedHashSet<>();
        parties.add(CREATOR_ID);
        for (String recipient : builder.getRecipientIds()) {
            if (!recipient.startsWith("party_nokey")) {
                parties.add(recipient);
            }
        }
        List<PartyKey> records = new ArrayList<>();
        for (String party : parties) {
            records.add(TestHelpers.createMockPartyKey(party, CREATOR_ID.equals(party)
                    ? SharedKeyFixture.getPrimaryKeyBundle()
                    : SharedKeyFixture.getSecondaryKeyBundle()));
        }
        BuiltCapsa built = null;
        Throwable refusal = null;
        try {
            built = builder.build(records.toArray(new PartyKey[0]));
        } catch (RuntimeException e) {
            refusal = e;
        }
        if (expect.has("error")) {
            if (refusal == null) {
                throw fail("The capsa was built; expected " + expect.get("error"));
            }
            checkError(expect.get("error"), refusal);
            return;
        }
        if (refusal != null) {
            throw new AssertionError("The capsa was not built: " + refusal, refusal);
        }
        if (expect.has("built")) {
            checkBuilt(expect.get("built"), built);
        }
    }

    private static void checkBuilt(JsonNode expected, BuiltCapsa built) {
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            switch (field.getKey()) {
                case "keychainParties": {
                    List<String> parties = new ArrayList<>();
                    for (KeychainEntry entry : built.getCapsa().getKeychain().getKeys()) {
                        parties.add(entry.getParty());
                    }
                    List<String> wanted = list(value);
                    Collections.sort(parties);
                    Collections.sort(wanted);
                    if (!wanted.equals(parties)) {
                        throw fail("Expected keychain parties " + wanted + " but got " + parties);
                    }
                    break;
                }
                case "keychainCount":
                    assertEquals(value.asInt(), built.getCapsa().getKeychain().getKeys().length, "keychainCount");
                    break;
                case "fileCount":
                    assertEquals(value.asInt(), built.getFiles().length, "fileCount");
                    break;
                case "files":
                    assertEquals(value.size(), built.getFiles().length, "files");
                    for (int i = 0; i < value.size(); i++) {
                        checkBuiltFile(value.get(i), built.getFiles()[i].getMetadata());
                    }
                    break;
                default:
                    throw fail("Unknown built expectation \"" + field.getKey() + "\"");
            }
        }
    }

    private static void checkBuiltFile(JsonNode expected, EncryptedFile file) {
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            switch (field.getKey()) {
                case "mimetype":
                    assertEquals(value.asText(), file.getMimetype(), "mimetype");
                    break;
                case "transform":
                    assertEquals(value.asText(), file.getTransform(), "transform");
                    break;
                case "compressed":
                    assertEquals(value.asBoolean(), Boolean.TRUE.equals(file.getCompressed()), "compressed");
                    break;
                case "expires":
                    assertEquals(value.asBoolean(), file.getExpiresAt() != null, "expires");
                    break;
                default:
                    throw fail("Unknown file expectation \"" + field.getKey() + "\"");
            }
        }
    }

    private static void assertEquals(Object expected, Object actual, String what) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw fail("Expected " + what + " " + expected + " but got " + actual);
        }
    }

    private static void checkState(JsonNode expected, BuilderContext context) {
        CapsaBuilder builder = context.builder;
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            switch (field.getKey()) {
                case "recipientIds":
                    assertEquals(list(value), Arrays.asList(builder.getRecipientIds()), "recipientIds");
                    break;
                case "fileCount":
                    assertEquals(value.asInt(), builder.getFileCount(), "fileCount");
                    break;
                case "subject":
                    assertEquals(value.isNull() ? null : value.asText(), builder.getSubject(), "subject");
                    break;
                case "body":
                    assertEquals(value.isNull() ? null : value.asText(), builder.getBody(), "body");
                    break;
                case "structured": {
                    JsonNode actual = MAPPER.valueToTree(builder.getStructured());
                    if (!jsonEquals(value, actual)) {
                        throw fail("Expected structured " + value + " but got " + actual);
                    }
                    break;
                }
                case "metadata":
                    checkMetadata(value, builder.getMetadata());
                    break;
                case "expiresAt":
                    checkExpiresAt(value.asText(), builder.getExpiresAt(), context.lastExpiration);
                    break;
                default:
                    throw fail("Unknown state expectation \"" + field.getKey() + "\"");
            }
        }
    }

    private static void checkExpiresAt(String expected, OffsetDateTime actual, OffsetDateTime given) {
        switch (expected) {
            case "unset":
                if (actual != null) {
                    throw fail("Expected no expiration but got " + actual);
                }
                break;
            case "set":
                if (actual == null) {
                    throw fail("Expected an expiration but there is none");
                }
                if (given != null && !toMinute(given).toInstant().equals(actual.toInstant())) {
                    throw fail("Expected the expiration " + toMinute(given) + " but got " + actual);
                }
                break;
            default:
                throw fail("Unknown expiresAt \"" + expected + "\"");
        }
    }

    /** The members given are equal; the members not given are not set. */
    private static void checkMetadata(JsonNode expected, CapsaMetadata actual) {
        Set<String> known = Set.of("label", "notes", "tags", "relatedPackages");
        rejectUnknownKeys("metadata", expected, known);
        assertEquals(expected.has("label") ? text(expected.get("label")) : null, actual.getLabel(), "label");
        assertEquals(expected.has("notes") ? text(expected.get("notes")) : null, actual.getNotes(), "notes");
        assertEquals(expected.has("tags") ? list(expected.get("tags")) : null,
                actual.getTags() == null ? null : Arrays.asList(actual.getTags()), "tags");
        assertEquals(expected.has("relatedPackages") ? list(expected.get("relatedPackages")) : null,
                actual.getRelatedPackages() == null ? null : Arrays.asList(actual.getRelatedPackages()),
                "relatedPackages");
    }

    private static CapsaMetadata metadataOf(JsonNode node) {
        rejectUnknownKeys("metadata", node, Set.of("label", "notes", "tags", "relatedPackages"));
        CapsaMetadata metadata = new CapsaMetadata();
        if (node.has("label")) {
            metadata.setLabel(text(node.get("label")));
        }
        if (node.has("notes")) {
            metadata.setNotes(text(node.get("notes")));
        }
        if (node.has("tags")) {
            metadata.setTags(list(node.get("tags")).toArray(new String[0]));
        }
        if (node.has("relatedPackages")) {
            metadata.setRelatedPackages(list(node.get("relatedPackages")).toArray(new String[0]));
        }
        return metadata;
    }

    /**
     * Bytes that do not compress, the same in every SDK's runner: the top byte of each step of the
     * generator x = x * 1103515245 + 12345 (mod 2^32), from x = 1.
     */
    private static byte[] randomContent(int size) {
        byte[] bytes = new byte[size];
        int x = 1;
        for (int i = 0; i < size; i++) {
            x = x * 1103515245 + 12345;
            bytes[i] = (byte) (x >>> 24);
        }
        return bytes;
    }

    private static byte[] filled(int size) {
        byte[] bytes = new byte[size];
        Arrays.fill(bytes, (byte) 0x41);
        return bytes;
    }

    /** The bytes of a file input: the payload of a gzip case when it names one, otherwise its size of 0x41. */
    private static byte[] bytesOf(JsonNode file) throws IOException {
        if (!file.has("content")) {
            return filled(file.get("size").asInt());
        }
        rejectUnknownKeys("file content", file.get("content"), Set.of("gzipCase"));
        return ParityVectors.gzipCaseNamed(file.get("content").get("gzipCase").asText());
    }

    private static Map<String, Object> nested(int depth) {
        Map<String, Object> innermost = new LinkedHashMap<>();
        Map<String, Object> current = innermost;
        for (int level = 2; level <= depth; level++) {
            Map<String, Object> outer = new LinkedHashMap<>();
            outer.put("k", current);
            current = outer;
        }
        return current;
    }

    private static String optionalText(JsonNode step, String name) {
        return step.has(name) ? text(step.get(name)) : null;
    }

    private static void applyStep(BuilderContext context, JsonNode step) throws IOException {
        rejectUnknownKeys("step", step, STEP_KEYS);
        CapsaBuilder builder = context.builder;
        String action = step.path("do").asText();
        switch (action) {
            case "addRecipient":
                builder.addRecipient(text(step.get("id")));
                break;
            case "addRecipients":
                builder.addRecipients((Iterable<String>) list(step.get("ids")));
                break;
            case "withSubject":
                builder.withSubject(text(step.get("text")));
                break;
            case "withBody":
                builder.withBody(text(step.get("text")));
                break;
            case "withExpiration": {
                OffsetDateTime expiration = inDays(step.get("inDays"));
                builder.withExpiration(expiration);
                context.lastExpiration = expiration;
                break;
            }
            case "advanceClock":
                if (context.clock == null) {
                    throw fail("This builder has no test clock");
                }
                context.clock.advance(Duration.ofDays(step.get("days").asLong()));
                break;
            case "withMetadata": {
                CapsaMetadata metadata = metadataOf(step.get("metadata"));
                builder.withMetadata(metadata);
                if (step.path("thenMutate").asBoolean(false)) {
                    metadata.setLabel("changed");
                    if (metadata.getTags() != null && metadata.getTags().length > 0) {
                        metadata.getTags()[0] = "changed";
                    }
                }
                break;
            }
            case "withStructured": {
                if (step.get("data").has("$notSerializable")) {
                    // An object Jackson cannot write, passed as the structured data itself
                    builder.withStructured(jsonDataOf(step.get("data")));
                    break;
                }
                builder.withStructured(plainMap(step.get("data")));
                break;
            }
            case "withStructuredField": {
                JsonNode value = step.get("value");
                Object converted = value.isObject() && value.has("unpairedSurrogate")
                        ? text(value)
                        : plain(value);
                builder.withStructured(text(step.get("key")), converted);
                break;
            }
            case "withStructuredNested":
                builder.withStructured(nested(step.get("depth").asInt()));
                break;
            case "withoutCreatorAccess":
                builder.withoutCreatorAccess();
                break;
            case "release":
                builder.close();
                break;
            case "addFile": {
                FileInput input = fileInput(context, step.get("file"));
                builder.addFile(input);
                if (step.path("clearSource").asBoolean(false)) {
                    // The caller empties the input after adding it: the build finds no source
                    input.setPath(null);
                    input.setData(null);
                    input.setStream(null);
                }
                break;
            }
            case "addFiles": {
                List<FileInput> inputs = new ArrayList<>();
                for (JsonNode file : step.get("files")) {
                    inputs.add(fileInput(context, file));
                }
                builder.addFiles(inputs.toArray(new FileInput[0]));
                break;
            }
            case "addFileFromBytes":
                builder.addFile(filled(step.get("size").asInt()), text(step.get("filename")),
                        optionalText(step, "mimetype"));
                break;
            case "addFileFromPath":
                builder.addFile(context.path(step.get("exists").asBoolean()));
                break;
            case "addFilesFromPaths": {
                int count = step.get("count").asInt();
                boolean exists = step.get("exists").asBoolean();
                List<String> paths = new ArrayList<>();
                for (int i = 0; i < count; i++) {
                    paths.add(context.path(exists || i < count - 1));
                }
                builder.addFiles((Iterable<String>) paths);
                break;
            }
            case "addFileFromStream":
                builder.addFile(step.path("fails").asBoolean() ? failingStream()
                                : new ByteArrayInputStream(filled(step.get("size").asInt())),
                        text(step.get("filename")), optionalText(step, "mimetype"));
                break;
            case "addTextFile":
                builder.addTextFile(text(step.get("filename")), text(step.get("content")));
                break;
            case "addJsonFile":
                builder.addJsonFile(text(step.get("filename")), jsonDataOf(step.get("data")));
                break;
            default:
                throw fail("Unknown step \"" + action + "\"");
        }
    }

    /** A stream whose every read fails. */
    private static InputStream failingStream() {
        return new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("the stream broke");
            }
        };
    }

    /** The data of an addJsonFile step; {"$notSerializable": true} is an object Jackson cannot write. */
    private static Object jsonDataOf(JsonNode data) {
        if (data.has("$notSerializable")) {
            return new Object();
        }
        return plain(data);
    }

    /**
     * A JSON value as plain Java maps, lists and scalars, with {"nonFinite": "NaN"} (or "Infinity", "-Infinity")
     * standing for a number JSON cannot hold.
     */
    private static Object plain(JsonNode node) {
        if (node.isObject() && node.size() == 1 && node.has("nonFinite")) {
            return Double.parseDouble(node.get("nonFinite").asText());
        }
        if (node.isObject()) {
            return plainMap(node);
        }
        if (node.isArray()) {
            List<Object> items = new ArrayList<>();
            node.forEach(item -> items.add(plain(item)));
            return items;
        }
        return MAPPER.convertValue(node, Object.class);
    }

    private static Map<String, Object> plainMap(JsonNode node) {
        Map<String, Object> map = new LinkedHashMap<>();
        node.fields().forEachRemaining(entry -> map.put(entry.getKey(), plain(entry.getValue())));
        return map;
    }

    /** A file input made with the call of its source, then each change applied. */
    private static FileInput fileInput(BuilderContext context, JsonNode file) throws IOException {
        rejectUnknownKeys("file", file,
                Set.of("source", "size", "content", "exists", "filename", "mimetype", "with"));
        String filename = optionalText(file, "filename");
        String mimetype = optionalText(file, "mimetype");
        FileInput input;
        switch (file.path("source").asText()) {
            case "bytes":
                input = FileInput.fromBytes(bytesOf(file), filename, mimetype);
                break;
            case "path":
                input = FileInput.fromPath(context.path(file.get("exists").asBoolean()), filename, mimetype);
                break;
            case "stream":
                input = FileInput.fromStream(new ByteArrayInputStream(filled(file.get("size").asInt())), filename,
                        mimetype);
                break;
            case "none":
                input = new FileInput();
                input.setFilename(filename);
                break;
            default:
                throw fail("Unknown file source " + file);
        }
        for (JsonNode change : file.path("with")) {
            switch (change.path("do").asText()) {
                case "withMimetype":
                    input.withMimetype(text(change.get("value")));
                    break;
                case "withTransform":
                    input.withTransform(text(change.get("value")));
                    break;
                case "withExpiration":
                    input.withExpiration(inDays(change.get("inDays")));
                    break;
                case "withoutCompression":
                    input.withoutCompression();
                    break;
                default:
                    throw fail("Unknown file change " + change);
            }
        }
        return input;
    }

    // ---------------------------------------------------------------------------------------------------
    // File input and onBehalfOf
    // ---------------------------------------------------------------------------------------------------

    private void runFileInput(JsonNode row) throws Exception {
        try (BuilderContext context = new BuilderContext(null, null)) {
            FileInput input = fileInput(context, row.get("file"));
            Iterator<Map.Entry<String, JsonNode>> fields = row.get("expect").fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                JsonNode value = field.getValue();
                switch (field.getKey()) {
                    case "filename":
                        String filename = "$pathBasename".equals(value.asText())
                                ? Paths.get(context.lastPath).getFileName().toString()
                                : value.asText();
                        assertEquals(filename, input.getFilename(), "filename");
                        break;
                    case "mimetype":
                        assertEquals(value.isNull() ? null : value.asText(), input.getMimetype(), "mimetype");
                        break;
                    case "transform":
                        assertEquals(value.isNull() ? null : value.asText(), input.getTransform(), "transform");
                        break;
                    case "compress":
                        if (value.isBoolean() && !value.asBoolean()) {
                            assertEquals(Boolean.FALSE, input.getCompress(), "compress");
                        } else if ("default".equals(value.asText())) {
                            assertEquals(Boolean.FALSE, Boolean.FALSE.equals(input.getCompress()), "compress turned off");
                        } else {
                            throw fail("Unknown compress expectation " + value);
                        }
                        break;
                    case "expiresAt":
                        checkExpiresAt(value.asText(), input.getExpiresAt(), null);
                        break;
                    default:
                        throw fail("Unknown file expectation \"" + field.getKey() + "\"");
                }
            }
        }
    }

    private static OnBehalfOf onBehalfOf(JsonNode value) {
        if (value.isTextual() && "all".equals(value.asText())) {
            return OnBehalfOf.all();
        }
        if (value.isObject() && value.has("parties")) {
            return OnBehalfOf.parties((Iterable<String>) list(value.get("parties")));
        }
        throw fail("Unknown onBehalfOf value " + value);
    }

    private void runOnBehalfOf(JsonNode row) {
        OnBehalfOf value = onBehalfOf(row.get("value"));
        Iterator<Map.Entry<String, JsonNode>> fields = row.get("expect").fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            switch (field.getKey()) {
                case "isAll":
                    assertEquals(field.getValue().asBoolean(), value.isAll(), "isAll");
                    break;
                case "partyIds":
                    assertEquals(list(field.getValue()), value.getPartyIds(), "partyIds");
                    break;
                default:
                    throw fail("Unknown onBehalfOf expectation \"" + field.getKey() + "\"");
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Defaults
    // ---------------------------------------------------------------------------------------------------

    /** The value the SDK applies when an option is not set; a number or a boolean. */
    private static Object defaultOf(String option) throws Exception {
        switch (option) {
            case "retry.maxRetries":
                return new RetryConfig().getMaxRetries();
            case "retry.baseDelayMs":
                return new RetryConfig().getBaseDelay().toMillis();
            case "retry.maxDelayMs":
                return new RetryConfig().getMaxDelay().toMillis();
            case "retry.enableLogging":
                return new RetryConfig().isEnableLogging();
            case "timeout.connectMs":
                return new HttpTimeoutConfig().getConnectTimeout().toMillis();
            case "timeout.apiMs":
                return new HttpTimeoutConfig().getApiTimeout().toMillis();
            case "timeout.downloadMs":
                return new HttpTimeoutConfig().getDownloadTimeout().toMillis();
            case "timeout.uploadMs":
                return new HttpTimeoutConfig().getUploadTimeout().toMillis();
            case "maxBatchSize":
                return new CapsaraClientOptions().getMaxBatchSize();
            case "maxDecompressedSize": {
                // The options hold nothing here; the client applies the decryptor's constant
                Long held = new CapsaraClientOptions().getMaxDecompressedSize();
                return held != null ? held : CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE;
            }
            case "cacheTtlMs": {
                // The options hold nothing here; the client's cache applies its own default
                Duration held = new CapsaraClientOptions().getCacheTTL();
                if (held != null) {
                    return held.toMillis();
                }
                Field field = CapsaCache.class.getDeclaredField("DEFAULT_TTL");
                field.setAccessible(true);
                return ((Duration) field.get(null)).toMillis();
            }
            default:
                throw fail("Unknown option \"" + option + "\"");
        }
    }

    private void runDefaults(JsonNode row) throws Exception {
        Iterator<Map.Entry<String, JsonNode>> values = row.get("values").fields();
        while (values.hasNext()) {
            Map.Entry<String, JsonNode> value = values.next();
            Object actual = defaultOf(value.getKey());
            if (value.getValue().isBoolean()) {
                assertEquals(value.getValue().asBoolean(), actual, value.getKey());
            } else {
                assertEquals(value.getValue().asLong(), ((Number) actual).longValue(), value.getKey());
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Client
    // ---------------------------------------------------------------------------------------------------

    /** The messages the recording loggers received. */
    private static final class Recorders {
        final List<String> client = Collections.synchronizedList(new ArrayList<>());
        final List<String> retry = Collections.synchronizedList(new ArrayList<>());
    }

    private static CapsaraClientOptions optionsOf(JsonNode node, Keys keys, Recorders recorders,
            boolean retriesOffByDefault) {
        rejectUnknownKeys("option", node, Set.of("accessToken", "previousPrivateKeys", "retry", "timeout",
                "maxBatchSize", "maxDecompressedSize", "cacheTtlMs", "clientLogger"));
        CapsaraClientOptions options = new CapsaraClientOptions();
        if (retriesOffByDefault && !node.has("retry")) {
            options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        }
        Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            switch (field.getKey()) {
                case "accessToken":
                    options.setAccessToken(value.asText());
                    break;
                case "previousPrivateKeys":
                    options.setPreviousPrivateKeys(keys.privateTexts(value));
                    break;
                case "retry":
                    options.setRetry(retryOf(value, recorders));
                    break;
                case "timeout":
                    options.setTimeout(timeoutOf(value));
                    break;
                case "maxBatchSize":
                    options.setMaxBatchSize(value.asInt());
                    break;
                case "maxDecompressedSize":
                    options.setMaxDecompressedSize(value.asLong());
                    break;
                case "cacheTtlMs":
                    options.setCacheTTL(Duration.ofMillis(value.asLong()));
                    break;
                case "clientLogger":
                    if (value.asBoolean()) {
                        options.setLogger(recorders.client::add);
                    }
                    break;
                default:
                    throw fail("Unknown option \"" + field.getKey() + "\"");
            }
        }
        return options;
    }

    private static RetryConfig retryOf(JsonNode node, Recorders recorders) {
        RetryConfig retry = new RetryConfig();
        Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            switch (field.getKey()) {
                case "maxRetries":
                    retry.setMaxRetries(value.asInt());
                    break;
                case "baseDelayMs":
                    retry.setBaseDelay(Duration.ofMillis(value.asLong()));
                    break;
                case "maxDelayMs":
                    retry.setMaxDelay(Duration.ofMillis(value.asLong()));
                    break;
                case "enableLogging":
                    retry.setEnableLogging(value.asBoolean());
                    break;
                case "logger":
                    if (value.asBoolean()) {
                        retry.setLogger(recorders.retry::add);
                    }
                    break;
                default:
                    throw fail("Unknown retry option \"" + field.getKey() + "\"");
            }
        }
        return retry;
    }

    private static HttpTimeoutConfig timeoutOf(JsonNode node) {
        HttpTimeoutConfig timeout = new HttpTimeoutConfig();
        Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            Duration value = Duration.ofMillis(field.getValue().asLong());
            switch (field.getKey()) {
                case "connectMs":
                    timeout.setConnectTimeout(value);
                    break;
                case "apiMs":
                    timeout.setApiTimeout(value);
                    break;
                case "downloadMs":
                    timeout.setDownloadTimeout(value);
                    break;
                case "uploadMs":
                    timeout.setUploadTimeout(value);
                    break;
                default:
                    throw fail("Unknown timeout option \"" + field.getKey() + "\"");
            }
        }
        return timeout;
    }

    /** The number of previous private keys a client holds; the client offers no accessor, so its field is read. */
    private static int previousKeysHeld(CapsaraClient client) throws Exception {
        Field field = CapsaraClient.class.getDeclaredField("previousPrivateKeys");
        field.setAccessible(true);
        return ((List<?>) field.get(client)).size();
    }

    /**
     * The proxies a client takes from the environment the row gives, as "host:port" for https and http URLs (null
     * for none), or the refusal of that environment.
     */
    private static void runProxy(JsonNode row) {
        JsonNode expect = row.get("expect");
        rejectUnknownKeys("expectation", expect, Set.of("proxies", "taken", "error", "errorWithout"));
        if (!row.has("values")) {
            Map<String, String> environment = new java.util.HashMap<>();
            row.get("env").fields().forEachRemaining(entry -> environment.put(entry.getKey(),
                    entry.getValue().asText()));
            runProxyEnvironment(expect, environment);
            return;
        }
        for (JsonNode value : row.get("values")) {
            try {
                runProxyEnvironment(expect, Map.of("HTTPS_PROXY", value.asText()));
            } catch (AssertionError e) {
                throw new AssertionError("HTTPS_PROXY=\"" + value.asText() + "\": " + e.getMessage(), e);
            }
        }
    }

    private static void runProxyEnvironment(JsonNode expect, Map<String, String> environment) {
        com.capsara.sdk.internal.http.EnvironmentProxySelector selector = null;
        RuntimeException refusal = null;
        try {
            selector = new com.capsara.sdk.internal.http.EnvironmentProxySelector(environment);
        } catch (RuntimeException e) {
            refusal = e;
        }
        if ((expect.has("proxies") || expect.path("taken").asBoolean()) && refusal != null) {
            throw new AssertionError("The proxies were refused: " + refusal, refusal);
        }
        if (expect.has("proxies")) {
            assertEquals(textOrNull(expect.get("proxies").get("https")), hostPort(selector.getHttpsProxy()), "https");
            assertEquals(textOrNull(expect.get("proxies").get("http")), hostPort(selector.getHttpProxy()), "http");
        }
        if (expect.has("error")) {
            if (refusal == null) {
                throw fail("The proxies were taken; expected " + expect.get("error"));
            }
            checkError(expect.get("error"), refusal);
        }
        if (expect.has("errorWithout")) {
            String texts = textsOf(refusal);
            for (JsonNode forbidden : expect.get("errorWithout")) {
                if (texts.contains(forbidden.asText())) {
                    throw fail("The error shows \"" + forbidden.asText() + "\"");
                }
            }
        }
    }

    private static String textOrNull(JsonNode node) {
        return node == null || node.isNull() ? null : node.asText();
    }

    private static String hostPort(java.net.Proxy proxy) {
        if (proxy == null) {
            return null;
        }
        java.net.InetSocketAddress address = (java.net.InetSocketAddress) proxy.address();
        String host = address.getHostString();
        return (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + address.getPort();
    }

    private void runConstruct(JsonNode row) throws Exception {
        rejectUnknownKeys("expectation", row.get("expect"), Set.of("error", "baseUrl", "isAuthenticated",
                "previousKeysHeld"));
        Keys keys = new Keys();
        Recorders recorders = new Recorders();
        CapsaraClientOptions options = row.has("options") ? optionsOf(row.get("options"), keys, recorders, false)
                : null;
        JsonNode baseUrl = row.get("baseUrl");
        JsonNode expect = row.get("expect");
        CapsaraClient client = null;
        Throwable refusal = null;
        try {
            client = new CapsaraClient(baseUrl.isNull() ? null : baseUrl.asText(), options);
        } catch (RuntimeException e) {
            refusal = e;
        }
        try {
            if (expect.has("error")) {
                if (refusal == null) {
                    throw fail("The client was constructed; expected " + expect.get("error"));
                }
                checkError(expect.get("error"), refusal);
                return;
            }
            if (refusal != null) {
                throw new AssertionError("The client was not constructed: " + refusal, refusal);
            }
            Iterator<Map.Entry<String, JsonNode>> fields = expect.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                switch (field.getKey()) {
                    case "baseUrl":
                        assertEquals(field.getValue().asText(), client.getBaseUrl(), "baseUrl");
                        break;
                    case "isAuthenticated":
                        assertEquals(field.getValue().asBoolean(), client.isAuthenticated(), "isAuthenticated");
                        break;
                    case "previousKeysHeld":
                        assertEquals(field.getValue().asInt(), previousKeysHeld(client), "previousKeysHeld");
                        break;
                    default:
                        throw fail("Unknown expectation \"" + field.getKey() + "\"");
                }
            }
        } finally {
            if (client != null) {
                client.close();
            }
        }
    }

    /** A request the fake received. */
    private static final class Recorded {
        final String method;
        final String path;
        final String rawQuery;
        final String body;
        final String authorization;
        final String accept;

        Recorded(String method, String path, String rawQuery, String body, String authorization, String accept) {
            this.method = method;
            this.path = path;
            this.rawQuery = rawQuery;
            this.body = body;
            this.authorization = authorization;
            this.accept = accept;
        }
    }

    /**
     * The HTTP fake of the client rows: it answers the login with a valid session and every other request with
     * the row's answer (500 and an empty object when the row gives none), and records each request.
     */
    private static final class Fake implements AutoCloseable {
        private final HttpServer server;
        private final ExecutorService executor;
        private final List<Recorded> requests = Collections.synchronizedList(new ArrayList<>());
        private final int status;
        private final byte[] body;
        private final int loginStatus;
        private final byte[] loginBody;
        /** The answer to a refresh, when the row gives one; otherwise the refresh gets the answer. */
        private final JsonNode refreshAnswer;

        Fake(int status, String body, int loginStatus, String loginBody, JsonNode refreshRespond) throws IOException {
            this.refreshAnswer = refreshRespond;
            this.status = status;
            this.body = body.getBytes(StandardCharsets.UTF_8);
            this.loginStatus = loginStatus;
            this.loginBody = loginBody.getBytes(StandardCharsets.UTF_8);
            this.executor = Executors.newCachedThreadPool(runnable -> {
                Thread thread = new Thread(runnable, "behaviour-fake");
                thread.setDaemon(true);
                return thread;
            });
            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            this.server.setExecutor(executor);
            this.server.createContext("/", this::handle);
            this.server.start();
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        List<Recorded> requests() {
            synchronized (requests) {
                return new ArrayList<>(requests);
            }
        }

        private void handle(HttpExchange exchange) throws IOException {
            String received = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String path = exchange.getRequestURI().getPath();
            requests.add(new Recorded(exchange.getRequestMethod(), path, exchange.getRequestURI().getRawQuery(),
                    received, exchange.getRequestHeaders().getFirst("Authorization"),
                    exchange.getRequestHeaders().getFirst("Accept")));
            boolean login = "/api/auth/login".equals(path);
            byte[] answer = login ? loginBody : body;
            int answerStatus = login ? loginStatus : status;
            if ("/api/auth/refresh".equals(path) && refreshAnswer.has("status")) {
                answer = refreshAnswer.get("body").toString().getBytes(StandardCharsets.UTF_8);
                answerStatus = refreshAnswer.get("status").asInt();
            }
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(answerStatus, answer.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(answer);
            }
            exchange.close();
        }

        @Override
        public void close() {
            server.stop(0);
            executor.shutdownNow();
        }
    }

    /** What a call returned, or what it was refused with. */
    private static final class Outcome {
        final Object result;
        final Throwable error;

        Outcome(Object result, Throwable error) {
            this.result = result;
            this.error = error;
        }
    }

    private static Outcome attempt(Callable<Object> action) {
        try {
            Object result = action.call();
            if (result instanceof CompletableFuture) {
                result = ((CompletableFuture<?>) result).join();
            }
            return new Outcome(result, null);
        } catch (Exception e) {
            return new Outcome(null, unwrap(e));
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Transport
    // ---------------------------------------------------------------------------------------------------

    /**
     * Every text a caller can read from an error: its message, string form, details and every value held by it
     * or by anything in its cause chain. Stack traces are left out: they name source files, not requests.
     */
    private static String textsOf(Throwable error) {
        List<String> texts = new ArrayList<>();
        collectTexts(error, texts, Collections.newSetFromMap(new java.util.IdentityHashMap<>()), 0);
        return String.join("\n", texts);
    }

    private static void collectTexts(Object value, List<String> texts, Set<Object> seen, int depth) {
        if (value == null || depth > 12 || !seen.add(value)) {
            return;
        }
        if (!(value instanceof Throwable)) {
            texts.add(String.valueOf(value));
            if (value instanceof Map) {
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                    collectTexts(entry.getKey(), texts, seen, depth + 1);
                    collectTexts(entry.getValue(), texts, seen, depth + 1);
                }
            } else if (value instanceof Iterable) {
                for (Object item : (Iterable<?>) value) {
                    collectTexts(item, texts, seen, depth + 1);
                }
            }
            return;
        }
        Throwable thrown = (Throwable) value;
        texts.add(String.valueOf(thrown.getMessage()));
        texts.add(String.valueOf(thrown.getLocalizedMessage()));
        texts.add(thrown.toString());
        if (thrown instanceof CapsaraException) {
            texts.add(String.valueOf(((CapsaraException) thrown).getCode()));
            collectTexts(((CapsaraException) thrown).getDetails(), texts, seen, depth + 1);
        }
        // The fields the library's own exception types declare are readable too; the JDK's are covered above
        for (Class<?> type = thrown.getClass(); type != null && !type.getName().startsWith("java.");
                type = type.getSuperclass()) {
            for (Field field : type.getDeclaredFields()) {
                if (java.lang.reflect.Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                try {
                    field.setAccessible(true);
                    collectTexts(field.get(thrown), texts, seen, depth + 1);
                } catch (ReflectiveOperationException | RuntimeException e) {
                    // A field that cannot be read is not readable by a caller either
                }
            }
        }
        collectTexts(thrown.getCause(), texts, seen, depth + 1);
        for (Throwable suppressed : thrown.getSuppressed()) {
            collectTexts(suppressed, texts, seen, depth + 1);
        }
    }

    private static Object runTransportCall(JsonNode call, CapsaraClient client, Keys keys) throws Exception {
        String name = call.path("name").asText();
        switch (name) {
            case "downloadBlob": {
                rejectUnknownKeys("call", call, Set.of("name", "capsaId", "fileId", "signedSize"));
                // The signed path of downloadFile and downloadFileTo: from the download URL to the bytes checked
                // against the signed size
                Field field = CapsaraClient.class.getDeclaredField("downloadService");
                field.setAccessible(true);
                DownloadService service = (DownloadService) field.get(client);
                return service.downloadEncryptedFileAsync(call.get("capsaId").asText(), call.get("fileId").asText(),
                        call.get("signedSize").asLong()).join();
            }
            case "getAuditEntries": {
                rejectUnknownKeys("call", call, Set.of("name", "capsaId", "times"));
                // Made that many times in a row, one by one; the first failure ends the row
                Object entries = null;
                for (int i = 0; i < call.path("times").asInt(1); i++) {
                    entries = client.getAuditEntriesAsync(call.get("capsaId").asText(), null).join();
                }
                return entries;
            }
            case "createAuditEntry": {
                rejectUnknownKeys("call", call, Set.of("name", "capsaId", "entry", "times"));
                // Made that many times in a row, one by one; the first failure ends the row
                Object recorded = null;
                for (int i = 0; i < call.path("times").asInt(1); i++) {
                    recorded = client.createAuditEntryAsync(call.get("capsaId").asText(),
                            auditEntryOf(call.get("entry"))).join();
                }
                return recorded;
            }
            case "deleteCapsa":
                rejectUnknownKeys("call", call, Set.of("name", "capsaId"));
                return client.deleteCapsaAsync(call.get("capsaId").asText()).join();
            case "login":
                rejectUnknownKeys("call", call, Set.of("name", "credentials"));
                return client.loginAsync(new AuthCredentials(call.get("credentials").path("partyId").asText(),
                        call.get("credentials").path("password").asText())).join();
            case "addPublicKey": {
                rejectUnknownKeys("call", call, Set.of("name", "key"));
                GeneratedKeyBundle generated = keys.generated(call.get("key"));
                return client.addPublicKeyAsync(generated.getPublicKeyBundle(), generated.getPublicKeyFingerprint(),
                        null).join();
            }
            case "sendCapsas": {
                rejectUnknownKeys("call", call, Set.of("name", "capsas", "fileBytes", "fileRandom"));
                // The call logs in, sets the creator's key and sends the capsa, or that many copies of it,
                // each with one file of "fileBytes" bytes when it is set (bytes that do not compress with
                // "fileRandom")
                client.loginAsync(new AuthCredentials("party_creator", "pw")).join();
                client.setPrivateKey(SharedKeyFixture.getPrimaryKeyBundle().getPrivateKeyBundle());
                CapsaBuilder[] builders = new CapsaBuilder[call.path("capsas").asInt(1)];
                try {
                    for (int i = 0; i < builders.length; i++) {
                        builders[i] = client.createCapsaBuilderAsync().join();
                        builders[i].addRecipient("party_recipient").withSubject("subject")
                                .withExpiration(OffsetDateTime.now(ZoneOffset.UTC).plusDays(30));
                        if (call.has("fileBytes")) {
                            int size = call.get("fileBytes").asInt();
                            byte[] content = call.path("fileRandom").asBoolean(false) ? randomContent(size) : filled(size);
                            builders[i].addFile(content, "file.txt", "text/plain");
                        }
                    }
                    return client.sendCapsasAsync(builders).join();
                } finally {
                    for (CapsaBuilder builder : builders) {
                        if (builder != null) {
                            builder.close();
                        }
                    }
                }
            }
            default:
                throw fail("Unknown transport call \"" + name + "\"");
        }
    }

    private void runTransport(JsonNode row) throws Exception {
        JsonNode expect = row.get("expect");
        rejectUnknownKeys("expectation", expect, Set.of("error", "requests", "retries", "bytes", "errorWithout",
                "sendResult", "httpVersion", "refreshKeys", "auditKeys", "sendBodies"));
        Keys keys = new Keys();
        Recorders recorders = new Recorders();
        boolean sending = "sendCapsas".equals(row.path("call").path("name").asText());
        boolean session = row.path("session").asBoolean(false);
        java.util.Map<String, TransportFaultServer.Fixed> fixed = new HashMap<>();
        if (session) {
            // The client logs in outside the script; a refresh takes the next entry of the script
            ObjectNode party = MAPPER.createObjectNode();
            party.put("id", CREATOR_ID);
            ObjectNode login = MAPPER.createObjectNode();
            login.set("party", party);
            login.put("accessToken", "access-1");
            login.put("refreshToken", "refresh-1");
            login.put("expiresIn", 900);
            fixed.put("POST /api/auth/login", new TransportFaultServer.Fixed(200, login));
        }
        if (sending) {
            // A send needs a login, the limits and the parties' keys before the request under test
            ObjectNode party = MAPPER.createObjectNode();
            party.put("id", "party_creator");
            ObjectNode login = MAPPER.createObjectNode();
            login.set("party", party);
            login.put("accessToken", "access-1");
            login.put("refreshToken", "refresh-1");
            login.put("expiresIn", 900);
            fixed.put("POST /api/auth/login", new TransportFaultServer.Fixed(200, login));
            fixed.put("GET /api/limits", new TransportFaultServer.Fixed(500, MAPPER.createObjectNode()));
            com.fasterxml.jackson.databind.node.ArrayNode parties = MAPPER.createArrayNode();
            for (String[] entry : new String[][] {{"party_creator", "creator"}, {"party_recipient", "recipient"}}) {
                GeneratedKeyBundle bundle = keys.bundle(entry[1]);
                ObjectNode one = MAPPER.createObjectNode();
                one.put("id", entry[0]);
                one.set("publicKeyBundle", MAPPER.valueToTree(bundle.getPublicKeyBundle()));
                one.put("fingerprint", bundle.getPublicKeyFingerprint());
                parties.add(one);
            }
            ObjectNode partyKeys = MAPPER.createObjectNode();
            partyKeys.set("parties", parties);
            fixed.put("POST /api/party/keys", new TransportFaultServer.Fixed(200, partyKeys));
        }
        if (row.has("downloadRespond")) {
            // The download URL answer of the row, in place of the fault server's own
            JsonNode call = row.get("call");
            fixed.put("GET /api/capsas/" + call.get("capsaId").asText() + "/files/" + call.get("fileId").asText()
                    + "/download", new TransportFaultServer.Fixed(row.get("downloadRespond").get("status").asInt(),
                    row.get("downloadRespond").get("body")));
        }
        try (TransportFaultServer server = new TransportFaultServer(row.get("script"), fixed,
                sending ? "POST /api/party/keys" : null)) {
            // Retries are off unless the row sets them; the client holds a token, so nothing logs in
            CapsaraClientOptions options = optionsOf(row.path("options"), keys, recorders, true);
            if (!sending && !session) {
                options.setAccessToken("access-1");
            }
            // Each retry is recorded
            options.getRetry().setEnableLogging(true);
            options.getRetry().setLogger(recorders.retry::add);
            boolean blob = "downloadBlob".equals(row.path("call").path("name").asText());
            CapsaraClient client = new CapsaraClient(blob || sending || session ? server.origin()
                    : server.scriptOrigin(), options);
            try {
                if (session) {
                    client.loginAsync(new AuthCredentials(CREATOR_ID, "pw")).join();
                }
                Object result = null;
                Throwable refusal = null;
                try {
                    result = runTransportCall(row.get("call"), client, keys);
                } catch (Exception e) {
                    refusal = unwrap(e);
                }
                // A row that expects no refusal expects the call to succeed, whatever else it counts
                if (!expect.has("error") && !expect.has("errorWithout") && refusal != null) {
                    throw fail("The call was refused: " + refusal);
                }
                Iterator<Map.Entry<String, JsonNode>> fields = expect.fields();
                while (fields.hasNext()) {
                    Map.Entry<String, JsonNode> field = fields.next();
                    switch (field.getKey()) {
                        case "error":
                            if (refusal == null) {
                                throw fail("The call was not refused; expected " + field.getValue());
                            }
                            checkError(field.getValue(), refusal);
                            break;
                        case "requests":
                            assertEquals(field.getValue().asInt(), server.servedCount(), "requests " + server.servedRequests());
                            break;
                        case "sendBodies":
                            checkSendBodies(field.getValue(), server);
                            break;
                        case "refreshKeys":
                            checkIdempotencyKeys(field.getValue(), server, "POST /api/auth/refresh", "refreshKeys");
                            break;
                        case "auditKeys":
                            checkIdempotencyKeys(field.getValue(), server, "POST /api/capsas/[^/]+/audit", "auditKeys");
                            break;
                        case "retries":
                            // The retry messages only: with logging on, a send also reports its batches
                            assertEquals(field.getValue().asLong(), recorders.retry.stream()
                                    .filter(message -> message.startsWith("[Capsara SDK] Retry ")).count(),
                                    "retries " + recorders.retry + " after " + server.servedRequests());
                            break;
                        case "httpVersion":
                            // Every request the script served used this version
                            for (String version : server.servedVersions()) {
                                assertEquals(field.getValue().asText(), version, "httpVersion");
                            }
                            break;
                        case "sendResult": {
                            if (refusal != null) {
                                throw new AssertionError("The call was refused: " + refusal, refusal);
                            }
                            com.capsara.sdk.models.SendResult sent = (com.capsara.sdk.models.SendResult) result;
                            assertEquals(field.getValue().get("successful").asInt(), sent.getSuccessful(),
                                    "successful");
                            assertEquals(field.getValue().get("failed").asInt(), sent.getFailed(), "failed");
                            if (field.getValue().has("code")) {
                                assertEquals(field.getValue().get("code").asText(), sent.getErrors().get(0).getCode(),
                                        "code");
                            }
                            if (field.getValue().has("message")) {
                                assertEquals(field.getValue().get("message").asText(),
                                        sent.getErrors().get(0).getError(), "message");
                            }
                            // What the first failure says beyond its code and message
                            if (field.getValue().has("details")) {
                                JsonNode actual = MAPPER.valueToTree(sent.getErrors().get(0).getDetails());
                                if (!jsonEquals(field.getValue().get("details"), actual)) {
                                    throw fail("Expected details " + field.getValue().get("details")
                                            + " but got " + actual);
                                }
                            }
                            if (field.getValue().has("retryAfter")) {
                                Long retryAfter = sent.getErrors().get(0).getRetryAfter();
                                assertEquals(field.getValue().get("retryAfter").asDouble(),
                                        retryAfter == null ? Double.NaN : retryAfter.doubleValue(), "retryAfter");
                            }
                            if (field.getValue().has("requestId")) {
                                assertEquals(field.getValue().get("requestId").asText(),
                                        sent.getErrors().get(0).getRequestId(), "requestId");
                            }
                            break;
                        }
                        case "bytes":
                            if (refusal != null) {
                                throw new AssertionError("The call was refused: " + refusal, refusal);
                            }
                            assertEquals(field.getValue().asInt(), ((byte[]) result).length, "bytes");
                            break;
                        case "errorWithout": {
                            if (refusal == null) {
                                throw fail("The call was expected to fail");
                            }
                            String texts = textsOf(refusal);
                            for (JsonNode forbidden : field.getValue()) {
                                if (texts.contains(forbidden.asText())) {
                                    throw fail("The error shows \"" + forbidden.asText() + "\": " + texts);
                                }
                            }
                            break;
                        }
                        default:
                            throw fail("Unknown expectation \"" + field.getKey() + "\"");
                    }
                }
            } finally {
                client.close();
            }
        }
    }

    /**
     * The Idempotency-Key of each request the script answered that matches the request pattern (the token refresh,
     * or an audit entry): exactly {@code count} of them, each key 22 base64url characters that decode to 16 bytes,
     * all equal with {@code same: true}, pairwise distinct with {@code same: false}.
     */
    private static void checkIdempotencyKeys(JsonNode expected, TransportFaultServer server, String request,
            String what) {
        rejectUnknownKeys(what, expected, Set.of("count", "same"));
        List<String> served = server.servedRequests();
        List<String> keys = server.servedIdempotencyKeys();
        List<String> refreshKeys = new ArrayList<>();
        for (int i = 0; i < served.size(); i++) {
            if (served.get(i).matches(request)) {
                refreshKeys.add(keys.get(i));
            }
        }
        assertEquals(expected.get("count").asInt(), refreshKeys.size(), what + " " + served);
        for (String key : refreshKeys) {
            if (key == null || !key.matches("[A-Za-z0-9_-]{21}[AQgw]")) {
                throw fail("A request carried no well-formed Idempotency-Key: " + key);
            }
            assertEquals(16, java.util.Base64.getUrlDecoder().decode(key).length, "key bytes");
        }
        if (expected.has("same")) {
            long distinct = refreshKeys.stream().distinct().count();
            if (expected.get("same").asBoolean()) {
                assertEquals(refreshKeys.isEmpty() ? 0L : 1L, distinct, "distinct keys");
            } else {
                assertEquals((long) refreshKeys.size(), distinct, "distinct keys");
            }
        }
    }

    /**
     * The body of each send the script answered after reading it in full: exactly {@code count} of them, all byte
     * for byte the same with {@code same: true}, pairwise different with {@code same: false}.
     */
    private static void checkSendBodies(JsonNode expected, TransportFaultServer server) {
        rejectUnknownKeys("sendBodies", expected, Set.of("count", "same"));
        List<String> served = server.servedRequests();
        List<String> hashes = server.servedBodyHashes();
        List<String> sends = new ArrayList<>();
        for (int i = 0; i < served.size(); i++) {
            if ("POST /api/capsas".equals(served.get(i))) {
                sends.add(hashes.get(i));
            }
        }
        assertEquals(expected.get("count").asInt(), sends.size(), "sendBodies " + served);
        for (String hash : sends) {
            if (hash == null) {
                throw fail("A send was answered before its body was read in full");
            }
        }
        if (expected.has("same")) {
            long distinct = sends.stream().distinct().count();
            if (expected.get("same").asBoolean()) {
                assertEquals(sends.isEmpty() ? 0L : 1L, distinct, "distinct bodies");
            } else {
                assertEquals((long) sends.size(), distinct, "distinct bodies");
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------
    // Null arguments
    // ---------------------------------------------------------------------------------------------------

    /** Calls the member with every required argument null: the overload that takes exactly those. */
    private static void callWithNulls(JsonNode call) throws Exception {
        rejectUnknownKeys("call", call, Set.of("type", "member", "nulls"));
        String name = call.path("type").asText() + "." + call.path("member").asText();
        switch (name) {
            case "CapsaraClient.constructor":
                new CapsaraClient((String) null).close();
                return;
            case "CapsaraClient.verifyCapsa":
                CapsaraClient.verifyCapsa(null, null);
                return;
            case "ExpectedCreatorKey.fromBundle":
                ExpectedCreatorKey.fromBundle(null);
                return;
            case "ExpectedCreatorKey.fromFingerprint":
                ExpectedCreatorKey.fromFingerprint(null);
                return;
            case "OnBehalfOf.parties":
                OnBehalfOf.parties((String[]) null);
                return;
            case "FileInput.fromBytes":
                FileInput.fromBytes(null, null);
                return;
            case "FileInput.fromPath":
                FileInput.fromPath(null);
                return;
            case "FileInput.fromStream":
                FileInput.fromStream(null, null);
                return;
            case "FileInput.withMimetype":
                FileInput.fromBytes(new byte[] {0x41}, "a.txt").withMimetype(null);
                return;
            case "FileInput.withTransform":
                FileInput.fromBytes(new byte[] {0x41}, "a.txt").withTransform(null);
                return;
            case "FileInput.withExpiration":
                FileInput.fromBytes(new byte[] {0x41}, "a.txt").withExpiration(null);
                return;
            case "AuthCredentials.constructor":
                new AuthCredentials(null, null);
                return;
            case "CapsaSignature.constructor":
                new com.capsara.sdk.models.CapsaSignature(null, null);
                return;
            case "CreateAuditEntryRequest.constructor":
                new CreateAuditEntryRequest(null, null);
                return;
            case "DecryptedFileResult.sanitizeFilename":
                com.capsara.sdk.models.DecryptedFileResult.sanitizeFilename(null);
                return;
            case "GeneratedKeyBundle.constructor":
                new GeneratedKeyBundle(null, null, null);
                return;
            case "HttpTimeoutConfig.constructor":
                new HttpTimeoutConfig(null, null);
                return;
            case "PublicKeyBundle.constructor":
                new PublicKeyBundle(null, null, null, null);
                return;
            case "PublicKeyBundle.fromJson":
                PublicKeyBundle.fromJson(null);
                return;
            case "RecipientKeyFingerprint.constructor":
                new com.capsara.sdk.models.RecipientKeyFingerprint(null, null);
                return;
            case "RetryConfig.constructor":
                new RetryConfig(0, null);
                return;
            case "FileInput.constructor":
                throw fail("Java's FileInput constructor takes no argument, so there is no filename to leave null");
            default:
                break;
        }
        if (call.path("type").asText().equals("CapsaBuilder")) {
            try (CapsaBuilder builder = new CapsaBuilder(CREATOR_ID, SharedKeyFixture.getPrimaryKeyBundle()
                    .getPrivateKeyBundle(), new SystemLimits())) {
                callOnBuilder(name, builder);
            }
            return;
        }
        try (CapsaraClient client = new CapsaraClient("http://127.0.0.1:1")) {
            callOnClient(name, client);
        }
    }

    private static void callOnBuilder(String name, CapsaBuilder builder) {
        switch (name) {
            case "CapsaBuilder.addFile":
                builder.addFile((FileInput) null);
                return;
            case "CapsaBuilder.addFiles":
                builder.addFiles((String[]) null);
                return;
            case "CapsaBuilder.addJsonFile":
                builder.addJsonFile(null, null);
                return;
            case "CapsaBuilder.addRecipient":
                builder.addRecipient(null);
                return;
            case "CapsaBuilder.addRecipients":
                builder.addRecipients((String[]) null);
                return;
            case "CapsaBuilder.addTextFile":
                builder.addTextFile(null, null);
                return;
            case "CapsaBuilder.withBody":
                builder.withBody(null);
                return;
            case "CapsaBuilder.withExpiration":
                builder.withExpiration(null);
                return;
            case "CapsaBuilder.withMetadata":
                builder.withMetadata(null);
                return;
            case "CapsaBuilder.withStructured":
                builder.withStructured((Object) null);
                return;
            case "CapsaBuilder.withSubject":
                builder.withSubject(null);
                return;
            default:
                throw fail("Unknown member \"" + name + "\"");
        }
    }

    @SuppressWarnings("deprecation")
    private static void callOnClient(String name, CapsaraClient client) {
        switch (name) {
            case "CapsaraClient.getDecryptedCapsa":
                client.getDecryptedCapsaAsync(null).join();
                return;
            case "CapsaraClient.addPreviousPrivateKey":
                client.addPreviousPrivateKey(null);
                return;
            case "CapsaraClient.addPreviousPrivateKeys":
                client.addPreviousPrivateKeys((String[]) null);
                return;
            case "CapsaraClient.addPublicKey":
                client.addPublicKeyAsync(null, null, null).join();
                return;
            case "CapsaraClient.createAuditEntry":
                client.createAuditEntryAsync(null, null).join();
                return;
            case "CapsaraClient.deleteCapsa":
                client.deleteCapsaAsync(null).join();
                return;
            case "CapsaraClient.downloadFile":
                client.downloadFileAsync(null, null).join();
                return;
            case "CapsaraClient.downloadFileTo":
                client.downloadFileToAsync(null, null, null).join();
                return;
            case "CapsaraClient.getAuditEntries":
                client.getAuditEntriesAsync(null, null).join();
                return;
            case "CapsaraClient.getCapsa":
                client.getCapsaAsync(null).join();
                return;
            case "CapsaraClient.getCapsaRaw":
                client.getCapsaRawAsync(null).join();
                return;
            case "CapsaraClient.getCapsaWithFiles":
                client.getCapsaWithFilesAsync(null).join();
                return;
            case "CapsaraClient.login":
                client.loginAsync(null).join();
                return;
            case "CapsaraClient.sendCapsas":
                client.sendCapsasAsync(null).join();
                return;
            case "CapsaraClient.setPrivateKey":
                client.setPrivateKey(null);
                return;
            default:
                throw fail("Unknown member \"" + name + "\"");
        }
    }

    private void runNullArgument(JsonNode row) {
        rejectUnknownKeys("expectation", row.get("expect"), Set.of("error"));
        Throwable refusal = null;
        try {
            callWithNulls(row.get("call"));
        } catch (Exception | AssertionError e) {
            refusal = unwrap(e);
        }
        if (refusal == null) {
            throw fail("The call was not refused; expected " + row.get("expect").get("error"));
        }
        checkError(row.get("expect").get("error"), refusal);
    }

    private void runClientCall(JsonNode row) throws Exception {
        Keys keys = new Keys();
        JsonNode expect = keys.withKeys(row.get("expect"));
        rejectUnknownKeys("expectation", expect, CALL_EXPECT_KEYS);
        rejectUnknownKeys("call", row.get("call"), CALL_KEYS);
        JsonNode respond = keys.withKeys(row.path("respond"));
        rejectUnknownKeys("answer", respond, Set.of("status", "body"));
        Recorders recorders = new Recorders();
        CapsaraClientOptions options = optionsOf(row.path("options"), keys, recorders, true);
        try (Fake fake = new Fake(respond.has("status") ? respond.get("status").asInt() : 500,
                respond.has("body") ? respond.get("body").toString() : "{}",
                row.has("loginRespond") ? row.get("loginRespond").get("status").asInt() : 200,
                row.has("loginRespond") ? row.get("loginRespond").get("body").toString() : LOGIN_OK,
                row.path("refreshRespond"))) {
            CapsaraClient client = new CapsaraClient(fake.baseUrl(), options);
            try {
                for (JsonNode entry : row.path("setup")) {
                    runSetup(client, entry.asText());
                }
                int before = fake.requests().size();
                AtomicBoolean callbackRan = new AtomicBoolean();
                RuntimeException callbackFailure = new IllegalStateException("The callback failed");
                Outcome outcome = invoke(client, row.get("call"), keys, callbackRan, callbackFailure);
                List<Recorded> after = fake.requests();
                after = after.subList(before, after.size());
                checkClientExpectations(expect, client, outcome, after, recorders, callbackRan, callbackFailure);
            } finally {
                client.close();
            }
        }
    }

    private static void runSetup(CapsaraClient client, String entry) {
        switch (entry) {
            case "login":
                client.loginAsync(new AuthCredentials("party_me", "pw")).join();
                break;
            case "setPrivateKey":
                client.setPrivateKey(SharedKeyFixture.getPrimaryKeyBundle().getPrivateKeyBundle());
                break;
            case "close":
                client.close();
                break;
            case "loginFails":
                try {
                    client.loginAsync(new AuthCredentials("party_me", "pw")).join();
                } catch (CompletionException e) {
                    // The row is about what the failed login leaves behind
                }
                break;
            case "getLimits":
                client.getLimitsAsync().join();
                break;
            case "clearCache":
                client.clearCache();
                break;
            default:
                throw fail("Unknown set-up entry \"" + entry + "\"");
        }
    }

    private static OnBehalfOf optionalOnBehalfOf(JsonNode call) {
        // A null counts as absent
        return call.hasNonNull("onBehalfOf") ? onBehalfOf(call.get("onBehalfOf")) : null;
    }

    @SuppressWarnings("deprecation")
    private Outcome invoke(CapsaraClient client, JsonNode call, Keys keys, AtomicBoolean callbackRan,
            RuntimeException callbackFailure) throws Exception {
        String name = call.path("name").asText();
        String capsaId = call.has("capsaId") ? call.get("capsaId").asText() : null;
        String fileId = call.has("fileId") ? call.get("fileId").asText() : null;
        OnBehalfOf behalfOf = optionalOnBehalfOf(call);
        switch (name) {
            case "getCapsa":
                return attempt(() -> client.getCapsaAsync(capsaId, behalfOf));
            case "getCapsaRaw":
                return attempt(() -> client.getCapsaRawAsync(capsaId, behalfOf));
            case "getDecryptedCapsa":
                return attempt(() -> client.getDecryptedCapsaAsync(capsaId, behalfOf));
            case "deleteCapsa":
                return attempt(() -> client.deleteCapsaAsync(capsaId));
            case "getAuditEntries": {
                com.capsara.sdk.models.GetAuditEntriesFilters auditFilters = null;
                if (call.has("filters")) {
                    auditFilters = new com.capsara.sdk.models.GetAuditEntriesFilters();
                    if (call.get("filters").has("page")) {
                        auditFilters.setPage(call.get("filters").get("page").asInt());
                    }
                    if (call.get("filters").has("limit")) {
                        auditFilters.setLimit(call.get("filters").get("limit").asInt());
                    }
                    if (call.get("filters").has("party")) {
                        auditFilters.setParty(call.get("filters").get("party").asText());
                    }
                }
                com.capsara.sdk.models.GetAuditEntriesFilters chosen = auditFilters;
                return attempt(() -> client.getAuditEntriesAsync(capsaId, chosen));
            }
            case "downloadFile":
                return attempt(() -> client.downloadFileAsync(capsaId, fileId, behalfOf));
            case "downloadFileTo":
                return attempt(() -> client.downloadFileToAsync(capsaId, fileId, new ByteArrayOutputStream(),
                        behalfOf));
            case "createAuditEntry": {
                CreateAuditEntryRequest entry = auditEntryOf(call.get("entry"));
                return attempt(() -> client.createAuditEntryAsync(capsaId, entry));
            }
            case "listCapsas": {
                CapsaListFilters filters = call.has("filters") ? filtersOf(call.get("filters")) : null;
                return attempt(() -> client.listCapsasAsync(filters));
            }
            case "login": {
                JsonNode credentials = call.get("credentials");
                return attempt(() -> client.loginAsync(new AuthCredentials(credentials.path("partyId").asText(),
                        credentials.path("password").asText())));
            }
            case "logout":
                return attempt(client::logoutAsync);
            case "isAuthenticated":
                return attempt(client::isAuthenticated);
            case "clearCache":
                return attempt(() -> {
                    client.clearCache();
                    return null;
                });
            case "close":
                return attempt(() -> {
                    for (int i = 0; i < call.get("times").asInt(); i++) {
                        client.close();
                    }
                    return null;
                });
            case "createCapsaBuilder":
                return attempt(client::createCapsaBuilderAsync);
            case "sendCapsas":
                return attempt(() -> sendCapsas(client, call.get("builders")));
            case "getLimits":
                return attempt(client::getLimitsAsync);
            case "setPrivateKey": {
                String key = keys.privateText(call.get("key"));
                return attempt(() -> {
                    client.setPrivateKey(key);
                    return null;
                });
            }
            case "addPreviousPrivateKey": {
                String key = keys.privateText(call.get("key"));
                return attempt(() -> {
                    client.addPreviousPrivateKey(key);
                    return null;
                });
            }
            case "addPreviousPrivateKeys": {
                List<String> texts = keys.privateTexts(call.get("keys"));
                return attempt(() -> {
                    client.addPreviousPrivateKeys(texts.toArray(new String[0]));
                    return null;
                });
            }
            case "addPublicKey": {
                GeneratedKeyBundle bundle = keys.generated(call.get("key"));
                // The bundle given: the generated public one, an object stated by the row, that one with members
                // added, or the generated private key bundle
                PublicKeyBundle given = bundle.getPublicKeyBundle();
                JsonNode stated = call.get("bundle");
                if (stated != null && stated.isTextual() && "private".equals(stated.asText())) {
                    given = PublicKeyBundle.fromJson(MAPPER.readTree(bundle.getPrivateKeyBundle()));
                } else if (stated != null && stated.has("value")) {
                    given = PublicKeyBundle.fromJson(stated.get("value"));
                } else if (stated != null && stated.has("publicPlus")) {
                    com.fasterxml.jackson.databind.node.ObjectNode plus = MAPPER.valueToTree(bundle.getPublicKeyBundle());
                    plus.setAll((com.fasterxml.jackson.databind.node.ObjectNode) stated.get("publicPlus"));
                    given = PublicKeyBundle.fromJson(plus);
                }
                PublicKeyBundle sent = given;
                return attempt(() -> client.addPublicKeyAsync(sent, bundle.getPublicKeyFingerprint(), null));
            }
            case "getCurrentPublicKey":
                return attempt(client::getCurrentPublicKeyAsync);
            case "getKeyHistory":
                return attempt(client::getKeyHistoryAsync);
            case "rotateKey": {
                RotateKeyOptions rotation = new RotateKeyOptions();
                switch (call.get("callback").asText()) {
                    case "fails":
                        rotation.setOnKeyBundleGenerated(bundle -> {
                            callbackRan.set(true);
                            throw callbackFailure;
                        });
                        break;
                    case "succeeds":
                        rotation.setOnKeyBundleGenerated(bundle -> callbackRan.set(true));
                        break;
                    default:
                        throw fail("Unknown callback " + call.get("callback"));
                }
                return attempt(() -> client.rotateKeyAsync(rotation));
            }
            case "generateKeyBundle":
                return attempt(CapsaraClient::generateKeyBundle);
            case "generateKeyBundleAsync":
                return attempt(CapsaraClient::generateKeyBundleAsync);
            case "verifyCapsa": {
                String capsaText = capsaTextOf(call.get("capsaText"));
                VerifyCapsaOptions verifyOptions = new VerifyCapsaOptions();
                // A null fingerprint leaves the options with no expected creator key
                if (call.hasNonNull("expectedCreatorKeyFingerprint")) {
                    verifyOptions.setExpectedCreatorKey(
                            ExpectedCreatorKey.fromFingerprint(call.get("expectedCreatorKeyFingerprint").asText()));
                }
                return attempt(() -> CapsaraClient.verifyCapsa(capsaText, capsaId, verifyOptions));
            }
            default:
                throw fail("Unknown call \"" + name + "\"");
        }
    }

    /**
     * The capsa text of a verify row: a string is itself, {"$capsaVector": id, "response": n} is the capsa of
     * that response of that vector of this SDK's copy of pq1/capsa.json, as JSON text.
     */
    private static String capsaTextOf(JsonNode value) throws IOException {
        if (value.isTextual()) {
            return value.asText();
        }
        rejectUnknownKeys("capsa text", value, Set.of("$capsaVector", "response"));
        try (java.io.InputStream in = BehaviourVectorsTest.class.getResourceAsStream("/pq1/capsa.json")) {
            for (JsonNode vector : MAPPER.readTree(in).get("vectors")) {
                if (vector.get("id").asText().equals(value.get("$capsaVector").asText())) {
                    return vector.get("responses").get(value.path("response").asInt(0)).get("capsa").toString();
                }
            }
        }
        throw fail("Unknown capsa vector \"" + value.get("$capsaVector").asText() + "\"");
    }

    private static Object sendCapsas(CapsaraClient client, JsonNode specs) throws IOException {
        List<CapsaBuilder> builders = new ArrayList<>();
        for (JsonNode spec : specs) {
            rejectUnknownKeys("builder", spec, Set.of("steps"));
            CapsaBuilder builder = client.createCapsaBuilderAsync().join();
            try (BuilderContext context = new BuilderContext(builder, null)) {
                for (JsonNode step : spec.path("steps")) {
                    applyStep(context, step);
                }
            }
            builders.add(builder);
        }
        return client.sendCapsasAsync(builders.toArray(new CapsaBuilder[0]));
    }

    private static CreateAuditEntryRequest auditEntryOf(JsonNode node) {
        rejectUnknownKeys("entry", node, Set.of("action", "details", "onBehalfOf"));
        CreateAuditEntryRequest entry = new CreateAuditEntryRequest();
        entry.setAction(node.get("action").asText());
        if (node.has("details") && node.get("details").has("$notSerializable")) {
            // An object Jackson cannot write, as for addJsonFile
            entry.setDetails(Map.of("value", new Object()));
        } else if (node.has("details")) {
            entry.setDetails(plainMap(node.get("details")));
        }
        if (node.hasNonNull("onBehalfOf")) {
            entry.setOnBehalfOf(onBehalfOf(node.get("onBehalfOf")));
        }
        return entry;
    }

    private static CapsaListFilters filtersOf(JsonNode node) {
        CapsaListFilters filters = new CapsaListFilters();
        Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            String value = field.getValue().asText();
            switch (field.getKey()) {
                case "startDate":
                    filters.setStartDate(value);
                    break;
                case "endDate":
                    filters.setEndDate(value);
                    break;
                case "expiringBefore":
                    filters.setExpiringBefore(value);
                    break;
                case "createdBy":
                    filters.setCreatedBy(value);
                    break;
                case "limit":
                    filters.setLimit(field.getValue().asInt());
                    break;
                case "after":
                    filters.setAfter(value);
                    break;
                case "before":
                    filters.setBefore(value);
                    break;
                default:
                    throw fail("Unknown filter \"" + field.getKey() + "\"");
            }
        }
        return filters;
    }

    private void checkClientExpectations(JsonNode expect, CapsaraClient client, Outcome outcome,
            List<Recorded> after, Recorders recorders, AtomicBoolean callbackRan,
            RuntimeException callbackFailure) throws Exception {
        if (expect.has("error")) {
            if (outcome.error == null) {
                throw fail("The call was not refused; expected " + expect.get("error"));
            }
            checkError(expect.get("error"), outcome.error);
        }
        Iterator<Map.Entry<String, JsonNode>> fields = expect.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            switch (field.getKey()) {
                case "error":
                    break;
                case "sent":
                    assertEquals(value.asBoolean(), !after.isEmpty(), "sent");
                    break;
                case "requests":
                    assertEquals(value.asInt(), after.size(), "requests");
                    break;
                case "refreshes":
                    assertEquals(value.asInt(),
                            (int) after.stream().filter(r -> "/api/auth/refresh".equals(r.path)).count(), "refreshes");
                    break;
                case "request":
                    checkRequest(value, after);
                    break;
                case "result":
                    requireReturned(outcome);
                    checkResult(value, outcome.result);
                    break;
                case "statuses":
                    requireReturned(outcome);
                    checkStatuses(value, (CapsaListResponse) outcome.result);
                    break;
                case "actions":
                    requireReturned(outcome);
                    checkActions(value, (GetAuditEntriesResponse) outcome.result);
                    break;
                case "builder":
                    requireReturned(outcome);
                    checkReturnedBuilder(value, (CapsaBuilder) outcome.result);
                    break;
                case "keyBundle":
                    requireReturned(outcome);
                    checkKeyBundle(value, client, (GeneratedKeyBundle) outcome.result);
                    break;
                case "previousKeysHeld":
                    assertEquals(value.asInt(), previousKeysHeld(client), "previousKeysHeld");
                    break;
                case "callbackError":
                    if (outcome.error != callbackFailure) {
                        throw new AssertionError("Expected the failure of the callback but got " + outcome.error,
                                outcome.error);
                    }
                    break;
                case "callbackCalled":
                    assertEquals(value.asBoolean(), callbackRan.get(), "callbackCalled");
                    break;
                case "retryMessages":
                    checkRetryMessages(value, recorders);
                    break;
                case "retryLog": {
                    // The messages the retry logger received, word for word and in order
                    List<String> wanted = new ArrayList<>();
                    for (JsonNode message : value) {
                        wanted.add(message.asText());
                    }
                    assertEquals(wanted, new ArrayList<>(recorders.retry), "retryLog");
                    break;
                }
                case "clientLogIncludes":
                    for (JsonNode message : value) {
                        if (!recorders.client.contains(message.asText())) {
                            throw fail("The client logger did not receive \"" + message.asText() + "\": "
                                    + recorders.client);
                        }
                    }
                    break;
                case "logWithout": {
                    String logged = String.join(" | ", recorders.retry) + " | " + String.join(" | ", recorders.client);
                    for (JsonNode forbidden : value) {
                        if (logged.contains(forbidden.asText())) {
                            throw fail("A log message holds \"" + forbidden.asText() + "\": " + logged);
                        }
                    }
                    break;
                }
                default:
                    throw fail("Unknown expectation \"" + field.getKey() + "\"");
            }
        }
    }

    private static void requireReturned(Outcome outcome) {
        if (outcome.error != null) {
            throw new AssertionError("The call was refused: " + outcome.error, outcome.error);
        }
    }

    private static List<String[]> decodedQuery(String rawQuery) {
        List<String[]> pairs = new ArrayList<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return pairs;
        }
        for (String part : rawQuery.split("&")) {
            int equals = part.indexOf('=');
            String name = equals < 0 ? part : part.substring(0, equals);
            String value = equals < 0 ? "" : part.substring(equals + 1);
            pairs.add(new String[] {URLDecoder.decode(name, StandardCharsets.UTF_8),
                URLDecoder.decode(value, StandardCharsets.UTF_8)});
        }
        return pairs;
    }

    private static void checkRequest(JsonNode expected, List<Recorded> after) throws IOException {
        if (after.isEmpty()) {
            throw fail("No request reached the fake; expected " + expected);
        }
        Recorded first = after.get(0);
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            switch (field.getKey()) {
                case "method":
                    assertEquals(value.asText(), first.method, "method");
                    break;
                case "path":
                    assertEquals(value.asText(), first.path, "path");
                    break;
                case "query": {
                    List<String> wanted = new ArrayList<>();
                    for (JsonNode pair : value) {
                        wanted.add(pair.get(0).asText() + "=" + pair.get(1).asText());
                    }
                    List<String> actual = new ArrayList<>();
                    for (String[] pair : decodedQuery(first.rawQuery)) {
                        actual.add(pair[0] + "=" + pair[1]);
                    }
                    assertEquals(wanted, actual, "query");
                    break;
                }
                case "body": {
                    JsonNode actual = MAPPER.readTree(first.body);
                    if (!jsonEquals(value, actual)) {
                        throw fail("Expected body " + value + " but got " + first.body);
                    }
                    break;
                }
                case "accept":
                    assertEquals(value.asText(), first.accept, "accept");
                    break;
                case "authorization":
                    assertEquals(value.isNull() ? null : value.asText(), first.authorization, "authorization");
                    break;
                default:
                    throw fail("Unknown request expectation \"" + field.getKey() + "\"");
            }
        }
    }

    private static Object member(Object holder, String name) throws Exception {
        String suffix = Character.toUpperCase(name.charAt(0)) + name.substring(1);
        for (String form : new String[] {"get" + suffix, "is" + suffix, name}) {
            try {
                Method getter = holder.getClass().getMethod(form);
                return getter.invoke(holder);
            } catch (NoSuchMethodException e) {
                // Try the next form
            }
        }
        throw fail("The result has no member \"" + name + "\"");
    }

    private static void checkResult(JsonNode expected, Object actual) throws Exception {
        if (expected.isNull()) {
            if (actual != null) {
                throw fail("Expected no result but got " + actual);
            }
            return;
        }
        if (actual == null) {
            throw fail("Expected the result " + expected + " but got none");
        }
        if (expected.isBoolean()) {
            assertEquals(expected.asBoolean(), actual, "result");
            return;
        }
        if (!expected.isObject()) {
            throw fail("Unknown result expectation " + expected);
        }
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            Object member = member(actual, field.getKey());
            JsonNode value = field.getValue();
            if (value.isBoolean()) {
                assertEquals(value.asBoolean(), member, field.getKey());
            } else if (value.isNumber()) {
                if (!(member instanceof Number)
                        || Double.compare(value.asDouble(), ((Number) member).doubleValue()) != 0) {
                    throw fail("Expected " + field.getKey() + " " + value + " but got " + member);
                }
            } else {
                assertEquals(value.asText(), member == null ? null : String.valueOf(member), field.getKey());
            }
        }
    }

    private static void checkStatuses(JsonNode expected, CapsaListResponse response) {
        CapsaSummary[] capsas = response.getCapsas();
        assertEquals(expected.size(), capsas.length, "number of capsas");
        for (int i = 0; i < expected.size(); i++) {
            JsonNode status = expected.get(i).get("status");
            CapsaStatus actual = capsas[i].getStatus();
            if (status.isNull()) {
                assertEquals(null, actual, "status " + i);
                continue;
            }
            switch (status.asText()) {
                case "active":
                    assertEquals(CapsaStatus.ACTIVE, actual, "status " + i);
                    break;
                case "expired":
                    assertEquals(CapsaStatus.EXPIRED, actual, "status " + i);
                    break;
                case "soft_deleted":
                    assertEquals(CapsaStatus.SOFT_DELETED, actual, "status " + i);
                    break;
                case "unknown":
                    // The unknown status carries no text, so the raw text is not compared
                    assertEquals(CapsaStatus.UNKNOWN, actual, "status " + i);
                    break;
                default:
                    throw fail("Unknown status \"" + status.asText() + "\"");
            }
        }
    }

    private static void checkActions(JsonNode expected, GetAuditEntriesResponse response) {
        AuditEntry[] entries = response.getAuditEntries();
        assertEquals(expected.size(), entries.length, "number of audit entries");
        for (int i = 0; i < expected.size(); i++) {
            JsonNode action = expected.get(i).get("action");
            // The action is plain text, so an unknown one equals its raw text
            String wanted = "unknown".equals(action.asText()) ? expected.get(i).get("raw").asText()
                    : action.asText();
            assertEquals(wanted, entries[i].getAction(), "action " + i);
        }
    }

    private static void checkReturnedBuilder(JsonNode expected, CapsaBuilder builder) {
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            switch (field.getKey()) {
                case "recipientIds":
                    assertEquals(list(field.getValue()), Arrays.asList(builder.getRecipientIds()), "recipientIds");
                    break;
                case "fileCount":
                    assertEquals(field.getValue().asInt(), builder.getFileCount(), "fileCount");
                    break;
                default:
                    throw fail("Unknown builder expectation \"" + field.getKey() + "\"");
            }
        }
    }

    private static void checkKeyBundle(JsonNode expected, CapsaraClient client, GeneratedKeyBundle bundle) {
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            switch (field.getKey()) {
                case "suite":
                    assertEquals(field.getValue().asText(), bundle.getSuite(), "suite");
                    break;
                case "fingerprintPattern":
                    if (!Pattern.matches(field.getValue().asText(), bundle.getPublicKeyFingerprint())) {
                        throw fail("The fingerprint " + bundle.getPublicKeyFingerprint() + " does not match "
                                + field.getValue().asText());
                    }
                    break;
                default:
                    throw fail("Unknown key bundle expectation \"" + field.getKey() + "\"");
            }
        }
        // The private part is accepted as a private key
        client.setPrivateKey(bundle.getPrivateKeyBundle());
    }

    private static void checkRetryMessages(JsonNode expected, Recorders recorders) {
        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            switch (field.getKey()) {
                case "client":
                    assertEquals(field.getValue().asBoolean(), !recorders.client.isEmpty(), "client logger messages");
                    break;
                case "retry":
                    assertEquals(field.getValue().asBoolean(), !recorders.retry.isEmpty(), "retry logger messages");
                    break;
                default:
                    throw fail("Unknown retry message expectation \"" + field.getKey() + "\"");
            }
        }
    }
}
