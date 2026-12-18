package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.http.ApiErrorParser;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.CreatedCapsa;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.RecipientKeyFingerprint;
import com.capsara.sdk.models.SendFailure;
import com.capsara.sdk.models.SendResult;
import com.capsara.sdk.models.SystemLimits;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.Assertions.tuple;

/** Send path against a local server: per-capsa results, codes and the stale-keychain rebuild. */
class UploadServiceTest {

    private static final String CREATOR = "party_creator_upload";
    private static final String RECIPIENT = "party_recipient_upload";
    private static final String UNUSABLE_KEY_RECIPIENT = "party_unusable_key";
    private static final String CAPSAS = "/api/capsas";
    private static final String KEYS = "/api/party/keys";

    private StubServer server;
    private ConcurrencyConfig concurrency;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        concurrency = new ConcurrencyConfig();
        server.on(KEYS, StubServer.json(200, partyKeysBody()));
    }

    @AfterEach
    void stop() {
        server.close();
        concurrency.shutdown();
    }

    private UploadService service(int maxBatchSize) {
        return service(maxBatchSize, null);
    }

    private UploadService service(int maxBatchSize, HttpTimeoutConfig timeout) {
        HttpClient client = HttpClientFactory.create(null);
        RetryConfig retry = new RetryConfig(2, Duration.ZERO, Duration.ZERO);
        KeyService keys = new KeyService(client, server.baseUrl(), () -> "token", null, retry, null, concurrency);
        return new UploadService(client, server.baseUrl(), () -> "token", keys, maxBatchSize, retry,
                timeout, null, concurrency);
    }

    private static CapsaBuilder builder() {
        return builder(RECIPIENT);
    }

    private static CapsaBuilder builder(String recipient) {
        GeneratedKeyBundle creator = SharedKeyFixture.getPrimaryKeyBundle();
        CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creator.getPrivateKeyBundle(), null);
        builder.withExpiration(OffsetDateTime.now().plusDays(7));
        builder.addRecipient(recipient).addTextFile("a.txt", "hello").withSubject("s");
        return builder;
    }

    private static String partyKeysBody() {
        ObjectNode root = JsonMapper.getInstance().createObjectNode();
        ArrayNode parties = root.putArray("parties");
        addParty(parties, CREATOR, SharedKeyFixture.getPrimaryKeyBundle());
        addParty(parties, RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle());
        ObjectNode unusable = parties.addObject();
        unusable.put("id", UNUSABLE_KEY_RECIPIENT);
        unusable.put("publicKeyBundle", "not a public key bundle");
        unusable.put("fingerprint", "00");
        unusable.put("kind", "user");
        return root.toString();
    }

    private static void addParty(ArrayNode parties, String id, GeneratedKeyBundle keys) {
        ObjectNode party = parties.addObject();
        party.put("id", id);
        party.set("publicKeyBundle", JsonMapper.getInstance().valueToTree(keys.getPublicKeyBundle()));
        party.put("fingerprint", keys.getPublicKeyFingerprint());
        party.put("kind", "user");
    }

    private SendResult send(UploadService service, CapsaBuilder... builders) {
        return service.sendCapsasAsync(builders, CREATOR).join();
    }

    /** Bytes allocated so far by every live thread. */
    private static long allocatedByAllThreads() {
        com.sun.management.ThreadMXBean threads =
                (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        long total = 0;
        for (long allocated : threads.getThreadAllocatedBytes(threads.getAllThreadIds())) {
            total += Math.max(0, allocated);
        }
        return total;
    }

    @Test
    void send_allocatesNoCopyOfTheEncryptedFilesForTheBody() {
        int files = 4;
        int size = 8 * 1024 * 1024;
        CapsaBuilder[] builders = new CapsaBuilder[files];
        java.util.Random random = new java.util.Random(7);
        for (int i = 0; i < files; i++) {
            byte[] data = new byte[size];
            random.nextBytes(data);
            builders[i] = builder();
            builders[i].addFile(data, "big" + i + ".bin");
        }
        FailingHttpClient client = new FailingHttpClient(() -> new java.io.IOException("not sent"));
        UploadService service = serviceSendingThrough(client, null);

        long before = allocatedByAllThreads();
        send(service, builders);
        long allocated = allocatedByAllThreads() - before;

        assertThat(client.sends()).isPositive();
        // A send allocates about 2.4 times the file total, the ciphertext once included; a body that
        // copied the files, or a ciphertext cut from a joined ciphertext and tag, adds more
        assertThat(allocated).isLessThan(3L * files * size);
    }

    @Test
    void send_declaresTheBodyLengthRatherThanChunkingIt() {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}]}"));

        send(service(150), builder());

        StubServer.Recorded request = server.requestsTo(CAPSAS).get(0);
        assertThat(request.header("Transfer-Encoding")).isNull();
        assertThat(Long.parseLong(request.header("Content-Length"))).isPositive();
    }

    @Test
    void staleKeychain409_refetchesKeysOnceAndResends() {
        server.on(CAPSAS,
                StubServer.json(409, "{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\","
                        + "\"message\":\"Recipient key changed; rebuild and retry\"}}"),
                StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                        + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}]}"));

        SendResult result = send(service(150), builder());

        assertThat(server.requestsTo(KEYS)).hasSize(2);
        assertThat(server.requestsTo(CAPSAS)).hasSize(2);
        assertThat(result.getSuccessful()).isEqualTo(1);
        assertThat(result.getCreated()).extracting(CreatedCapsa::getIndex).containsExactly(0);
        assertThat(result.getErrors()).isNull();
    }

    @Test
    void staleKeychainTwice_failsAfterOneRebuildWithServerCode() {
        server.on(CAPSAS, StubServer.json(409, "{\"error\":{\"code\":\"KEYCHAIN_DELEGATES_MISMATCH\","
                + "\"message\":\"Delegates changed\"}}"));

        SendResult result = send(service(150), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(2);
        assertThat(result.getFailed()).isEqualTo(1);
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isZero();
            assertThat(e.getCode()).isEqualTo("KEYCHAIN_DELEGATES_MISMATCH");
            assertThat(e.getError()).isEqualTo("Delegates changed");
        });
    }

    @Test
    void partial207_mapsEachResultToItsBuilderAndKeepsCodes() {
        server.on(CAPSAS, StubServer.json(207, "{\"success\":true,\"successful\":1,\"failed\":1,"
                + "\"created\":[{\"index\":1,\"packageId\":\"capsa_b\"}],"
                + "\"errors\":[{\"index\":0,\"packageId\":\"capsa_a\",\"code\":\"KEYCHAIN_PRINCIPAL_REQUIRED\","
                + "\"message\":\"Exactly one principal is required\"}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getSuccessful()).isEqualTo(1);
        assertThat(result.getFailed()).isEqualTo(1);
        assertThat(result.getCreated()).singleElement().satisfies(c -> {
            assertThat(c.getIndex()).isEqualTo(1);
            assertThat(c.getPackageId()).isEqualTo("capsa_b");
        });
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isZero();
            assertThat(e.getCode()).isEqualTo("KEYCHAIN_PRINCIPAL_REQUIRED");
            assertThat(e.getError()).isEqualTo("Exactly one principal is required");
        });
    }

    @Test
    void allFailed422_isReportedPerCapsaNotThrown() {
        server.on(CAPSAS, StubServer.json(422, "{\"success\":false,\"successful\":0,\"failed\":2,\"created\":[],"
                + "\"errors\":[{\"index\":0,\"code\":\"SIGNATURE_INVALID\",\"message\":\"bad\"},"
                + "{\"index\":1,\"code\":\"FILE_HASH_MISMATCH\",\"message\":\"hash\"}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getSuccessful()).isZero();
        assertThat(result.getFailed()).isEqualTo(2);
        assertThat(result.getCreated()).isEmpty();
        assertThat(result.getErrors()).extracting(SendFailure::getCode)
                .containsExactly("SIGNATURE_INVALID", "FILE_HASH_MISMATCH");
    }

    @Test
    void indexesAcrossBatches_areOffsetToTheCallersBuilderPosition() {
        server.on(CAPSAS,
                StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                        + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}]}"),
                StubServer.json(422, "{\"success\":false,\"successful\":0,\"failed\":1,\"created\":[],"
                        + "\"errors\":[{\"index\":0,\"code\":\"INVALID_CAPSA_METADATA\",\"message\":\"m\"}]}"));

        SendResult result = send(service(1), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(2);
        assertThat(result.getCreated()).extracting(CreatedCapsa::getIndex).containsExactly(0);
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isEqualTo(1);
            assertThat(e.getCode()).isEqualTo("INVALID_CAPSA_METADATA");
        });
        assertThat(result.getSuccessful() + result.getFailed()).isEqualTo(2);
    }

    @Test
    void alreadyExists409_isReportedPerCapsa() {
        server.on(CAPSAS, StubServer.json(409, "{\"error\":{\"code\":\"ENVELOPE_ALREADY_EXISTS\","
                + "\"message\":\"A capsa with this id already exists\"}}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getFailed()).isEqualTo(2);
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("ENVELOPE_ALREADY_EXISTS");
            assertThat(e.getPackageId()).startsWith("capsa_");
        });
        assertThat(result.getErrors()).extracting(SendFailure::getIndex).containsExactly(0, 1);
    }

    @Test
    void creationInProgress409_isReportedPerCapsaWithoutRetry() {
        server.on(CAPSAS, StubServer.json(409, "{\"error\":{\"code\":\"ENVELOPE_CREATION_IN_PROGRESS\","
                + "\"message\":\"Creation in progress\"}}"));

        SendResult result = send(service(150), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getErrors()).singleElement()
                .satisfies(e -> assertThat(e.getCode()).isEqualTo("ENVELOPE_CREATION_IN_PROGRESS"));
    }

    @Test
    void perCapsaConflictCodes_andReplayCreatedAt_areSurfaced() {
        server.on(CAPSAS, StubServer.json(207, "{\"success\":true,\"successful\":1,\"failed\":1,"
                + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\",\"createdAt\":\"2026-11-07T10:00:00.000Z\"}],"
                + "\"errors\":[{\"index\":1,\"packageId\":\"capsa_b\",\"code\":\"ENVELOPE_CREATION_IN_PROGRESS\","
                + "\"message\":\"Creation in progress\"}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getCreated()).singleElement()
                .satisfies(c -> assertThat(c.getCreatedAt()).isEqualTo("2026-11-07T10:00:00.000Z"));
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isEqualTo(1);
            assertThat(e.getCode()).isEqualTo("ENVELOPE_CREATION_IN_PROGRESS");
        });
    }

    @Test
    void batchLevelError_keepsServerCodeForEveryCapsa() {
        server.on(CAPSAS, StubServer.json(400, "{\"error\":{\"code\":\"TOO_MANY_FILES\",\"message\":\"Too many\"}}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("TOO_MANY_FILES");
            assertThat(e.getError()).isEqualTo("Too many");
        });
    }

    @Test
    void nonJsonErrorBody_givesHttpStatusCode() {
        server.on(CAPSAS, StubServer.text(500, "upstream exploded"));

        SendResult result = send(service(150), builder());

        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getCode()).isEqualTo("HTTP_500");
            assertThat(e.getError()).isEqualTo("Internal Server Error");
        });
    }

    @Test
    void droppedConnection_isNotRetriedBecauseTheServerMayHaveCreatedTheCapsa() {
        server.on(CAPSAS,
                StubServer.dropConnection(),
                StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                        + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}]}"));

        SendResult result = send(service(150), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getSuccessful()).isZero();
        assertThat(result.getErrors()).singleElement().satisfies(e -> assertThat(e.getCode())
                .isEqualTo("NETWORK_ERROR"));
    }

    @Test
    void serviceUnavailable_isRetriedHonouringRetryAfter() {
        server.on(CAPSAS,
                StubServer.json(503, "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"busy\","
                        + "\"retryAfter\":0}}", Map.of("Retry-After", "0")),
                StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                        + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}]}"));

        SendResult result = send(service(150), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(2);
        assertThat(result.getSuccessful()).isEqualTo(1);
    }

    @Test
    void builderThatFails_isReportedWithItsCodeAndTheRestAreSent() {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                + "\"created\":[{\"index\":0,\"packageId\":\"capsa_b\"}]}"));

        SendResult result = send(service(150), builder(UNUSABLE_KEY_RECIPIENT), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getCreated()).singleElement().satisfies(c -> {
            assertThat(c.getIndex()).isEqualTo(1);
            assertThat(c.getPackageId()).isEqualTo("capsa_b");
        });
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isZero();
            // The recipient's registered bundle is not a key bundle: INVALID_PUBLIC_KEY, the builder's own code
            assertThat(e.getCode()).isEqualTo("INVALID_PUBLIC_KEY");
        });
    }

    @Test
    void recipientWithoutRegisteredKey_failsThatCapsaWithRecipientKeyNotFound() {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                + "\"created\":[{\"index\":0,\"packageId\":\"capsa_b\"}]}"));

        SendResult result = send(service(150), builder("party_without_key"), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getCreated()).singleElement()
                .satisfies(c -> assertThat(c.getIndex()).isEqualTo(1));
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isZero();
            assertThat(e.getCode()).isEqualTo("RECIPIENT_KEY_NOT_FOUND");
            assertThat(e.getError()).isEqualTo("Recipient party_without_key has no registered public key bundle");
        });
    }

    @Test
    void createdCapsa_carriesTheRecipientKeyFingerprintsOfItsBuiltCapsa() {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"created\":["
                + "{\"index\":0,\"packageId\":\"capsa_a\"},{\"index\":1,\"packageId\":\"capsa_b\"}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getCreated()).hasSize(2);
        for (CreatedCapsa created : result.getCreated()) {
            List<RecipientKeyFingerprint> fingerprints = created.getRecipientKeyFingerprints();
            // One per keychain entry, in order: the creator's own entry first, then the recipient
            assertThat(fingerprints).extracting(RecipientKeyFingerprint::getParty)
                    .containsExactly(CREATOR, RECIPIENT);
            assertThat(fingerprints).extracting(RecipientKeyFingerprint::getFingerprint).containsExactly(
                    SharedKeyFixture.getPrimaryKeyBundle().getPublicKeyFingerprint(),
                    SharedKeyFixture.getSecondaryKeyBundle().getPublicKeyFingerprint());
        }
    }

    @Test
    void recipientKeyFingerprints_areTheKeychainsOfTheBuiltCapsaTheServerAnsweredFor() throws Exception {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"created\":["
                + "{\"index\":0,\"packageId\":\"capsa_a\"}]}"));

        SendResult result = send(service(150), builder());

        JsonNode sent = capsaPart(server.requestsTo(CAPSAS).get(0).body, 0);
        List<RecipientKeyFingerprint> fingerprints = result.getCreated().get(0).getRecipientKeyFingerprints();
        JsonNode keys = sent.get("keychain").get("keys");
        assertThat(fingerprints).hasSize(keys.size());
        for (int i = 0; i < keys.size(); i++) {
            assertThat(fingerprints.get(i).getParty()).isEqualTo(keys.get(i).get("party").asText());
            assertThat(fingerprints.get(i).getFingerprint()).isEqualTo(keys.get(i).get("fingerprint").asText());
        }
    }

    @Test
    void multipartCapsa_carriesTheSuiteMembersAndNoSingleSignature() throws Exception {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"created\":["
                + "{\"index\":0,\"packageId\":\"capsa_a\"}]}"));

        send(service(150), builder());

        JsonNode sent = capsaPart(server.requestsTo(CAPSAS).get(0).body, 0);
        assertThat(sent.get("version").asText()).isEqualTo("3.0.0");
        assertThat(sent.get("suite").asText()).isEqualTo("CAPSARA-PQ1");
        assertThat(sent.get("keyCommitment").asText()).matches("[0-9a-f]{64}");
        assertThat(sent.get("signatures")).hasSize(2);
        assertThat(sent.get("signatures").get(0).get("algorithm").asText()).isEqualTo("ML-DSA-87");
        assertThat(sent.get("signatures").get(1).get("algorithm").asText()).isEqualTo("ECDSA-P384-SHA384");
        assertThat(sent.has("signature")).isFalse();
        assertThat(sent.has("creatorPublicKey")).isFalse();
        assertThat(sent.has("deliveryPriority")).isFalse();
        assertThat(sent.has("recipientKeyFingerprints")).isFalse();
        for (JsonNode entry : sent.get("keychain").get("keys")) {
            assertThat(entry.has("kemCiphertext")).isTrue();
            assertThat(entry.has("salt")).isTrue();
        }
    }

    private static JsonNode capsaPart(String multipart, int index) throws Exception {
        int name = multipart.indexOf("name=\"capsa_" + index + "\"");
        int start = multipart.indexOf("\r\n\r\n", name) + 4;
        int end = multipart.indexOf("\r\n--", start);
        return JsonMapper.getInstance().readTree(multipart.substring(start, end));
    }

    @Test
    void upgradeRequired426_isReportedForEveryCapsaWithoutARetry() {
        server.on(CAPSAS, StubServer.json(426, ""));

        SendResult result = send(service(150), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("SDK_UPGRADE_REQUIRED");
            assertThat(e.getError()).isEqualTo(ApiErrorParser.SDK_UPGRADE_REQUIRED_MESSAGE);
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 429, 503})
    void upgradeRequiredCodeInTheBody_isReportedWhateverTheStatusAndNeverRetried(int status) {
        server.on(CAPSAS, StubServer.json(status, "{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\","
                + "\"message\":\"Upgrade to 3.x\"}}"));

        SendResult result = send(service(150), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getCode()).isEqualTo("SDK_UPGRADE_REQUIRED");
            assertThat(e.getError()).isEqualTo("Upgrade to 3.x");
        });
        assertThat(server.requestsTo("/api/auth/refresh")).isEmpty();
    }

    @Test
    void everyRecipientWithoutKey_sendsNothing() {
        SendResult result = send(service(150), builder("party_without_key"));

        assertThat(server.requestsTo(CAPSAS)).isEmpty();
        assertThat(result.getSuccessful()).isZero();
        assertThat(result.getErrors()).singleElement()
                .satisfies(e -> assertThat(e.getCode()).isEqualTo("RECIPIENT_KEY_NOT_FOUND"));
    }

    @Test
    void emptyFile_isRefusedAsValidationErrorForThatCapsaOnly() {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                + "\"created\":[{\"index\":0,\"packageId\":\"capsa_b\"}]}"));
        CapsaBuilder empty = builder();
        empty.addFile(new byte[0], "empty.bin");

        SendResult result = send(service(150), empty, builder());

        assertThat(result.getCreated()).singleElement()
                .satisfies(c -> assertThat(c.getIndex()).isEqualTo(1));
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isZero();
            assertThat(e.getCode()).isEqualTo("VALIDATION_ERROR");
            assertThat(e.getError()).isEqualTo("File \"empty.bin\" is empty");
        });
    }

    @Test
    void requestLevelFailureOfOneGroup_failsOnlyThatGroupAndSendsTheRest() {
        server.on(CAPSAS,
                StubServer.json(413, "{\"error\":{\"code\":\"REQUEST_TOO_LARGE\",\"message\":\"Too large\"}}"),
                StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                        + "\"created\":[{\"index\":0,\"packageId\":\"capsa_b\"}]}"),
                StubServer.json(201, "{\"success\":true,\"successful\":1,\"failed\":0,"
                        + "\"created\":[{\"index\":0,\"packageId\":\"capsa_c\"}]}"));
        UploadService service = service(150);
        SystemLimits limits = new SystemLimits();
        limits.setMaxRequestSize(1L);
        service.setLimitsSupplier(() -> limits);

        SendResult result = send(service, builder(), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(3);
        assertThat(result.getCreated()).extracting(CreatedCapsa::getIndex).containsExactly(1, 2);
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isZero();
            assertThat(e.getCode()).isEqualTo("REQUEST_TOO_LARGE");
        });
    }

    private static final String TOO_LARGE =
            "{\"error\":{\"code\":\"REQUEST_TOO_LARGE\",\"message\":\"Request exceeds maximum total size of 1 bytes\"}}";

    /** A service whose limits read again allow one file per request, counting how often they are read. */
    private UploadService serviceWithLowerLimits(int maxBatchSize, java.util.concurrent.atomic.AtomicInteger reads) {
        UploadService service = service(maxBatchSize);
        service.setLimitsSupplier(SystemLimits::new);
        service.setLimitsRefresher(() -> {
            reads.incrementAndGet();
            SystemLimits lower = new SystemLimits();
            lower.setMaxFilesPerRequest(1);
            return lower;
        });
        return service;
    }

    @Test
    void limitsAreReadAgainAfterA413_andTheCapsasSentAgainUnderTheLowerOnes() {
        server.on(CAPSAS, StubServer.json(413, TOO_LARGE), StubServer.json(201, createdBody(1)));
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();

        SendResult result = send(serviceWithLowerLimits(150, reads), builder(), builder());

        assertThat(reads.get()).isEqualTo(1);
        assertThat(server.requestsTo(CAPSAS)).hasSize(3);
        assertThat(result.getSuccessful()).isEqualTo(2);
        assertThat(result.getErrors()).isNull();
    }

    @Test
    void aRequestRefusedForItsFileCount_readsTheLimitsAgainToo() {
        server.on(CAPSAS,
                StubServer.json(400, "{\"error\":{\"code\":\"TOO_MANY_FILES\","
                        + "\"message\":\"Request declares more than the maximum of 1 files\"}}"),
                StubServer.json(201, createdBody(1)));
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();

        SendResult result = send(serviceWithLowerLimits(150, reads), builder(), builder());

        assertThat(reads.get()).isEqualTo(1);
        assertThat(result.getSuccessful()).isEqualTo(2);
    }

    @Test
    void a413FailsAtOnceWhenTheLimitsReadAgainAreNoLower() {
        server.on(CAPSAS, StubServer.json(413, TOO_LARGE));
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        UploadService service = service(150);
        service.setLimitsSupplier(SystemLimits::new);
        service.setLimitsRefresher(() -> {
            reads.incrementAndGet();
            return new SystemLimits();
        });

        SendResult result = send(service, builder(), builder());

        assertThat(reads.get()).isEqualTo(1);
        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getErrors()).extracting(SendFailure::getIndex, SendFailure::getCode)
                .containsExactly(tuple(0, "REQUEST_TOO_LARGE"), tuple(1, "REQUEST_TOO_LARGE"));
    }

    @Test
    void a413FailsAtOnceWhenTheRequestSizeReadAgainIsLowerButStillPastThePlanningBound() {
        server.on(CAPSAS, StubServer.json(413, TOO_LARGE));
        UploadService service = service(150);
        SystemLimits first = new SystemLimits();
        first.setMaxRequestSize(3_000_000_000L);
        service.setLimitsSupplier(() -> first);
        service.setLimitsRefresher(() -> {
            SystemLimits lower = new SystemLimits();
            lower.setMaxRequestSize(2_500_000_000L);
            return lower;
        });

        SendResult result = send(service, builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getFailed()).isEqualTo(2);
    }

    @Test
    void limitsAreReadAgainOnlyOnceInASend_soASecondRefusalFailsItsCapsas() {
        server.on(CAPSAS, StubServer.json(413, TOO_LARGE));
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();

        SendResult result = send(serviceWithLowerLimits(2, reads), builder(), builder(), builder());

        assertThat(reads.get()).isEqualTo(1);
        // The first batch's request, its two requests after the limits were read again, and the second
        // batch's request, planned to the new limits
        assertThat(server.requestsTo(CAPSAS)).hasSize(4);
        assertThat(result.getFailed()).isEqualTo(3);
    }

    @Test
    void theRequestsStillToSendInTheSameBatchArePlannedToTheLimitsReadAgain() {
        server.on(CAPSAS, StubServer.json(413, TOO_LARGE), StubServer.json(201, createdBody(1)));
        UploadService service = service(150);
        // Two capsas fit one request under the limits first read, three do not
        SystemLimits first = new SystemLimits();
        first.setMaxRequestSize(250_000L);
        service.setLimitsSupplier(() -> first);
        service.setLimitsRefresher(() -> {
            SystemLimits lower = new SystemLimits();
            lower.setMaxRequestSize(250_000L);
            lower.setMaxFilesPerRequest(1);
            return lower;
        });
        java.util.Random random = new java.util.Random(7);
        CapsaBuilder[] builders = new CapsaBuilder[4];
        for (int i = 0; i < builders.length; i++) {
            byte[] data = new byte[100_000];
            random.nextBytes(data);
            builders[i] = BuilderVectorHooks.newBuilder(CREATOR,
                    SharedKeyFixture.getPrimaryKeyBundle().getPrivateKeyBundle(), null);
            builders[i].withExpiration(OffsetDateTime.now().plusDays(7));
            builders[i].addRecipient(RECIPIENT).withSubject("s");
            builders[i].addFile(data, "big" + i + ".bin");
        }

        SendResult result = send(service, builders);

        // 1 refused request of two capsas, then one request per capsa
        assertThat(server.requestsTo(CAPSAS)).hasSize(5);
        assertThat(result.getFailed()).isZero();
    }

    @Test
    void laterBatchesOfTheSendArePlannedToTheLimitsReadAgain() {
        server.on(CAPSAS, StubServer.json(413, TOO_LARGE), StubServer.json(201, createdBody(1)));
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();

        SendResult result = send(serviceWithLowerLimits(2, reads), builder(), builder(), builder(), builder());

        // 1 refused request, then one request per capsa
        assertThat(server.requestsTo(CAPSAS)).hasSize(5);
        assertThat(reads.get()).isEqualTo(1);
        assertThat(result.getFailed()).isZero();
    }

    private static CapsaBuilder builderWithFiles(int files) {
        GeneratedKeyBundle creator = SharedKeyFixture.getPrimaryKeyBundle();
        CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creator.getPrivateKeyBundle(), null);
        builder.withExpiration(OffsetDateTime.now().plusDays(7));
        builder.addRecipient(RECIPIENT).withSubject("s");
        for (int i = 0; i < files; i++) {
            builder.addTextFile("f" + i + ".txt", "hello " + i);
        }
        return builder;
    }

    private static String createdBody(int count) {
        StringBuilder created = new StringBuilder();
        for (int i = 0; i < count; i++) {
            created.append(i == 0 ? "" : ",").append("{\"index\":").append(i)
                    .append(",\"packageId\":\"capsa_").append(i).append("\"}");
        }
        return "{\"success\":true,\"created\":[" + created + "]}";
    }

    private UploadService serviceWithFileLimit(Integer maxFilesPerRequest) {
        UploadService service = service(150);
        SystemLimits limits = new SystemLimits();
        // A limit that is not set stays 0, which the service reads as "use the fallback"
        if (maxFilesPerRequest != null) {
            limits.setMaxFilesPerRequest(maxFilesPerRequest);
        }
        service.setLimitsSupplier(() -> limits);
        return service;
    }

    @Test
    void publishedFilesPerRequest_splitsTheBatchOnFileCount() {
        server.on(CAPSAS, StubServer.json(201, createdBody(1)));

        SendResult result = send(serviceWithFileLimit(10), builderWithFiles(5), builderWithFiles(6));

        assertThat(server.requestsTo(CAPSAS)).hasSize(2);
        assertThat(result.getSuccessful()).isEqualTo(2);
    }

    @Test
    void publishedFilesPerRequest_keepsCapsasTogetherUpToTheLimit() {
        server.on(CAPSAS, StubServer.json(201, createdBody(2)));

        SendResult result = send(serviceWithFileLimit(10), builderWithFiles(5), builderWithFiles(5));

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getSuccessful()).isEqualTo(2);
    }

    @Test
    void capsaOverThePublishedFilesPerRequest_isSentInARequestByItself() {
        server.on(CAPSAS, StubServer.json(201, createdBody(1)));

        SendResult result = send(serviceWithFileLimit(2), builderWithFiles(1), builderWithFiles(3),
                builderWithFiles(1));

        assertThat(server.requestsTo(CAPSAS)).hasSize(3);
        assertThat(result.getSuccessful()).isEqualTo(3);
    }

    private UploadService serviceWithCapsaLimit(int maxBatchSize, Integer maxCapsasPerRequest) {
        UploadService service = service(maxBatchSize);
        SystemLimits limits = new SystemLimits();
        // A limit that is not set stays 0, which the service reads as "use the fallback"
        if (maxCapsasPerRequest != null) {
            limits.setMaxCapsasPerRequest(maxCapsasPerRequest);
        }
        service.setLimitsSupplier(() -> limits);
        return service;
    }

    private static CapsaBuilder[] builders(int count) {
        CapsaBuilder[] builders = new CapsaBuilder[count];
        for (int i = 0; i < count; i++) {
            builders[i] = builder();
        }
        return builders;
    }

    @Test
    void publishedCapsasPerRequest_splitsTheBatchOnCapsaCount() {
        server.on(CAPSAS, StubServer.json(201, createdBody(2)));

        send(serviceWithCapsaLimit(100, 2), builders(5));

        assertThat(server.requestsTo(CAPSAS)).hasSize(3);
    }

    @Test
    void publishedCapsasPerRequest_keepsTheClientBatchSizeWhenItIsSmaller() {
        server.on(CAPSAS, StubServer.json(201, createdBody(2)));

        send(serviceWithCapsaLimit(2, 100), builders(5));

        assertThat(server.requestsTo(CAPSAS)).hasSize(3);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void nonPositiveCapsasPerRequest_fallsBackTo500(int value) {
        server.on(CAPSAS, StubServer.json(201, createdBody(3)));

        send(serviceWithCapsaLimit(500, value), builders(3));

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
    }

    @Test
    void aRequestRefusedForItsCapsaCount_readsTheLimitsAgainToo() {
        server.on(CAPSAS,
                StubServer.json(400, "{\"error\":{\"code\":\"TOO_MANY_CAPSAS\","
                        + "\"message\":\"Request declares more than the maximum of 1 capsas\"}}"),
                StubServer.json(201, createdBody(1)));
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        UploadService service = service(150);
        service.setLimitsSupplier(SystemLimits::new);
        service.setLimitsRefresher(() -> {
            reads.incrementAndGet();
            SystemLimits lower = new SystemLimits();
            lower.setMaxCapsasPerRequest(1);
            return lower;
        });

        SendResult result = send(service, builder(), builder());

        assertThat(reads.get()).isEqualTo(1);
        assertThat(server.requestsTo(CAPSAS)).hasSize(3);
        assertThat(result.getSuccessful()).isEqualTo(2);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void nonPositiveFilesPerRequest_fallsBackTo500(int value) {
        server.on(CAPSAS, StubServer.json(201, createdBody(1)));

        send(serviceWithFileLimit(value), builderWithFiles(300), builderWithFiles(300));

        assertThat(server.requestsTo(CAPSAS)).hasSize(2);
    }

    @Test
    void absentFilesPerRequest_fallsBackTo500() {
        server.on(CAPSAS, StubServer.json(201, createdBody(2)));

        send(serviceWithFileLimit(null), builderWithFiles(250), builderWithFiles(250));

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
    }

    @Test
    void limitsAreReadOncePerSend() {
        server.on(CAPSAS, StubServer.json(201, createdBody(1)));
        UploadService service = service(150);
        SystemLimits limits = new SystemLimits();
        limits.setMaxFilesPerRequest(1);
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        service.setLimitsSupplier(() -> {
            reads.incrementAndGet();
            return limits;
        });

        send(service, builder(), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(3);
        assertThat(reads).hasValue(1);
    }

    @Test
    void connectionDropped_isNetworkError() {
        server.on(CAPSAS, StubServer.dropConnection());

        SendResult result = send(service(150), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getCode()).isEqualTo("NETWORK_ERROR");
            assertThat(e.getPackageId()).startsWith("capsa_");
        });
    }

    @Test
    void unparseableCreatedBody_isInvalidResponseForEveryCapsa() {
        server.on(CAPSAS, StubServer.text(201, "created!"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getCreated()).isEmpty();
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(e.getPackageId()).startsWith("capsa_");
        });
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        // The lists themselves
        "\"created\":{}|created",
        // The index comes first in an item, and only an integer of zero or more is one
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"},{\"packageId\":\"capsa_b\"}]|created.1.index",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"},{\"index\":null,\"packageId\":\"b\"}]|created.1.index",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"},{\"index\":1.5,\"packageId\":\"b\"}]|created.1.index",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"},{\"index\":\"1\",\"packageId\":\"b\"}]|created.1.index",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"index\":-1,\"code\":\"X\",\"message\":\"m\"}]|errors.0.index",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"code\":\"X\",\"message\":\"m\"}]|errors.0.index",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],\"errors\":\"none\"|errors",
        // An item that is not an object
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"},null]|created.1",
        "\"created\":[\"capsa_a\"]|created.0",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],\"errors\":[[1]]|errors.0",
        // Created members
        "\"created\":[{\"index\":0},{\"index\":1,\"packageId\":\"capsa_b\"}]|created.0.packageId",
        "\"created\":[{\"index\":0,\"packageId\":\"\"},{\"index\":1,\"packageId\":\"capsa_b\"}]|created.0.packageId",
        "\"created\":[{\"index\":0,\"packageId\":7},{\"index\":1,\"packageId\":\"capsa_b\"}]|created.0.packageId",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\",\"createdAt\":5},"
                + "{\"index\":1,\"packageId\":\"capsa_b\"}]|created.0.createdAt",
        // Errors members
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"index\":1,\"message\":\"m\"}]|errors.0.code",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"index\":1,\"code\":\"\",\"message\":\"m\"}]|errors.0.code",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"index\":1,\"code\":409,\"message\":\"m\"}]|errors.0.code",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"index\":1,\"code\":\"X\"}]|errors.0.message",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"index\":1,\"code\":\"X\",\"message\":false}]|errors.0.message",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],"
                + "\"errors\":[{\"index\":1,\"packageId\":3,\"code\":\"X\",\"message\":\"m\"}]|errors.0.packageId",
        // The first fault in order wins: created items before errors, and members in the order of the table
        "\"created\":[{\"index\":0,\"packageId\":\"\",\"createdAt\":1}],"
                + "\"errors\":[{\"index\":1}]|created.0.packageId",
        "\"errors\":[{\"index\":0,\"code\":\"X\",\"message\":\"m\"},{\"index\":1,\"code\":1}]|errors.1.code",
    })
    void malformedResultMember_failsEveryCapsaOfTheRequestNamingTheMember(String items, String path) {
        server.on(CAPSAS, StubServer.json(207, "{\"success\":true," + items + "}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getSuccessful()).isZero();
        assertThat(result.getCreated()).isEmpty();
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(e.getError()).isEqualTo("Send response has a malformed member: " + path);
            assertThat(e.getPackageId()).startsWith("capsa_").isNotIn("capsa_a", "capsa_b");
        });
    }

    @Test
    void nullOptionalMembersAndLists_countAsAbsent() {
        server.on(CAPSAS, StubServer.json(207, "{\"success\":true,\"errors\":null,"
                + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\",\"createdAt\":null},"
                + "{\"index\":1.0,\"packageId\":\"capsa_b\"}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getErrors()).isNull();
        assertThat(result.getCreated()).extracting(CreatedCapsa::getPackageId).containsExactly("capsa_a", "capsa_b");
    }

    @Test
    void wellFormedResultMembers_areReportedAsSent() {
        server.on(CAPSAS, StubServer.json(207, "{\"success\":true,\"extra\":1,"
                + "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\",\"createdAt\":\"t\",\"other\":[1]}],"
                + "\"errors\":[{\"index\":1,\"packageId\":\"\",\"code\":\"X\",\"message\":\"\",\"other\":{}}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getCreated()).singleElement().satisfies(c -> {
            assertThat(c.getPackageId()).isEqualTo("capsa_a");
            assertThat(c.getCreatedAt()).isEqualTo("t");
        });
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getCode()).isEqualTo("X");
            assertThat(e.getError()).isEmpty();
            assertThat(e.getPackageId()).isEmpty();
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],\"errors\":[{\"index\":2,\"code\":\"X\"}]",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"}],\"errors\":[{\"index\":0,\"code\":\"X\"}]",
        "\"created\":[{\"index\":0,\"packageId\":\"capsa_a\"},{\"index\":5,\"packageId\":\"capsa_b\"}]"
    })
    void badIndexInResponse_failsEveryCapsaOfTheRequestAsInvalidResponse(String items) {
        server.on(CAPSAS, StubServer.json(207, "{\"success\":true," + items + "}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getSuccessful()).isZero();
        assertThat(result.getCreated()).isEmpty();
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(e.getError())
                    .isEqualTo("Send response has a missing, duplicate or out-of-range capsa index");
            assertThat(e.getPackageId()).startsWith("capsa_").isNotIn("capsa_a", "capsa_b");
        });
        assertThat(result.getErrors()).extracting(SendFailure::getIndex).containsExactly(0, 1);
    }

    @Test
    void capsaMissingFromResponse_failsAloneAsInvalidResponse() {
        server.on(CAPSAS, StubServer.json(207, "{\"success\":true,"
                + "\"created\":[{\"index\":1,\"packageId\":\"capsa_b\"}],\"errors\":[]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getCreated()).singleElement()
                .satisfies(c -> assertThat(c.getIndex()).isEqualTo(1));
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getIndex()).isZero();
            assertThat(e.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(e.getError()).isEqualTo("Send response did not report this capsa");
            assertThat(e.getPackageId()).startsWith("capsa_");
        });
    }

    @Test
    void resultsAreMappedByIndexNotPackageId() {
        server.on(CAPSAS, StubServer.json(201, "{\"success\":true,\"created\":["
                + "{\"index\":1,\"packageId\":\"capsa_first\"},{\"index\":0,\"packageId\":\"capsa_second\"}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getErrors()).isNull();
        assertThat(result.getCreated())
                .extracting(CreatedCapsa::getIndex, CreatedCapsa::getPackageId)
                .containsExactly(tuple(0, "capsa_second"), tuple(1, "capsa_first"));
    }

    /** An upload service whose send goes through the given client; party keys still come from the stub. */
    private UploadService serviceSendingThrough(HttpClient sendClient, SdkLogger logger) {
        HttpClient client = HttpClientFactory.create(null);
        RetryConfig retry = new RetryConfig(2, Duration.ZERO, Duration.ZERO);
        KeyService keys = new KeyService(client, server.baseUrl(), () -> "token", null, retry, null, concurrency);
        return new UploadService(sendClient, server.baseUrl(), () -> "token", keys, 150, retry, null, null,
                concurrency, logger);
    }

    private UploadService loggingService(List<String> messages) {
        return serviceSendingThrough(HttpClientFactory.create(null), SdkLogger.of(messages::add, true));
    }

    @Test
    void connectTimeout_isNetworkErrorNotUploadTimeout_andIsNotRetried() {
        FailingHttpClient client = new FailingHttpClient(
                () -> new HttpConnectTimeoutException("HTTP connect timed out"));

        SendResult result = send(serviceSendingThrough(client, null), builder());

        assertThat(client.sends()).isEqualTo(1);
        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getCode()).isEqualTo("NETWORK_ERROR");
            assertThat(e.getError()).isEqualTo("Network error: Unable to reach the API");
            assertThat(e.getPackageId()).startsWith("capsa_");
        });
    }

    @Test
    void idleTimeout_isStillUploadTimeout() {
        FailingHttpClient client = new FailingHttpClient(() -> new HttpTimeoutException("request timed out"));

        SendResult result = send(serviceSendingThrough(client, null), builder());

        assertThat(result.getErrors()).singleElement()
                .satisfies(e -> assertThat(e.getCode()).isEqualTo("UPLOAD_TIMEOUT"));
    }

    @Test
    void unexpectedFailure_isUploadFailedWithUrlsAndTokensTakenOut() {
        FailingHttpClient client = new FailingHttpClient(() -> new IllegalStateException(
                "could not send https://acct.blob.core.windows.net/c/b?sig=SECRET to "
                        + "http://127.0.0.1:9/api/capsas with bearer abc.def.ghi, then BEARER\txyz"));

        SendResult result = send(serviceSendingThrough(client, null), builder());

        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getCode()).isEqualTo("UPLOAD_FAILED");
            assertThat(e.getError()).isEqualTo(
                    "could not send [url] to [url] with Bearer [redacted] then Bearer [redacted]");
        });
    }

    @Test
    void unexpectedFailure_isReportedAsTheSharedVectorsSay() throws Exception {
        JsonNode group = ParityVectors.load().get("unexpectedFailure");
        assertThat(group.get("cases")).isNotEmpty();
        for (JsonNode vector : group.get("cases")) {
            FailingHttpClient client = new FailingHttpClient(
                    () -> new IllegalStateException(vector.get("text").asText()));

            SendResult result = send(serviceSendingThrough(client, null), builder());

            assertThat(result.getErrors()).singleElement().satisfies(e -> {
                assertThat(e.getCode()).isEqualTo(group.get("code").asText());
                assertThat(e.getError()).isEqualTo(vector.get("message").asText());
                assertThat(e.getDetails()).isNull();
            });
        }
    }

    @Test
    void withoutSecrets_replacesUrlsThenBearerTokens() {
        assertThat(UploadService.withoutSecrets(null)).isNull();
        assertThat(UploadService.withoutSecrets("plain text")).isEqualTo("plain text");
        assertThat(UploadService.withoutSecrets("see s3+x.y-z://host/p?q=1 now")).isEqualTo("see [url] now");
        assertThat(UploadService.withoutSecrets("Bearer  token1 and bearer token2"))
                .isEqualTo("Bearer [redacted] and Bearer [redacted]");
    }

    @Test
    void redirectAnswer_isNotFollowedAndGivesTheHttpStatusForEveryCapsa() {
        server.on(CAPSAS, StubServer.redirect(server.baseUrl() + "/elsewhere"));
        server.on("/elsewhere", StubServer.json(201, createdBody(2)));

        SendResult result = send(service(150), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(server.requestsTo("/elsewhere")).isEmpty();
        assertThat(result.getErrors()).hasSize(2)
                .allSatisfy(e -> assertThat(e.getCode()).isEqualTo("HTTP_302"));
    }

    @Test
    void answerPastTheBodyLimit_failsEveryCapsaWithInvalidResponse() {
        server.on(CAPSAS, StubServer.json(201, createdBody(2) + " ".repeat(4194304)));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getCreated()).isEmpty();
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(e.getError()).isEqualTo("The server's response is larger than 4194304 bytes.");
            assertThat(e.getPackageId()).startsWith("capsa_");
        });
    }

    @Test
    void errorAnswerPastTheBodyLimit_failsEveryCapsaWithInvalidResponse() {
        server.on(CAPSAS, StubServer.text(502, "x".repeat(4194305)));

        SendResult result = send(service(150), builder());

        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(e.getError()).isEqualTo("The server's response is larger than 4194304 bytes.");
        });
    }

    @Test
    void answerOfExactlyTheBodyLimit_isRead() {
        String body = createdBody(1);
        server.on(CAPSAS, StubServer.json(201, body + " ".repeat(4194304 - body.length())));

        SendResult result = send(service(150), builder());

        assertThat(result.getSuccessful()).isEqualTo(1);
    }

    @Test
    void answerWithTrailingData_isInvalidResponseForEveryCapsa() {
        server.on(CAPSAS, StubServer.json(201, createdBody(2) + " garbage"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getCreated()).isEmpty();
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(e.getError()).isEqualTo(UploadService.INVALID_SEND_RESPONSE_MESSAGE);
        });
    }

    @Test
    void nullBuilder_isMissingArgumentBeforeAnythingIsSent() {
        CapsaraException ex = (CapsaraException) catchThrowable(
                () -> send(service(150), builder(), null)).getCause();

        assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getMessage()).isEqualTo("Missing required argument: builders");
        assertThat(ex.getDetails()).isEqualTo(Map.of("reason", "MISSING_ARGUMENT", "argument", "builders"));
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void wholeRequestIdConflict_isHandledLikeAnyWholeRequestFailure() {
        server.on(CAPSAS, StubServer.json(409, "{\"error\":{\"code\":\"ENVELOPE_ALREADY_EXISTS\","
                + "\"message\":\"A capsa with this id already exists\"}}"));
        List<String> messages = new CopyOnWriteArrayList<>();

        SendResult result = send(loggingService(messages), builder(), builder());

        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("ENVELOPE_ALREADY_EXISTS");
            assertThat(e.getError()).isEqualTo("A capsa with this id already exists");
        });
        assertThat(messages).contains("[Capsara SDK] Batch 1/1 failed: A capsa with this id already exists");
    }

    private static String partyKeysBody(String... recipients) {
        ObjectNode root = JsonMapper.getInstance().createObjectNode();
        ArrayNode parties = root.putArray("parties");
        addParty(parties, CREATOR, SharedKeyFixture.getPrimaryKeyBundle());
        for (String recipient : recipients) {
            addParty(parties, recipient, SharedKeyFixture.getSecondaryKeyBundle());
        }
        return root.toString();
    }

    private static String sentPackageId(StubServer.Recorded request) throws Exception {
        return capsaPart(request.body, 0).get("packageId").asText();
    }

    @Test
    void wholeRequestFailureAfterARebuild_failsOnlyTheRebuiltCapsasUnderTheirNewIds() throws Exception {
        String leaving = "party_recipient_leaving";
        server.set(KEYS, StubServer.json(200, partyKeysBody(RECIPIENT, leaving)),
                StubServer.json(200, partyKeysBody(RECIPIENT)));
        server.on(CAPSAS,
                StubServer.json(409, "{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\",\"message\":\"stale\"}}"),
                StubServer.json(400, "{\"error\":{\"code\":\"TOO_MANY_FILES\",\"message\":\"Too many\"}}"));
        List<String> messages = new CopyOnWriteArrayList<>();

        SendResult result = send(loggingService(messages), builder(), builder(leaving));

        List<StubServer.Recorded> posts = server.requestsTo(CAPSAS);
        assertThat(posts).hasSize(2);
        String firstId = sentPackageId(posts.get(0));
        String rebuiltId = sentPackageId(posts.get(1));
        assertThat(rebuiltId).isNotEqualTo(firstId);
        assertThat(result.getSuccessful()).isZero();
        assertThat(result.getFailed()).isEqualTo(2);
        assertThat(result.getErrors()).extracting(SendFailure::getIndex, SendFailure::getCode,
                SendFailure::getPackageId).containsExactly(
                        tuple(0, "TOO_MANY_FILES", rebuiltId),
                        tuple(1, "RECIPIENT_KEY_NOT_FOUND", null));
        assertThat(messages).contains("[Capsara SDK] Batch 1/1 failed: Too many");
    }

    @Test
    void aWaitLongerThanTheMaximumDelay_failsEveryCapsaAtOnceWithTheWaitInItsDetails() {
        server.on(CAPSAS, StubServer.json(429, "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Slow down\","
                + "\"retryAfter\":60,\"requestId\":\"req_1\"}}", Map.of("Retry-After", "60")),
                StubServer.json(201, createdBody(2)));

        SendResult result = send(service(150), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getErrors()).hasSize(2).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("RATE_LIMIT_EXCEEDED");
            assertThat(e.getError()).isEqualTo("Slow down");
            assertThat(e.getDetails()).isEqualTo(Map.of("retryAfter", 60L));
            assertThat(e.getRetryAfter()).isEqualTo(60L);
            assertThat(e.getRequestId()).isEqualTo("req_1");
        });
    }

    @Test
    void theWaitOfAFailure_isTheHeadersAheadOfTheBodys_inBothPlacesItIsGiven() {
        server.on(CAPSAS, StubServer.json(429, "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Slow\","
                + "\"retryAfter\":60}}", Map.of("Retry-After", "0.4")));

        SendResult result = send(service(150), builder());

        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getRetryAfter()).isEqualTo(1L);
            assertThat(e.getDetails()).isEqualTo(Map.of("retryAfter", 1L));
        });
    }

    @Test
    void aWholeRequestFailure_keepsTheServersDetailsAndRequestId() {
        server.on(CAPSAS, StubServer.json(413, "{\"error\":{\"code\":\"FIELD_TOO_LARGE\",\"message\":\"Too large\","
                + "\"details\":{\"reason\":\"CAPSA_JSON_TOO_LARGE\"},\"requestId\":\"req_2\"}}"));

        SendResult result = send(service(150), builder());

        assertThat(result.getErrors()).singleElement().satisfies(e -> {
            assertThat(e.getDetails()).isEqualTo(Map.of("reason", "CAPSA_JSON_TOO_LARGE"));
            assertThat(e.getRetryAfter()).isNull();
            assertThat(e.getRequestId()).isEqualTo("req_2");
        });
    }

    @Test
    void aPerCapsaItem_carriesItsDetailsRetryAfterAndRequestIdOnlyWhenItHasThem() {
        server.on(CAPSAS, StubServer.json(422, "{\"success\":false,\"created\":[],\"errors\":["
                + "{\"index\":0,\"code\":\"X\",\"message\":\"m\",\"details\":{\"field\":\"a\"},\"retryAfter\":3,"
                + "\"requestId\":\"req_3\"},{\"index\":1,\"code\":\"Y\",\"message\":\"n\"}]}"));

        SendResult result = send(service(150), builder(), builder());

        assertThat(result.getErrors()).hasSize(2);
        SendFailure first = result.getErrors().get(0);
        assertThat(first.getDetails()).isEqualTo(Map.of("field", "a"));
        assertThat(first.getRetryAfter()).isEqualTo(3L);
        assertThat(first.getRequestId()).isEqualTo("req_3");
        SendFailure second = result.getErrors().get(1);
        assertThat(second.getDetails()).isNull();
        assertThat(second.getRetryAfter()).isNull();
        assertThat(second.getRequestId()).isNull();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "426|{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\",\"message\":\"Upgrade\"}}|SDK_UPGRADE_REQUIRED",
        "400|{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\",\"message\":\"Upgrade\"}}|SDK_UPGRADE_REQUIRED",
        "403|{\"error\":{\"code\":\"ACCOUNT_INACTIVE\",\"message\":\"Inactive\"}}|ACCOUNT_INACTIVE",
        "401|{\"error\":{\"code\":\"AUTHENTICATION_FAILED\",\"message\":\"Expired\"}}|AUTHENTICATION_FAILED",
    })
    void aRefusalThatWouldRepeat_endsTheSendWithNothingMoreSent(int status, String body, String code) {
        server.on(CAPSAS, StubServer.json(status, body), StubServer.json(201, createdBody(1)));

        SendResult result = send(service(1), builder(), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        // The later batches do not even fetch keys
        assertThat(server.requestsTo(KEYS)).hasSize(1);
        assertThat(result.getSuccessful()).isZero();
        assertThat(result.getErrors()).hasSize(3).allSatisfy(e -> assertThat(e.getCode()).isEqualTo(code));
        assertThat(result.getErrors()).extracting(SendFailure::getError).containsOnly(
                result.getErrors().get(0).getError());
    }

    @Test
    void aRefusalThatWouldRepeat_failsTheOtherRequestsOfTheSameBatchToo() {
        server.on(CAPSAS, StubServer.json(426, ""), StubServer.json(201, createdBody(1)));
        UploadService service = service(150);
        SystemLimits limits = new SystemLimits();
        limits.setMaxRequestSize(1L);
        service.setLimitsSupplier(() -> limits);

        SendResult result = send(service, builder(), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(1);
        assertThat(result.getErrors()).hasSize(3).allSatisfy(e -> {
            assertThat(e.getCode()).isEqualTo("SDK_UPGRADE_REQUIRED");
            assertThat(e.getPackageId()).startsWith("capsa_");
        });
    }

    @Test
    void anOrdinaryRefusal_doesNotStopTheLaterBatches() {
        server.on(CAPSAS, StubServer.json(400, "{\"error\":{\"code\":\"TOO_MANY_FILES\",\"message\":\"x\"}}"),
                StubServer.json(201, createdBody(1)));

        SendResult result = send(service(1), builder(), builder());

        assertThat(server.requestsTo(CAPSAS)).hasSize(2);
        assertThat(result.getSuccessful()).isEqualTo(1);
    }

    @Test
    void aRebuiltGroupThatGrewPastTheLimit_isPlannedAgainAndSplit() throws Exception {
        // How large one capsa's JSON part is, from a send with room to spare
        server.on(CAPSAS, StubServer.json(201, createdBody(1)));
        send(service(150), builder());
        long capsaJson = capsaPart(server.requestsTo(CAPSAS).get(0).body, 0).toString()
                .getBytes(java.nio.charset.StandardCharsets.UTF_8).length;

        // Room for two such capsas, but not once each carries a delegate's keychain entry too
        StubServer fresh = new StubServer();
        try {
            fresh.on(KEYS, StubServer.json(200, partyKeysBody(RECIPIENT)),
                    StubServer.json(200, partyKeysWithDelegate()));
            fresh.on(CAPSAS,
                    StubServer.json(409, "{\"error\":{\"code\":\"KEYCHAIN_DELEGATES_MISMATCH\",\"message\":\"m\"}}"),
                    StubServer.json(201, createdBody(1)));
            HttpClient client = HttpClientFactory.create(null);
            RetryConfig retry = new RetryConfig(2, Duration.ZERO, Duration.ZERO);
            KeyService keys = new KeyService(client, fresh.baseUrl(), () -> "token", null, retry, null, concurrency);
            UploadService service = new UploadService(client, fresh.baseUrl(), () -> "token", keys, 150, retry,
                    null, null, concurrency);
            SystemLimits limits = new SystemLimits();
            limits.setMaxRequestFieldBytes(2 * capsaJson + com.capsara.sdk.internal.upload.MultipartBuilder
                    .metadataBytes(2, CREATOR) + 500);
            service.setLimitsSupplier(() -> limits);

            SendResult result = service.sendCapsasAsync(new CapsaBuilder[] {builder(), builder()}, CREATOR).join();

            List<StubServer.Recorded> posts = fresh.requestsTo(CAPSAS);
            assertThat(posts).hasSize(3);
            assertThat(posts.get(0).body).contains("name=\"capsa_1\"");
            assertThat(posts.get(1).body).doesNotContain("name=\"capsa_1\"");
            assertThat(posts.get(2).body).doesNotContain("name=\"capsa_1\"");
            assertThat(result.getSuccessful()).isEqualTo(2);
        } finally {
            fresh.close();
        }
    }

    private static String partyKeysWithDelegate() {
        ObjectNode root = JsonMapper.getInstance().createObjectNode();
        ArrayNode parties = root.putArray("parties");
        addParty(parties, CREATOR, SharedKeyFixture.getPrimaryKeyBundle());
        addParty(parties, RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle());
        ObjectNode delegate = parties.addObject();
        delegate.put("id", "party_delegate_upload");
        delegate.set("publicKeyBundle", JsonMapper.getInstance().valueToTree(
                SharedKeyFixture.getPrimaryKeyBundle().getPublicKeyBundle()));
        delegate.put("fingerprint", SharedKeyFixture.getPrimaryKeyBundle().getPublicKeyFingerprint());
        delegate.put("kind", "system");
        delegate.putArray("isDelegate").add(RECIPIENT);
        return root.toString();
    }

    @Test
    void uploadRequest_usesTheUploadTimeoutNotTheApiTimeout() {
        HttpTimeoutConfig defaults = HttpTimeoutConfig.defaults();

        assertThat(defaults.getUploadTimeout()).isEqualTo(Duration.ofMinutes(15));
        assertThat(defaults.getUploadTimeout()).isGreaterThan(defaults.getApiTimeout());
    }
}
