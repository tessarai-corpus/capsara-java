package com.capsara.sdk.internal;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.internal.services.DownloadService;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.pq1.Pq1VectorSupport;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** One User-Agent format and X-SDK-Version on every API request, pinned to the shared parity vectors. */
class UserAgentEveryRequestTest {

    private static final String CREATOR = "party_creator_ua";
    private static final String RECIPIENT = "party_recipient_ua";
    private static final String CAPSA = "/api/capsas/capsa_1111111111111111111111";

    private StubServer server;
    private JsonNode vectors;
    private Pattern pattern;

    @BeforeEach
    void start() throws Exception {
        vectors = ParityVectors.load().get("userAgent");
        pattern = Pattern.compile(vectors.get("pattern").asText());
        server = new StubServer();
        server.on("/api/auth/login", StubServer.json(200, "{\"party\":{\"id\":\"" + CREATOR + "\",\"email\":\"c@example.com\","
                + "\"name\":\"Creator\",\"kind\":\"carrier\"},\"accessToken\":\"access-token\","
                + "\"refreshToken\":\"refresh-token\",\"expiresIn\":900}"));
        server.on(CAPSA, StubServer.json(200, capsaBody()));
        server.on("/api/capsas", StubServer.json(200, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}"),
                StubServer.json(201, "{\"batchId\":\"batch_1\",\"successful\":1,\"failed\":0,"
                        + "\"created\":[{\"packageId\":\"capsa_x\",\"index\":0,\"createdAt\":\"2026-01-01T00:00:00Z\"}]}"));
        server.on(CAPSA + "/audit", StubServer.json(200, "{\"auditEntries\":[],\"pagination\":{\"page\":1}}"));
        server.on("/api/limits", StubServer.json(200, "{}"));
        server.on("/api/account/key", StubServer.json(200, "{\"publicKeyBundle\":null}"));
        server.on("/api/party/keys", StubServer.json(200, partyKeysBody()));
        server.on(CAPSA + "/files/file_1.enc/download", StubServer.json(200,
                "{\"downloadUrl\":\"https://blob.example.com/f?sig=x\",\"expiresAt\":\"2030-01-01T00:00:00Z\"}"));
        server.on("/api/auth/logout", StubServer.json(200, "{}"));
    }

    @AfterEach
    void stop() {
        server.close();
    }

    /** A complete capsa response (the first response of the shared capsa vector) under this test's capsa ID. */
    private static String capsaBody() {
        Object capsa = Pq1VectorSupport.obj(Pq1VectorSupport.list(
                Pq1VectorSupport.obj(Pq1VectorSupport.vectors("capsa.json", "capsa").get(0)).get("responses")).get(0))
                .get("capsa");
        ObjectNode body = (ObjectNode) StrictJson.toJsonNode(capsa);
        body.put("id", "capsa_1111111111111111111111");
        return body.toString();
    }

    private static String partyKeysBody() {
        return new String(TestHelpers.partyKeysBody(
                TestHelpers.createMockPartyKey(CREATOR, SharedKeyFixture.getPrimaryKeyBundle()),
                TestHelpers.createMockPartyKey(RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle())),
                StandardCharsets.UTF_8);
    }

    private static CapsaraClientOptions options(String userAgent) {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        options.setUserAgent(userAgent);
        return options;
    }

    /**
     * Every request kind the SDK makes to the Capsara API; blob storage is not an API request.
     * The caller's {@code close()} adds the logout, which is listed here too.
     */
    private List<String> driveEveryRequest(CapsaraClient client, String userAgent) {
        client.loginAsync(new AuthCredentials(CREATOR, "pw")).join();
        client.getCapsaRawAsync("capsa_1111111111111111111111").join();
        client.listCapsasAsync(null).join();
        client.getAuditEntriesAsync("capsa_1111111111111111111111", null).join();
        client.getLimitsAsync().join();
        client.getCurrentPublicKeyAsync().join();

        client.setPrivateKey(SharedKeyFixture.getPrimaryKeyBundle().getPrivateKeyBundle());
        CapsaBuilder builder = client.createCapsaBuilderAsync().join();
        builder.withExpiration(OffsetDateTime.now().plusDays(7));
        builder.addRecipient(RECIPIENT).addTextFile("a.txt", "hello").withSubject("s");
        client.sendCapsasAsync(new CapsaBuilder[]{builder}).join();

        ConcurrencyConfig concurrency = new ConcurrencyConfig();
        try {
            DownloadService downloads = new DownloadService(HttpClientFactory.create(null),
                    HttpClientFactory.create(null), server.baseUrl(), () -> "access-token", null, null,
                    SdkVersion.buildUserAgent(userAgent), concurrency);
            downloads.getFileDownloadUrlAsync("capsa_1111111111111111111111", "file_1.enc", 60).join();
        } finally {
            concurrency.shutdown();
        }

        List<String> expected = new ArrayList<>();
        expected.add("POST /api/auth/login");
        expected.add("GET " + CAPSA);
        expected.add("GET /api/capsas");
        expected.add("GET " + CAPSA + "/audit");
        expected.add("GET /api/limits");
        expected.add("GET /api/account/key");
        expected.add("POST /api/party/keys");
        expected.add("POST /api/capsas");
        expected.add("GET " + CAPSA + "/files/file_1.enc/download");
        expected.add("POST /api/auth/logout");
        return expected;
    }

    @Test
    void defaultUserAgent_matchesTheSharedPattern() {
        String ua = SdkVersion.buildUserAgent(null);

        assertThat(ua).isEqualTo(SdkVersion.DEFAULT_USER_AGENT);
        assertThat(ua).matches(pattern);
        assertThat(ua).startsWith("Capsara-SDK-java/" + SdkVersion.VERSION + " (Java ");
        assertThat(ua).containsPattern("; (Windows|Linux|macOS|unknown)\\)$");
    }

    @Test
    void preReleaseVersion_isReportedAndMatchesTheSharedPattern() {
        assertThat(SdkVersion.VERSION).isEqualTo("3.2.0");
        assertThat(SdkVersion.buildUserAgent(null)).startsWith("Capsara-SDK-java/3.2.0 (Java ").matches(pattern);
    }

    @Test
    void customSuffix_isAppendedAfterOneSpace() {
        String suffix = vectors.get("customSuffix").asText();

        String ua = SdkVersion.buildUserAgent(suffix);

        assertThat(ua).isEqualTo(SdkVersion.DEFAULT_USER_AGENT + " " + suffix);
        assertThat(ua).matches(pattern);
    }

    @Test
    void unsendableSuffix_isRefusedAtConstruction() {
        String message = vectors.get("rejectedMessage").asText();
        assertThat(message).isEqualTo(SdkVersion.INVALID_USER_AGENT_MESSAGE);
        for (JsonNode rejected : vectors.get("rejectedSuffixes")) {
            String suffix = rejected.asText();

            Throwable thrown = catchThrowable(() -> new CapsaraClient("http://127.0.0.1:1", options(suffix)).close());

            assertThat(thrown).as(suffix).isInstanceOf(CapsaraException.class);
            assertThat(((CapsaraException) thrown).getCode()).as(suffix).isEqualTo("VALIDATION_ERROR");
            assertThat(((CapsaraException) thrown).getStatusCode()).as(suffix).isZero();
            assertThat(thrown.getMessage()).as(suffix).isEqualTo(message);
        }
    }

    @Test
    void printableAsciiSuffix_isAcceptedAtConstruction() {
        for (JsonNode accepted : vectors.get("acceptedSuffixes")) {
            String suffix = accepted.asText();

            try (CapsaraClient client = new CapsaraClient("http://127.0.0.1:1", options(suffix))) {
                assertThat(client).as(suffix).isNotNull();
            }
            assertThat(SdkVersion.buildUserAgent(suffix)).as(suffix).matches(pattern);
        }
    }

    @Test
    void everyApiRequest_carriesTheVersionHeaderAndTheDefaultUserAgent() {
        List<String> expected;
        try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options(null))) {
            expected = driveEveryRequest(client, null);
        }

        List<StubServer.Recorded> requests = server.requests();
        assertThat(requests).extracting(r -> r.method + " " + r.path).containsExactlyInAnyOrderElementsOf(expected);
        for (StubServer.Recorded request : requests) {
            String where = request.method + " " + request.path;
            assertThat(request.header("X-SDK-Version")).as(where).isEqualTo(SdkVersion.VERSION);
            assertThat(request.header("User-Agent")).as(where).matches(pattern);
            assertThat(request.header("User-Agent")).as(where).isEqualTo(SdkVersion.DEFAULT_USER_AGENT);
        }
    }

    @Test
    void blobRequest_carriesTheSdksUserAgentAndNoOtherSdkHeader() {
        String suffix = vectors.get("customSuffix").asText();
        server.on("/api/capsas/capsa_2222222222222222222222/files/file_1.enc/download", StubServer.json(200,
                "{\"downloadUrl\":\"" + server.baseUrl() + "/blob/f.enc?sig=x\",\"expiresAt\":\"2030-01-01T00:00:00Z\"}"));
        server.on("/blob/f.enc", StubServer.bytes(200, new byte[]{1, 2, 3, 4}));
        ConcurrencyConfig concurrency = new ConcurrencyConfig();
        try {
            DownloadService downloads = new DownloadService(HttpClientFactory.create(null),
                    HttpClientFactory.createForBlob(null), server.baseUrl(), () -> "access-token", null, null,
                    SdkVersion.buildUserAgent(suffix), concurrency);

            downloads.downloadEncryptedFileAsync("capsa_2222222222222222222222", "file_1.enc").join();
        } finally {
            concurrency.shutdown();
        }

        StubServer.Recorded blob = server.requests().stream()
                .filter(r -> r.path.startsWith("/blob/")).findFirst().orElseThrow();
        assertThat(blob.header("User-Agent")).isEqualTo(SdkVersion.DEFAULT_USER_AGENT + " " + suffix);
        assertThat(blob.header("X-SDK-Version")).isNull();
        assertThat(blob.header("Authorization")).isNull();
    }

    @Test
    void everyApiRequest_carriesTheCustomSuffix() {
        String suffix = vectors.get("customSuffix").asText();
        List<String> expected;
        try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options(suffix))) {
            expected = driveEveryRequest(client, suffix);
        }

        List<StubServer.Recorded> requests = server.requests();
        assertThat(requests).hasSize(expected.size());
        for (StubServer.Recorded request : requests) {
            String where = request.method + " " + request.path;
            assertThat(request.header("X-SDK-Version")).as(where).isEqualTo(SdkVersion.VERSION);
            assertThat(request.header("User-Agent")).as(where).isEqualTo(SdkVersion.DEFAULT_USER_AGENT + " " + suffix);
            assertThat(request.header("User-Agent")).as(where).matches(pattern);
        }
    }
}
