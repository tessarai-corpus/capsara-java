package com.capsara.sdk.internal.http;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraAccountException;
import com.capsara.sdk.exceptions.CapsaraAuditException;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.services.AccountService;
import com.capsara.sdk.internal.services.AuditService;
import com.capsara.sdk.internal.services.DownloadService;
import com.capsara.sdk.internal.services.KeyService;
import com.capsara.sdk.internal.services.UploadService;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.SendResult;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * The only place in the suite where real time is allowed: a server that never answers, so the client's own
 * socket timeout is what ends the request. Every other test fakes its clock or records its waits instead of
 * waiting. Here the tests assert outcomes only (the exception, the code, how many requests the server
 * received), never how long anything took, and each carries a hang guard so a broken timeout fails fast
 * instead of blocking the build.
 */
@Timeout(60)
class RealSocketTimeoutTest {

    private static final String CAPSA_ID = "capsa_cccccccccccccccccccccc";
    private static final String FILE_ID = "file_f.enc";
    private static final String AUDIT_PATH = "/api/capsas/" + CAPSA_ID + "/audit";
    private static final String DOWNLOAD_PATH = "/api/capsas/" + CAPSA_ID + "/files/" + FILE_ID + "/download";
    private static final String CREATOR = "party_creator_timeout";
    private static final String RECIPIENT = "party_recipient_timeout";
    // Long enough that a warm local request always arrives first, short enough to keep the class quick
    private static final Duration SHORT = Duration.ofMillis(500);
    private static final RetryConfig NO_RETRY = new RetryConfig(0, Duration.ZERO, Duration.ZERO);
    private static final RetryConfig RETRY_WITHOUT_WAIT = new RetryConfig(3, Duration.ZERO, Duration.ZERO);

    private StubServer server;
    private ConcurrencyConfig concurrency;
    private HttpClient client;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        concurrency = new ConcurrencyConfig();
        client = HttpClientFactory.create(null);
        // One answered request first, so the connection is open when the timed request goes out
        server.on("/warm", StubServer.json(200, "{}"));
        client.send(HttpRequest.newBuilder(URI.create(server.baseUrl() + "/warm")).GET().build(),
                HttpResponse.BodyHandlers.discarding());
    }

    @AfterEach
    void stop() {
        server.close();
        concurrency.shutdown();
    }

    private HttpRequest get() {
        return HttpRequest.newBuilder(URI.create(server.baseUrl() + "/r")).timeout(SHORT).GET().build();
    }

    private HttpRequest post() {
        return HttpRequest.newBuilder(URI.create(server.baseUrl() + "/r")).timeout(SHORT)
                .POST(HttpRequest.BodyPublishers.ofString("{}")).build();
    }

    private static HttpTimeoutConfig shortTimeout() {
        return new HttpTimeoutConfig(Duration.ofSeconds(5), SHORT, SHORT);
    }

    private static CapsaraException failure(CompletableFuture<?> future) {
        Throwable thrown = catchThrowable(future::join);
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isInstanceOf(CapsaraException.class);
        return (CapsaraException) thrown.getCause();
    }

    private static void assertNetworkError(CapsaraException ex, Class<? extends CapsaraException> type) {
        assertThat(ex).isInstanceOf(type);
        assertThat(ex.getCode()).isEqualTo("NETWORK_ERROR");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getDetails()).isInstanceOf(Map.class);
        assertThat(((Map<?, ?>) ex.getDetails()).get("originalError")).isInstanceOf(String.class);
    }

    @Test
    void doesNotRetryTimeoutOnPost() {
        server.on("/r", StubServer.hang());

        Throwable thrown = catchThrowable(() -> HttpRetry.send(client, post(),
                HttpResponse.BodyHandlers.ofString(), RETRY_WITHOUT_WAIT, null).join());

        assertThat(HttpRetry.unwrap(thrown)).isInstanceOf(HttpTimeoutException.class);
        assertThat(server.awaitRequestsTo("/r", 1)).isTrue();
        assertThat(server.requestsTo("/r")).hasSize(1);
    }

    @Test
    void retriesTimeoutOnGet() {
        server.on("/r", StubServer.hang(), StubServer.json(200, "{}"));

        HttpResponse<String> response = HttpRetry.send(client, get(), HttpResponse.BodyHandlers.ofString(),
                RETRY_WITHOUT_WAIT, null).join();

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(server.awaitRequestsTo("/r", 2)).isTrue();
        assertThat(server.requestsTo("/r")).hasSize(2);
    }

    @Test
    void logsATimeoutAsTimeout() {
        server.on("/r", StubServer.hang(), StubServer.json(200, "{}"));
        List<String> messages = new CopyOnWriteArrayList<>();

        HttpRetry.send(client, get(), HttpResponse.BodyHandlers.ofString(), RETRY_WITHOUT_WAIT, null,
                SdkLogger.of(messages::add, true)).join();

        assertThat(messages).singleElement().asString()
                .matches("^\\[Capsara SDK\\] Retry 1/3 for timeout - waiting \\d+ms$");
    }

    @Test
    void timeout_onAuditAndAccountCalls_isNetworkErrorOnThatType() {
        server.on(AUDIT_PATH, StubServer.hang());
        server.on("/api/account/key", StubServer.hang());
        AuditService audit = new AuditService(client, server.baseUrl(), () -> "t", shortTimeout(), NO_RETRY,
                null, concurrency);
        AccountService account = new AccountService(client, server.baseUrl(), () -> "t", shortTimeout(),
                NO_RETRY, null, concurrency);

        assertNetworkError(failure(audit.getAuditEntriesAsync(CAPSA_ID, null)), CapsaraAuditException.class);
        assertNetworkError(failure(account.addPublicKeyAsync(
                SharedKeyFixture.getPrimaryKeyBundle().getPublicKeyBundle(), "f", null)),
                CapsaraAccountException.class);
    }

    private DownloadService downloadService() {
        HttpTimeoutConfig timeout = shortTimeout();
        return new DownloadService(client, HttpClientFactory.createForBlob(timeout), server.baseUrl(),
                () -> "t", timeout, NO_RETRY, null, concurrency);
    }

    @Test
    void download_blobTimeout_isDownloadFailed() {
        server.on(DOWNLOAD_PATH, StubServer.json(200,
                "{\"downloadUrl\":\"" + server.baseUrl() + "/blob/f\",\"expiresAt\":\"x\"}"));
        server.on("/blob/f", StubServer.hang());

        CapsaraException ex = failure(downloadService().downloadEncryptedFileAsync(CAPSA_ID, FILE_ID));

        assertThat(ex.getCode()).isEqualTo("DOWNLOAD_FAILED");
    }

    @Test
    void download_urlRequestTimeout_isNetworkErrorNotDownloadFailed() {
        server.on(DOWNLOAD_PATH, StubServer.hang());

        assertNetworkError(failure(downloadService().downloadEncryptedFileAsync(CAPSA_ID, FILE_ID)),
                CapsaraCapsaException.class);
    }

    @Test
    void uploadThatTimesOut_isUploadTimeoutAndNotRetried() {
        GeneratedKeyBundle creatorKeys = SharedKeyFixture.getPrimaryKeyBundle();
        server.on("/api/party/keys", StubServer.jsonBytes(200, TestHelpers.partyKeysBody(
                TestHelpers.createMockPartyKey(CREATOR, creatorKeys),
                TestHelpers.createMockPartyKey(RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle()))));
        server.on("/api/capsas", StubServer.hang());
        HttpTimeoutConfig timeout = HttpTimeoutConfig.defaults();
        timeout.setUploadTimeout(SHORT);
        KeyService keys = new KeyService(client, server.baseUrl(), () -> "token", null, RETRY_WITHOUT_WAIT, null,
                concurrency);
        UploadService upload = new UploadService(client, server.baseUrl(), () -> "token", keys, 150,
                RETRY_WITHOUT_WAIT, timeout, null, concurrency);
        CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creatorKeys.getPrivateKeyBundle(), null);
        // The expiration is only an input here; nothing asserts on it
        builder.withExpiration(OffsetDateTime.now().plusDays(7));
        builder.addRecipient(RECIPIENT).addTextFile("a.txt", "hello").withSubject("s");

        SendResult result = upload.sendCapsasAsync(new CapsaBuilder[]{builder}, CREATOR).join();

        assertThat(server.awaitRequestsTo("/api/capsas", 1)).isTrue();
        assertThat(server.requestsTo("/api/capsas")).hasSize(1);
        assertThat(result.getErrors()).singleElement()
                .satisfies(e -> assertThat(e.getCode()).isEqualTo("UPLOAD_TIMEOUT"));
    }
}
