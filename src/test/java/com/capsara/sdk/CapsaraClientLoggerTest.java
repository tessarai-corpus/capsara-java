package com.capsara.sdk;

import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.SystemLimits;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/** The client-level logger option: the SDK's only message channel, silent when unset. */
class CapsaraClientLoggerTest {

    private static final String SELF = "party_self_logger";
    private static final String RETRY = "^\\[Capsara SDK\\] Retry 1/3 for 503 - waiting \\d+ms$";

    private StubServer server;
    private PrintStream originalOut;
    private PrintStream originalErr;
    private ByteArrayOutputStream captured;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        originalOut = System.out;
        originalErr = System.err;
        captured = new ByteArrayOutputStream();
    }

    @AfterEach
    void stop() {
        System.setOut(originalOut);
        System.setErr(originalErr);
        server.close();
    }

    private void captureStdoutAndStderr() {
        PrintStream sink = new PrintStream(captured, true, StandardCharsets.UTF_8);
        System.setOut(sink);
        System.setErr(sink);
    }

    private static CapsaraClientOptions options(boolean enableLogging, List<String> messages) {
        CapsaraClientOptions options = new CapsaraClientOptions();
        RetryConfig retry = new RetryConfig(3, Duration.ofMillis(1), Duration.ofMillis(1));
        retry.setEnableLogging(enableLogging);
        options.setRetry(retry);
        if (messages != null) {
            options.setLogger(messages::add);
        }
        return options;
    }

    /** Drive the three message sources: a 503 retry, a failed refresh, the limits fallback. */
    private void exerciseAllPaths(CapsaraClientOptions options) {
        String goneId = TestHelpers.generateCapsaId();
        server.on("/api/auth/login", StubServer.json(200, "{\"party\":{\"id\":\"" + SELF + "\","
                + "\"email\":\"a@b.c\",\"name\":\"Me\",\"kind\":\"user\"},\"accessToken\":\"access-1\","
                + "\"refreshToken\":\"refresh-1\",\"expiresIn\":900}"));
        server.on("/api/auth/refresh", StubServer.json(401,
                "{\"error\":{\"code\":\"INVALID_REFRESH_TOKEN\",\"message\":\"Refresh token revoked\"}}"));
        server.on("/api/limits", StubServer.json(500, "{\"error\":{\"code\":\"INTERNAL_ERROR\",\"message\":\"x\"}}"));
        server.on("/api/capsas", StubServer.json(503, "{}"),
                StubServer.json(200, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}"));
        server.on("/api/capsas/" + goneId + "/audit",
                StubServer.json(401, "{\"error\":{\"code\":\"UNAUTHORIZED\",\"message\":\"Token expired\"}}"));

        try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
            client.loginAsync(new AuthCredentials(SELF, "pw")).join();
            client.listCapsasAsync(null).join();
            client.getLimitsAsync().join();
            try {
                client.getAuditEntriesAsync(goneId, null).join();
            } catch (RuntimeException expected) {
                // the refresh fails, so the call fails; only the message matters here
            }
        }
    }

    @Test
    void writesNothingToStdoutOrStderrWhenNoLoggerIsSet() throws Exception {
        captureStdoutAndStderr();

        exerciseAllPaths(options(true, null));

        System.setOut(originalOut);
        System.setErr(originalErr);
        assertThat(captured.toString(StandardCharsets.UTF_8)).isEmpty();
    }

    @Test
    void routesEverySdkMessageThroughTheLoggerOption() {
        List<String> messages = new CopyOnWriteArrayList<>();

        exerciseAllPaths(options(true, messages));

        assertThat(messages).anyMatch(m -> m.matches(RETRY));
        assertThat(messages).anyMatch(m -> m.startsWith("Token refresh failed: "));
        assertThat(messages).contains("Could not fetch system limits, using fallback values");
    }

    @Test
    void doesNotEmitRetryMessagesWhenEnableLoggingIsFalse() {
        List<String> messages = new CopyOnWriteArrayList<>();

        exerciseAllPaths(options(false, messages));

        assertThat(messages).noneMatch(m -> m.startsWith("[Capsara SDK] Retry"));
        assertThat(messages).contains("Could not fetch system limits, using fallback values");
        assertThat(messages).anyMatch(m -> m.startsWith("Token refresh failed: "));
    }

    @Test
    void survivesALoggerThatThrows() {
        server.on("/api/limits", StubServer.json(500, "{}"));
        CapsaraClientOptions options = options(true, null);
        options.setLogger(m -> {
            throw new IllegalStateException("boom");
        });

        try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
            SystemLimits limits = client.getLimitsAsync().join();
            assertThat(limits).isNotNull();
        }
    }

    @Test
    void retryLogger_takesTheRetryMessagesInPlaceOfTheClientLogger() {
        List<String> messages = new CopyOnWriteArrayList<>();
        List<String> retries = new CopyOnWriteArrayList<>();
        CapsaraClientOptions options = options(true, messages);
        options.getRetry().setLogger(retries::add);

        exerciseAllPaths(options);

        assertThat(retries).isNotEmpty().allMatch(m -> m.startsWith("[Capsara SDK] Retry"));
        assertThat(retries).anyMatch(m -> m.matches(RETRY));
        assertThat(messages).noneMatch(m -> m.startsWith("[Capsara SDK] Retry"));
        assertThat(messages).contains("Could not fetch system limits, using fallback values");
        assertThat(messages).anyMatch(m -> m.startsWith("Token refresh failed: "));
    }

    @Test
    void retryLogger_receivesRetryMessagesWhenNoClientLoggerIsSet() {
        List<String> retries = new CopyOnWriteArrayList<>();
        CapsaraClientOptions options = options(true, null);
        options.getRetry().setLogger(retries::add);

        exerciseAllPaths(options);

        assertThat(retries).isNotEmpty().allMatch(m -> m.startsWith("[Capsara SDK] Retry"));
    }

    @Test
    void retryLogger_receivesNothingWhenEnableLoggingIsFalse() {
        List<String> retries = new CopyOnWriteArrayList<>();
        CapsaraClientOptions options = options(false, null);
        options.getRetry().setLogger(retries::add);

        exerciseAllPaths(options);

        assertThat(retries).isEmpty();
    }

    @Test
    void survivesARetryLoggerThatThrows() {
        server.on("/api/capsas", StubServer.json(503, "{}"),
                StubServer.json(200, "{\"capsas\":[],\"pagination\":{\"limit\":20,\"hasMore\":false}}"));
        CapsaraClientOptions options = options(true, null);
        options.setAccessToken("token");
        options.getRetry().setLogger(m -> {
            throw new IllegalStateException("boom");
        });

        try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
            assertThat(client.listCapsasAsync(null).join().getCapsas()).isEmpty();
        }
        assertThat(server.requestsTo("/api/capsas")).hasSize(2);
    }
}
