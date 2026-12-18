package com.capsara.sdk.internal.http;

import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.SdkLogger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** One retry policy for every request: 429/503, dropped connections, and timeouts except on POST. */
class HttpRetryTest {

    // The delays are only recorded, never waited out, so large values cost nothing
    private final RetryConfig config = new RetryConfig(3, Duration.ofSeconds(1), Duration.ofSeconds(30));
    private final List<Duration> waits = new CopyOnWriteArrayList<>();
    private final HttpRetry.Waiter recordingWaiter = delay -> {
        waits.add(delay);
        return Runnable::run;
    };

    private StubServer server;
    private HttpClient client;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        client = HttpClient.newHttpClient();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private HttpRequest get(Duration timeout) {
        return HttpRequest.newBuilder(URI.create(server.baseUrl() + "/r")).timeout(timeout).GET().build();
    }

    private HttpRequest post(Duration timeout) {
        return HttpRequest.newBuilder(URI.create(server.baseUrl() + "/r")).timeout(timeout)
                .POST(HttpRequest.BodyPublishers.ofString("{}")).build();
    }

    private HttpResponse<String> send(HttpRequest request) {
        return send(client, request);
    }

    private HttpResponse<String> send(HttpClient via, HttpRequest request) {
        return HttpRetry.send(via, request, HttpResponse.BodyHandlers.ofString(), config, null,
                SdkLogger.silent(), recordingWaiter).join();
    }

    private List<String> sendLogging(HttpClient via, HttpRequest request, boolean retryLogging) {
        List<String> messages = new CopyOnWriteArrayList<>();
        HttpRetry.send(via, request, HttpResponse.BodyHandlers.ofString(), config, null,
                SdkLogger.of(messages::add, retryLogging), recordingWaiter).join();
        return messages;
    }

    private List<String> sendLogging(HttpRequest request, boolean retryLogging) {
        return sendLogging(client, request, retryLogging);
    }

    /** Fails its first sends with a timeout, then sends for real. */
    private static final class TimingOutClient extends HttpClient {
        private final HttpClient real;
        private final AtomicInteger failuresLeft;

        TimingOutClient(HttpClient real, int failures) {
            this.real = real;
            this.failuresLeft = new AtomicInteger(failures);
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request,
                HttpResponse.BodyHandler<T> handler) {
            if (failuresLeft.getAndDecrement() > 0) {
                return CompletableFuture.failedFuture(new HttpTimeoutException("request timed out"));
            }
            return real.sendAsync(request, handler);
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request,
                HttpResponse.BodyHandler<T> handler, HttpResponse.PushPromiseHandler<T> push) {
            return sendAsync(request, handler);
        }

        @Override
        public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler)
                throws IOException, InterruptedException {
            return real.send(request, handler);
        }

        @Override
        public Optional<CookieHandler> cookieHandler() {
            return real.cookieHandler();
        }

        @Override
        public Optional<Duration> connectTimeout() {
            return real.connectTimeout();
        }

        @Override
        public Redirect followRedirects() {
            return real.followRedirects();
        }

        @Override
        public Optional<ProxySelector> proxy() {
            return real.proxy();
        }

        @Override
        public SSLContext sslContext() {
            return real.sslContext();
        }

        @Override
        public SSLParameters sslParameters() {
            return real.sslParameters();
        }

        @Override
        public Optional<Authenticator> authenticator() {
            return real.authenticator();
        }

        @Override
        public Version version() {
            return real.version();
        }

        @Override
        public Optional<Executor> executor() {
            return real.executor();
        }
    }

    private void assertWaitsFollowTheBackoff(int count) {
        assertThat(waits).hasSize(count);
        for (int i = 0; i < count; i++) {
            long base = 1000L << i;
            assertThat(waits.get(i).toMillis()).as("wait " + i).isBetween(base, (long) (base * 1.3));
        }
    }

    @Test
    void retries503ThenSucceeds() {
        server.on("/r", StubServer.json(503, "{}"), StubServer.json(200, "{\"ok\":true}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(200);
        assertThat(server.requestsTo("/r")).hasSize(2);
        assertWaitsFollowTheBackoff(1);
    }

    @Test
    void retries429WithoutHint_andStopsAfterThreeRetries() {
        server.on("/r", StubServer.json(429, "{\"error\":{\"code\":\"RATE_LIMITED\",\"message\":\"x\"}}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(429);
        assertThat(server.requestsTo("/r")).hasSize(4);
        assertWaitsFollowTheBackoff(3);
    }

    @Test
    void doesNotRetryOtherStatuses() {
        server.on("/r", StubServer.json(500, "{}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(500);
        assertThat(server.requestsTo("/r")).hasSize(1);
        assertThat(waits).isEmpty();
    }

    private static final String UPGRADE_BODY =
            "{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\",\"message\":\"Upgrade the SDK\"}}";

    @Test
    void doesNotRetryStatus426() {
        server.on("/r", StubServer.json(426, ""));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(426);
        assertThat(server.requestsTo("/r")).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 429, 503})
    void doesNotRetryAnUpgradeRequiredBody_whateverTheStatusOrTheBodyReader(int status) {
        server.on("/r", StubServer.json(status, UPGRADE_BODY));

        HttpResponse<byte[]> bytes = HttpRetry.send(client, get(Duration.ofSeconds(5)),
                HttpResponse.BodyHandlers.ofByteArray(), config, null, SdkLogger.silent(), recordingWaiter).join();
        HttpResponse<String> text = send(get(Duration.ofSeconds(5)));

        assertThat(bytes.statusCode()).isEqualTo(status);
        assertThat(text.statusCode()).isEqualTo(status);
        assertThat(server.requestsTo("/r")).hasSize(2);
        assertThat(waits).isEmpty();
    }

    @Test
    void stillRetries503WhenTheBodyIsNotTheUpgradeCode() {
        server.on("/r", StubServer.json(503, "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\"}}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(503);
        assertThat(server.requestsTo("/r")).hasSize(4);
    }

    @Test
    void doesNotRetry401() {
        server.on("/r", StubServer.json(401, "{}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(401);
        assertThat(server.requestsTo("/r")).hasSize(1);
    }

    @Test
    void doesNotRetryDroppedConnectionOnPost() {
        server.on("/r", StubServer.dropConnection(), StubServer.json(201, "{}"));

        Throwable thrown = catchThrowable(() -> send(post(Duration.ofSeconds(5))));

        assertThat(HttpRetry.unwrap(thrown)).isInstanceOf(IOException.class);
        assertThat(server.requestsTo("/r")).hasSize(1);
        assertThat(waits).isEmpty();
    }

    @Test
    void doesNotRetryTimeoutOnPost() {
        server.on("/r", StubServer.json(200, "{}"));
        HttpClient timingOut = new TimingOutClient(client, 1);

        Throwable thrown = catchThrowable(() -> send(timingOut, post(Duration.ofSeconds(5))));

        assertThat(HttpRetry.unwrap(thrown)).isInstanceOf(HttpTimeoutException.class);
        assertThat(server.requestsTo("/r")).isEmpty();
        assertThat(waits).isEmpty();
    }

    @Test
    void retriesTimeoutOnGet() {
        server.on("/r", StubServer.json(200, "{}"));
        HttpClient timingOut = new TimingOutClient(client, 2);

        assertThat(send(timingOut, get(Duration.ofSeconds(5))).statusCode()).isEqualTo(200);
        assertThat(server.requestsTo("/r")).hasSize(1);
        assertWaitsFollowTheBackoff(2);
    }

    @Test
    void givesUpAfterTheRetryLimitOfTimeoutsOnGet() {
        HttpClient timingOut = new TimingOutClient(client, 10);

        Throwable thrown = catchThrowable(() -> send(timingOut, get(Duration.ofSeconds(5))));

        assertThat(HttpRetry.unwrap(thrown)).isInstanceOf(HttpTimeoutException.class);
        assertWaitsFollowTheBackoff(3);
    }

    @Test
    void retriesWithTheHeaderHintBeforeTheBodyHint() {
        server.on("/r", StubServer.json(503, "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":120}}",
                Map.of("Retry-After", "0.2")), StubServer.json(200, "{}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(200);
        assertThat(waits).containsExactly(Duration.ofMillis(200));
    }

    @Test
    void aHintAtTheMaximumDelay_isWaitedOut() {
        server.on("/r", StubServer.json(429, "{}", Map.of("Retry-After", "30")), StubServer.json(200, "{}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(200);
        assertThat(waits).containsExactly(Duration.ofSeconds(30));
    }

    @Test
    void aHintLongerThanTheMaximumDelay_endsTheRequestAtOnce() {
        server.on("/r", StubServer.json(429, "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Slow\","
                + "\"retryAfter\":60}}", Map.of("Retry-After", "60")), StubServer.json(200, "{}"));

        HttpResponse<String> response = send(post(Duration.ofSeconds(5)));

        assertThat(response.statusCode()).isEqualTo(429);
        assertThat(server.requestsTo("/r")).hasSize(1);
        assertThat(waits).isEmpty();
    }

    @Test
    void aBodyHintLongerThanTheMaximumDelay_endsTheRequestAtOnceToo() {
        server.on("/r", StubServer.json(503, "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":30.5}}"),
                StubServer.json(200, "{}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(503);
        assertThat(server.requestsTo("/r")).hasSize(1);
    }

    @Test
    void delay_capsServerHintAtMaxDelay() {
        RetryConfig config = new RetryConfig();

        assertThat(HttpRetry.delay(config, Duration.ofSeconds(120), 0)).isEqualTo(Duration.ofSeconds(30));
        assertThat(HttpRetry.delay(config, Duration.ofSeconds(5), 0)).isEqualTo(Duration.ofSeconds(5));
        assertThat(HttpRetry.delay(config, Duration.ofMillis(1500), 0)).isEqualTo(Duration.ofMillis(1500));
    }

    @Test
    void delay_clampsAServerHintToZeroAndTheMaximum_withoutOverflow() {
        RetryConfig config = new RetryConfig();

        assertThat(HttpRetry.delay(config, Duration.ofSeconds(-5), 0)).isEqualTo(Duration.ZERO);
        assertThat(HttpRetry.delay(config, Duration.ofSeconds(Long.MAX_VALUE), 0)).isEqualTo(Duration.ofSeconds(30));
        // The largest hints a header or body can give arrive as the longest delay, never a negative one
        HttpHeaders huge = HttpHeaders.of(Map.of("Retry-After", List.of("9".repeat(400))), (name, value) -> true);
        Duration fromHeader = ApiErrorParser.parse(503, null, huge).getRetryDelay();
        assertThat(HttpRetry.delay(config, fromHeader, 0)).isEqualTo(Duration.ofSeconds(30));
        Duration fromBody = ApiErrorParser.parse(503, "{\"error\":{\"code\":\"X\",\"retryAfter\":1e300}}", null)
                .getRetryDelay();
        assertThat(HttpRetry.delay(config, fromBody, 0)).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void retriesWithFractionalBodyHintExactly_whenThereIsNoHeader() {
        server.on("/r", StubServer.json(503, "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":0.3}}"),
                StubServer.json(200, "{}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(200);
        assertThat(waits).containsExactly(Duration.ofMillis(300));
    }

    @Test
    void negativeHint_isNoWait() {
        server.on("/r", StubServer.json(503, "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":-5}}"),
                StubServer.json(503, "{}", Map.of("Retry-After", "-2")), StubServer.json(200, "{}"));

        assertThat(send(get(Duration.ofSeconds(5))).statusCode()).isEqualTo(200);
        assertThat(waits).containsExactly(Duration.ZERO, Duration.ZERO);
    }

    @Test
    void delay_hasNoThirtySecondCap() {
        RetryConfig config = new RetryConfig(3, Duration.ofSeconds(1), Duration.ofMinutes(5));

        assertThat(HttpRetry.delay(config, Duration.ofSeconds(120), 0)).isEqualTo(Duration.ofSeconds(120));
        assertThat(HttpRetry.isHintBeyondMaxDelay(config, Duration.ofMinutes(5))).isFalse();
        assertThat(HttpRetry.isHintBeyondMaxDelay(config, Duration.ofMinutes(5).plusMillis(1))).isTrue();
        assertThat(HttpRetry.isHintBeyondMaxDelay(config, null)).isFalse();
    }

    @Test
    void tlsFailure_isNotRetried() {
        assertThat(HttpRetry.isRetryableFailure(new javax.net.ssl.SSLHandshakeException("bad cert"), "GET"))
                .isFalse();
        assertThat(HttpRetry.isRetryableFailure(new IOException("wrapped", new javax.net.ssl.SSLException("x")),
                "GET")).isFalse();
        assertThat(HttpRetry.isRetryableFailure(new java.net.ConnectException("refused"), "POST")).isTrue();
        assertThat(HttpRetry.isRetryableFailure(new java.util.concurrent.CancellationException(), "GET"))
                .isFalse();
    }

    @Test
    void backoff_isExponentialWithUpToThirtyPercentJitter() {
        RetryConfig config = new RetryConfig();

        for (int attempt = 0; attempt < 3; attempt++) {
            long base = 1000L << attempt;
            long delay = HttpRetry.delay(config, null, attempt).toMillis();
            assertThat(delay).isBetween(base, (long) (base * 1.3));
        }
        assertThat(HttpRetry.backoff(config, 10)).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void defaults_matchThePolicy() {
        RetryConfig config = RetryConfig.defaults();

        assertThat(config.getMaxRetries()).isEqualTo(3);
        assertThat(config.getBaseDelay()).isEqualTo(Duration.ofSeconds(1));
        assertThat(config.getMaxDelay()).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void isRetryableFailure_classifiesFailures() {
        assertThat(HttpRetry.isRetryableFailure(new HttpTimeoutException("t"), "POST")).isFalse();
        assertThat(HttpRetry.isRetryableFailure(new HttpTimeoutException("t"), "GET")).isTrue();
        assertThat(HttpRetry.isRetryableFailure(new java.net.http.HttpConnectTimeoutException("t"), "GET"))
                .isTrue();
        assertThat(HttpRetry.isRetryableFailure(new IllegalStateException("x"), "GET")).isFalse();
    }

    @Test
    void isRetryableFailure_retriesARequestThatNeverReachedTheServerOnEveryMethod() {
        Throwable[] unsent = {
            new java.net.ConnectException("Connection refused"),
            new java.net.UnknownHostException("api.example"),
            new java.net.NoRouteToHostException("No route to host"),
            new java.net.SocketException("Network is unreachable"),
            new IOException("wrapped", new java.net.ConnectException("refused")),
        };
        for (Throwable failure : unsent) {
            assertThat(HttpRetry.isRetryableFailure(failure, "POST")).as(failure.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(failure, "DELETE")).as(failure.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(failure, "GET")).as(failure.toString()).isTrue();
        }
    }

    @Test
    void isRetryableFailure_retriesTheNetworkDropAllowListOnlyForGetAndDelete() {
        Throwable[] drops = {
            new java.net.SocketException("Connection reset"),
            new IOException("Broken pipe"),
            new IOException("Connection reset by peer"),
            new IOException("An existing connection was forcibly closed by the remote host"),
            new java.io.EOFException("EOF reached while reading"),
            new IOException("HTTP/1.1 header parser received no bytes"),
        };
        for (Throwable drop : drops) {
            assertThat(HttpRetry.isRetryableFailure(drop, "POST")).as(drop.toString()).isFalse();
            assertThat(HttpRetry.isRetryableFailure(drop, "DELETE")).as(drop.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(drop, "GET")).as(drop.toString()).isTrue();
        }
    }

    @Test
    void isRetryableFailure_retriesALostAnswerForTheKeyedPostsOnly() {
        Throwable[] lost = {
            new java.net.SocketException("Connection reset"),
            new IOException("Connection reset by peer"),
            new java.io.EOFException("EOF reached while reading"),
            new IOException("HTTP/1.1 header parser received no bytes"),
            new HttpTimeoutException("request timed out"),
        };
        for (Throwable failure : lost) {
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/api/auth/refresh"))
                    .as(failure.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/v1/api/auth/refresh"))
                    .as(failure.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/api/auth/login"))
                    .as(failure.toString()).isFalse();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/api/auth/logout"))
                    .as(failure.toString()).isFalse();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/api/capsas/capsa_1/audit"))
                    .as(failure.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/v1/api/capsas/capsa_1/audit"))
                    .as(failure.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/api/capsas"))
                    .as(failure.toString()).isFalse();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", "/api/capsas/capsa_1/audit/x"))
                    .as(failure.toString()).isFalse();
            assertThat(HttpRetry.isRetryableFailure(failure, "DELETE", "/api/capsas/capsa_1"))
                    .as(failure.toString()).isTrue();
            assertThat(HttpRetry.isRetryableFailure(failure, "POST", null)).as(failure.toString()).isFalse();
        }
        assertThat(HttpRetry.isRetryableFailure(new javax.net.ssl.SSLHandshakeException("bad cert"), "POST",
                "/api/auth/refresh")).isFalse();
    }

    @Test
    void isRetryableFailure_doesNotRetryOtherIoFailures() {
        assertThat(HttpRetry.isRetryableFailure(new IOException("too many concurrent streams"), "GET")).isFalse();
        assertThat(HttpRetry.isRetryableFailure(new java.net.ProtocolException("bad status line"), "GET"))
                .isFalse();
        assertThat(HttpRetry.isRetryableFailure(new java.nio.charset.MalformedInputException(1), "GET"))
                .isFalse();
        assertThat(HttpRetry.isRetryableFailure(new InterruptedException(), "GET")).isFalse();
    }

    @Test
    void retryMessage_isWordForWordTheSharedFormat() {
        assertThat(HttpRetry.retryMessage(2, 3, "timeout", 250))
                .isEqualTo("[Capsara SDK] Retry 2/3 for timeout - waiting 250ms");
    }

    @Test
    void logsEachRetryWithTheStatus() {
        server.on("/r", StubServer.json(503, "{}"), StubServer.json(429, "{}"), StubServer.json(200, "{}"));

        List<String> messages = sendLogging(get(Duration.ofSeconds(5)), true);

        assertThat(messages).hasSize(2);
        assertThat(messages.get(0)).matches("^\\[Capsara SDK\\] Retry 1/3 for 503 - waiting \\d+ms$");
        assertThat(messages.get(1)).matches("^\\[Capsara SDK\\] Retry 2/3 for 429 - waiting \\d+ms$");
        assertThat(messages.get(0)).isEqualTo(HttpRetry.retryMessage(1, 3, "503", waits.get(0).toMillis()));
        assertThat(messages.get(1)).isEqualTo(HttpRetry.retryMessage(2, 3, "429", waits.get(1).toMillis()));
    }

    @Test
    void logsATimeoutAsTimeout() {
        server.on("/r", StubServer.json(200, "{}"));

        List<String> messages = sendLogging(new TimingOutClient(client, 1), get(Duration.ofSeconds(5)), true);

        assertThat(messages.get(0)).matches("^\\[Capsara SDK\\] Retry 1/3 for timeout - waiting \\d+ms$");
    }

    @Test
    void logsNoRetryWhenRetryLoggingIsOff() {
        server.on("/r", StubServer.json(503, "{}"), StubServer.json(200, "{}"));

        assertThat(sendLogging(get(Duration.ofSeconds(5)), false)).isEmpty();
    }

    @Test
    void refreshResendInWindow_startsEveryResendWithinAMinuteOfTheFirstAttempt() {
        assertThat(HttpRetry.refreshResendInWindow(Duration.ofSeconds(59), Duration.ofSeconds(1))).isTrue();
        assertThat(HttpRetry.refreshResendInWindow(Duration.ofSeconds(59), Duration.ofSeconds(2))).isFalse();
        assertThat(HttpRetry.refreshResendInWindow(Duration.ZERO, Duration.ofSeconds(61))).isFalse();
        assertThat(HttpRetry.REFRESH_RETRY_WINDOW).isEqualTo(Duration.ofSeconds(60));
    }
}
