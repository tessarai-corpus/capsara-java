package com.capsara.sdk.internal.http;

import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.services.AuthService;
import com.capsara.sdk.internal.services.TokenRefreshingHttpClient;
import com.capsara.sdk.models.AuthCredentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.OutputStream;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.InetAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * The idle timeout of a request: it counts the time since bytes last moved, not the time the exchange takes.
 * Real time is needed here, as in the socket timeout tests, so the tests assert outcomes only.
 */
@Timeout(30)
class IdleWatchTest {

    private static final Duration IDLE = Duration.ofMillis(600);
    private static final int GAP_MS = 250;

    private ServerSocket server;
    private HttpClient client;

    @BeforeEach
    void start() throws IOException {
        server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
        client = HttpClient.newHttpClient();
    }

    @AfterEach
    void stop() throws IOException {
        server.close();
    }

    @Test
    void aBodyThatKeepsArrivingSucceedsEvenWhenItTakesLongerThanTheTimeout() throws Exception {
        serve(8, 8, GAP_MS, false);

        HttpResponse<byte[]> response = send();

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).hasSize(8);
    }

    @Test
    void aBodyThatStallsFailsWithATimeout() {
        serve(8, 2, 0, true);

        Throwable thrown = catchThrowable(this::send);

        assertThat(unwrap(thrown)).isInstanceOf(HttpTimeoutException.class);
    }

    @Test
    void theCheckIsDroppedAsSoonAsTheAttemptEnds() {
        IdleWatch watch = new IdleWatch(Duration.ofMinutes(10));
        CompletableFuture<HttpResponse<String>> sent = new CompletableFuture<>();

        CompletableFuture<HttpResponse<String>> outcome = watch.guard(sent);
        assertThat(watch.checkPending()).isTrue();
        sent.complete(null);

        assertThat(outcome).isCompleted();
        // Nothing is left on the timer that holds the attempt, and through it the request body
        assertThat(watch.checkPending()).isFalse();
    }

    @Test
    void aTimeoutAbortsEveryExchangeOfTheAttemptAndOnlyThenReleasesThePermit() throws Exception {
        // The attempt is two exchanges: a 401, then the resend with a refreshed token, which hangs
        StubServer auth = new StubServer();
        auth.on("/api/auth/login", StubServer.json(200, "{\"party\":{\"id\":\"party_me\"},"
                + "\"accessToken\":\"old\",\"refreshToken\":\"r1\",\"expiresIn\":3600}"));
        auth.on("/api/auth/refresh", StubServer.json(200,
                "{\"accessToken\":\"new\",\"refreshToken\":\"r2\",\"expiresIn\":3600}"));
        CountDownLatch resendClosed = new CountDownLatch(1);
        answer401ThenNeverAnswer(resendClosed);
        RecordingClient recording = new RecordingClient(client);
        AuthService authService = new AuthService(auth.baseUrl(), null, null, null);
        authService.loginAsync(new AuthCredentials("party_me", "pw")).join();
        HttpClient api = new TokenRefreshingHttpClient(recording, authService);
        ConcurrencyConfig concurrency = new ConcurrencyConfig(1, 1);
        try {
            HttpRequest post = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.getLocalPort() + "/r"))
                    .timeout(IDLE).header("Authorization", "Bearer old")
                    .POST(HttpRequest.BodyPublishers.ofString("{}")).build();

            Throwable thrown = catchThrowable(() -> HttpRetry.send(api, post, HttpResponse.BodyHandlers.ofString(),
                    new RetryConfig(0, Duration.ZERO, Duration.ZERO), concurrency).join());

            assertThat(HttpRetry.unwrap(thrown)).isInstanceOf(HttpTimeoutException.class);
            assertThat(recording.exchanges).hasSize(2);
            CompletableFuture<?> resend = recording.exchanges.get(1);
            // The client's own exchange was cancelled, not only the stage composed on it
            assertThat(resend.isCompletedExceptionally()).isTrue();
            assertThat(catchThrowable(resend::join)).hasCauseInstanceOf(CancellationException.class);
            assertThat(concurrency.getRequestSemaphore().availablePermits()).isEqualTo(1);
            // The bound only stops a broken test from hanging
            assertThat(resendClosed.await(20, TimeUnit.SECONDS)).isTrue();
        } finally {
            concurrency.shutdown();
            auth.close();
        }
    }

    @Test
    void aTimeoutWhileTheBodyIsBeingSentFailsTheBody_soTheClientAbortsTheExchange() throws Exception {
        IdleWatch watch = new IdleWatch(Duration.ofMillis(200));
        HttpRequest request = watch.watched(HttpRequest.newBuilder(URI.create("http://127.0.0.1:1/r"))
                .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[1024])).build());
        CompletableFuture<Throwable> failed = new CompletableFuture<>();
        // A transport that takes the body but asks for no bytes: the upload is stalled
        request.bodyPublisher().orElseThrow().subscribe(new java.util.concurrent.Flow.Subscriber<>() {
            @Override
            public void onSubscribe(java.util.concurrent.Flow.Subscription subscription) {
                // No bytes are requested
            }

            @Override
            public void onNext(java.nio.ByteBuffer item) {
                failed.completeExceptionally(new AssertionError("no bytes were requested"));
            }

            @Override
            public void onError(Throwable throwable) {
                failed.complete(throwable);
            }

            @Override
            public void onComplete() {
                failed.completeExceptionally(new AssertionError("the body cannot have completed"));
            }
        });

        CompletableFuture<HttpResponse<String>> outcome = watch.guard(new CompletableFuture<>());

        assertThat(failed.get(10, TimeUnit.SECONDS)).isInstanceOf(HttpTimeoutException.class);
        assertThat(unwrap(catchThrowable(outcome::get))).isInstanceOf(HttpTimeoutException.class);
    }

    @Test
    void whereCancellingCannotAbortTheExchange_theTimeoutStillEndsTheAttemptAndGivesThePermitBack()
            throws Exception {
        // Before Java 16 the client's own future ignores a cancel: a copy of it, which a cancel never reaches,
        // stands for that client here
        HttpClient detached = new RecordingClient(client) {
            @Override
            public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request,
                    HttpResponse.BodyHandler<T> handler) {
                CompletableFuture<HttpResponse<T>> copy = new CompletableFuture<>();
                super.sendAsync(request, handler).whenComplete((response, error) -> {
                    if (error != null) {
                        copy.completeExceptionally(error);
                    } else {
                        copy.complete(response);
                    }
                });
                return copy;
            }
        };
        Thread silent = new Thread(() -> {
            try (Socket socket = server.accept()) {
                byte[] buffer = new byte[4096];
                while (socket.getInputStream().read(buffer) >= 0) {
                    Thread.onSpinWait();
                }
            } catch (IOException e) {
                // The client went away
            }
        }, "idle-watch-silent-server");
        silent.setDaemon(true);
        silent.start();
        ConcurrencyConfig concurrency = new ConcurrencyConfig(1, 1);
        try {
            HttpRequest get = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.getLocalPort() + "/r"))
                    .timeout(IDLE).GET().build();

            Throwable thrown = catchThrowable(() -> HttpRetry.send(detached, get, HttpResponse.BodyHandlers.ofString(),
                    new RetryConfig(0, Duration.ZERO, Duration.ZERO), concurrency).join());

            assertThat(HttpRetry.unwrap(thrown)).isInstanceOf(HttpTimeoutException.class);
            assertThat(concurrency.getRequestSemaphore().availablePermits()).isEqualTo(1);
        } finally {
            concurrency.shutdown();
        }
    }

    /** Answers the first connection with a 401; reads the second until the client closes it, never answering. */
    private void answer401ThenNeverAnswer(CountDownLatch closed) {
        Thread thread = new Thread(() -> {
            byte[] buffer = new byte[4096];
            try (Socket first = server.accept()) {
                first.getInputStream().read(buffer);
                first.getOutputStream().write(("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n"
                        + "Content-Length: 0\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                first.getOutputStream().flush();
            } catch (IOException e) {
                return;
            }
            try (Socket second = server.accept()) {
                while (second.getInputStream().read(buffer) >= 0) {
                    Thread.onSpinWait();
                }
                closed.countDown();
            } catch (IOException e) {
                // A reset is a close too
                closed.countDown();
            }
        }, "idle-watch-silent-server");
        thread.setDaemon(true);
        thread.start();
    }

    /** Sends through a real client and keeps the future of every exchange it starts. */
    private static class RecordingClient extends HttpClient {
        private final HttpClient real;
        private final List<CompletableFuture<?>> exchanges = new CopyOnWriteArrayList<>();

        RecordingClient(HttpClient real) {
            this.real = real;
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request,
                HttpResponse.BodyHandler<T> handler) {
            CompletableFuture<HttpResponse<T>> exchange = real.sendAsync(request, handler);
            exchanges.add(exchange);
            return exchange;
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

    private HttpResponse<byte[]> send() throws Exception {
        IdleWatch watch = new IdleWatch(IDLE);
        HttpRequest request = watch.watched(HttpRequest.newBuilder(URI.create(
                "http://127.0.0.1:" + server.getLocalPort() + "/r")).GET().build());
        return watch.guard(client.sendAsync(request, watch.watched(HttpResponse.BodyHandlers.ofByteArray())))
                .get();
    }

    private static Throwable unwrap(Throwable thrown) {
        Throwable current = thrown;
        while (current instanceof ExecutionException && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    /** Answers one request: the headers, then the body in pieces a gap apart, or the first bytes and silence. */
    private void serve(int length, int firstBytes, int gapMs, boolean stall) {
        Thread thread = new Thread(() -> {
            try (Socket socket = server.accept()) {
                byte[] buffer = new byte[4096];
                socket.getInputStream().read(buffer);
                OutputStream out = socket.getOutputStream();
                out.write(("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + length + "\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                byte[] body = new byte[length];
                Arrays.fill(body, (byte) 0x41);
                if (stall) {
                    out.write(body, 0, firstBytes);
                    out.flush();
                    // Nothing more is sent until the client gives up
                    while (socket.getInputStream().read() >= 0) {
                        Thread.onSpinWait();
                    }
                    return;
                }
                int piece = length / 4;
                for (int offset = 0; offset < length; offset += piece) {
                    out.write(body, offset, piece);
                    out.flush();
                    if (offset + piece < length) {
                        Thread.sleep(gapMs);
                    }
                }
            } catch (IOException | InterruptedException e) {
                // The client went away
            }
        }, "idle-watch-server");
        thread.setDaemon(true);
        thread.start();
    }
}
