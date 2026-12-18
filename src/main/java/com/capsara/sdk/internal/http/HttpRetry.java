package com.capsara.sdk.internal.http;

import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.internal.SdkLogger;
import javax.net.ssl.SSLException;
import java.io.EOFException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.PortUnreachableException;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Retry policy shared by every HTTP call: 429 and 503, requests that never reached the server, and for GET, DELETE,
 * the token refresh and the audit entry a dropped connection or a timeout.
 */
public final class HttpRetry {

    /** The token refresh: the one POST the server answers again when it is resent with its Idempotency-Key. */
    public static final String REFRESH_PATH = "/api/auth/refresh";

    /**
     * How long after a refresh's first attempt a resend of it may still start: the server answers a resend with
     * its key for 60 seconds after the rotation, never earlier than the first attempt.
     */
    public static final Duration REFRESH_RETRY_WINDOW = Duration.ofSeconds(60);

    /** Code of a 429 for a login that asked for too many things that were not found. */
    static final String TOO_MANY_FAILURES = "TOO_MANY_FAILURES";

    /** An audit entry: a POST the server answers again when it is resent with its Idempotency-Key. */
    private static final Pattern AUDIT_ENTRY_PATH = Pattern.compile(".*/api/capsas/[^/]+/audit");

    private static final Waiter REAL_WAITER =
            delay -> CompletableFuture.delayedExecutor(delay.toMillis(), TimeUnit.MILLISECONDS);
    private static final String[] UNSENT_MESSAGES = {
        "connection refused", "network is unreachable", "no route to host",
    };
    private static final String[] DROP_MESSAGES = {
        "received no bytes", "connection reset", "broken pipe", "forcibly closed", "connection closed",
        "eof reached",
    };

    private HttpRetry() {
    }

    /**
     * Send a request, retrying under the shared policy.
     *
     * @param client      HTTP client
     * @param request     request to send
     * @param handler     response body handler
     * @param retryConfig retry configuration, null for defaults
     * @param concurrency concurrency limits, may be null
     * @param <T>         response body type
     * @return the final response (any status), or the last transport failure
     */
    public static <T> CompletableFuture<HttpResponse<T>> send(HttpClient client, HttpRequest request,
            HttpResponse.BodyHandler<T> handler, RetryConfig retryConfig, ConcurrencyConfig concurrency) {
        return send(client, request, handler, retryConfig, concurrency, SdkLogger.silent());
    }

    /**
     * Send a request, retrying under the shared policy and reporting each retry through the logger.
     *
     * @param client      HTTP client
     * @param request     request to send
     * @param handler     response body handler
     * @param retryConfig retry configuration, null for defaults
     * @param concurrency concurrency limits, may be null
     * @param logger      receives a retry message before each wait, when its retry logging is on
     * @param <T>         response body type
     * @return the final response (any status), or the last transport failure
     */
    public static <T> CompletableFuture<HttpResponse<T>> send(HttpClient client, HttpRequest request,
            HttpResponse.BodyHandler<T> handler, RetryConfig retryConfig, ConcurrencyConfig concurrency,
            SdkLogger logger) {
        return send(client, request, handler, retryConfig, concurrency, logger, REAL_WAITER);
    }

    /**
     * Send a request under the shared policy, waiting out each retry delay through the given waiter.
     *
     * @param client      HTTP client
     * @param request     request to send
     * @param handler     response body handler
     * @param retryConfig retry configuration, null for defaults
     * @param concurrency concurrency limits, may be null
     * @param logger      receives a retry message before each wait
     * @param waiter      how a retry delay is waited out
     * @param <T>         response body type
     * @return the final response (any status), or the last transport failure
     */
    static <T> CompletableFuture<HttpResponse<T>> send(HttpClient client, HttpRequest request,
            HttpResponse.BodyHandler<T> handler, RetryConfig retryConfig, ConcurrencyConfig concurrency,
            SdkLogger logger, Waiter waiter) {
        Policy policy = new Policy(retryConfig != null ? retryConfig : RetryConfig.defaults(),
                concurrency, logger != null ? logger : SdkLogger.silent(), waiter);
        return attempt(client, new Attempt(request), handler, policy, 0);
    }

    /** How a retry delay is waited out: an executor that runs its task once the delay has passed. */
    @FunctionalInterface
    interface Waiter {
        /**
         * The executor that runs a task after a delay.
         *
         * @param delay the delay
         * @return the executor
         */
        Executor after(Duration delay);
    }

    /** The retry settings one logical request runs under. */
    private static final class Policy {
        private final RetryConfig config;
        private final ConcurrencyConfig concurrency;
        private final SdkLogger logger;
        private final Waiter waiter;
        private final long startedNanos = System.nanoTime();

        Policy(RetryConfig config, ConcurrencyConfig concurrency, SdkLogger logger, Waiter waiter) {
            this.config = config;
            this.concurrency = concurrency;
            this.logger = logger;
            this.waiter = waiter;
        }
    }

    private static <T> CompletableFuture<HttpResponse<T>> attempt(HttpClient client, Attempt state,
            HttpResponse.BodyHandler<T> handler, Policy policy, int retryCount) {
        RetryConfig config = policy.config;
        CompletableFuture<HttpResponse<T>> sent = policy.concurrency != null
                ? HttpClientFactory.sendAsyncWithLimit(() -> dispatch(client, state, handler), policy.concurrency)
                : dispatch(client, state, handler);

        return sent.handle((response, error) -> {
            boolean canRetry = retryCount < config.getMaxRetries();
            if (error != null) {
                Throwable cause = unwrap(error);
                HttpRequest sentRequest = state.getRequest();
                Duration wait = backoff(config, retryCount);
                if (canRetry && isRetryableFailure(cause, sentRequest.method(), sentRequest.uri().getPath())
                        && resendInWindow(sentRequest, policy, wait)) {
                    String failure = cause instanceof HttpTimeoutException ? "timeout" : "network error";
                    return retryAfter(client, state, handler, policy, retryCount, failure, wait);
                }
                return CompletableFuture.<HttpResponse<T>>failedFuture(cause);
            }
            // A server that no longer accepts this SDK version is never retried
            if (canRetry && isRetryableStatus(response.statusCode())
                    && !ApiErrorParser.isSdkUpgradeRequired(response.statusCode(), response.body())) {
                ApiError answer = ApiErrorParser.parse(response.statusCode(), bodyText(response.body()),
                        response.headers());
                Duration hint = answer.getRetryDelay();
                // A retry inside the server's window would only be refused again: a wait longer than the
                // maximum delay ends the request with this answer, and so does a block that does not say
                // when it ends
                Duration wait = delay(config, hint, retryCount);
                if (!isHintBeyondMaxDelay(config, hint) && !isUnendingBlock(answer)
                        && resendInWindow(state.getRequest(), policy, wait)) {
                    return retryAfter(client, state, handler, policy, retryCount,
                            String.valueOf(response.statusCode()), wait);
                }
            }
            return CompletableFuture.completedFuture(response);
        }).thenCompose(next -> next);
    }

    /** Whether a resend of the request, after waiting the delay, starts in time: a refresh only within its window. */
    private static boolean resendInWindow(HttpRequest request, Policy policy, Duration delay) {
        return !isRefresh(request.method(), request.uri().getPath())
                || refreshResendInWindow(Duration.ofNanos(System.nanoTime() - policy.startedNanos), delay);
    }

    /**
     * Whether a refresh resend that waits the delay first, the elapsed time after the first attempt, still starts
     * within {@link #REFRESH_RETRY_WINDOW} of it.
     *
     * @param elapsed time since the refresh's first attempt
     * @param delay   the wait before the resend
     * @return true when the resend may be sent
     */
    public static boolean refreshResendInWindow(Duration elapsed, Duration delay) {
        return elapsed.plus(delay).compareTo(REFRESH_RETRY_WINDOW) <= 0;
    }

    private static <T> CompletableFuture<HttpResponse<T>> dispatch(HttpClient client, Attempt state,
            HttpResponse.BodyHandler<T> handler) {
        // A request's timeout is the longest time without progress, not a deadline for the whole exchange
        Duration idle = state.idleTimeout;
        if (idle == null) {
            return client instanceof AttemptSender
                    ? ((AttemptSender) client).sendAttempt(state, handler)
                    : client.sendAsync(state.getRequest(), handler);
        }
        IdleWatch watch = new IdleWatch(idle);
        state.request = watch.watched(state.getRequest());
        state.tracker = watch;
        HttpResponse.BodyHandler<T> watched = watch.watched(handler);
        return watch.guard(client instanceof AttemptSender
                ? ((AttemptSender) client).sendAttempt(state, watched)
                : client.sendAsync(state.getRequest(), watched));
    }

    private static <T> CompletableFuture<HttpResponse<T>> retryAfter(HttpClient client, Attempt state,
            HttpResponse.BodyHandler<T> handler, Policy policy, int retryCount, String failure, Duration delay) {
        policy.logger.logRetry(retryMessage(retryCount + 1, policy.config.getMaxRetries(), failure,
                delay.toMillis()));
        return CompletableFuture.supplyAsync(() -> null, policy.waiter.after(delay))
                .thenCompose(ignored -> attempt(client, state, handler, policy, retryCount + 1));
    }

    /**
     * The retry message every SDK emits, word for word.
     *
     * @param attempt    the retry about to be made, from 1
     * @param maxRetries the retry limit
     * @param failure    the HTTP status, {@code timeout} or {@code network error}
     * @param delayMs    the wait before the retry, in milliseconds
     * @return the message
     */
    public static String retryMessage(int attempt, int maxRetries, String failure, long delayMs) {
        return "[Capsara SDK] Retry " + attempt + "/" + maxRetries + " for " + failure + " - waiting "
                + delayMs + "ms";
    }

    /** Receives each exchange an attempt starts, so that an attempt that times out can abort it. */
    @FunctionalInterface
    public interface ExchangeTracker {
        /**
         * Record an exchange the attempt started.
         *
         * @param exchange the future the HTTP client returned for the exchange
         */
        void started(CompletableFuture<?> exchange);
    }

    /** One logical request across its retries: the request to send next and whether its token was refreshed. */
    public static final class Attempt {
        private volatile HttpRequest request;
        private volatile boolean refreshed;
        private volatile ExchangeTracker tracker = exchange -> { };
        private final Duration idleTimeout;

        /**
         * Starts tracking a request. Its timeout, when it has one, becomes the idle timeout of each attempt.
         *
         * @param request the request as first built
         */
        public Attempt(HttpRequest request) {
            this.request = request;
            this.idleTimeout = request.timeout().filter(t -> !t.isZero() && !t.isNegative()).orElse(null);
        }

        public HttpRequest getRequest() {
            return request;
        }

        public boolean isRefreshed() {
            return refreshed;
        }

        /**
         * Where the current attempt records the exchanges it starts. A client that sends an attempt as more than
         * one exchange reads it once, when the attempt begins, and hands it every exchange it starts.
         *
         * @return the tracker of the current attempt
         */
        public ExchangeTracker tracker() {
            return tracker;
        }

        /**
         * Record the token refresh; later retries send the rebuilt request and never refresh again.
         *
         * @param rebuilt request carrying the new token
         */
        public void markRefreshed(HttpRequest rebuilt) {
            this.request = rebuilt;
            this.refreshed = true;
        }
    }

    /** A client that sends one attempt of a retried request and may update its state. */
    public interface AttemptSender {
        /**
         * Send the attempt's current request.
         *
         * @param attempt the request's retry state
         * @param handler response body handler
         * @param <T>     response body type
         * @return the response
         */
        <T> CompletableFuture<HttpResponse<T>> sendAttempt(Attempt attempt, HttpResponse.BodyHandler<T> handler);
    }

    /**
     * Whether a status is retried.
     *
     * @param status HTTP status
     * @return true for 429 and 503
     */
    public static boolean isRetryableStatus(int status) {
        return status == 429 || status == 503;
    }

    /**
     * Whether an answer is a block that does not say when it ends: TOO_MANY_FAILURES with no wait in the
     * Retry-After header or the body. A retry would only be blocked again, so the request fails at once.
     *
     * @param answer the parsed answer
     * @return true for such a block
     */
    static boolean isUnendingBlock(ApiError answer) {
        return answer.getStatusCode() == 429 && TOO_MANY_FAILURES.equals(answer.getCode())
                && answer.getRetryDelay() == null;
    }

    /**
     * Whether a transport failure is retried, for a request whose path is not known. Same as
     * {@link #isRetryableFailure(Throwable, String, String)} with no path.
     *
     * @param cause  the failure, unwrapped
     * @param method HTTP method of the request
     * @return true when the policy retries the failure
     */
    public static boolean isRetryableFailure(Throwable cause, String method) {
        return isRetryableFailure(cause, method, null);
    }

    /**
     * Whether a transport failure is retried. A request that never reached the server (a refused connection, a
     * host that cannot be found or reached) is retried on every method. One the server may have processed (a
     * reset or closed connection, a body that broke off, a timeout) is retried only when repeating it changes
     * nothing: GET; DELETE, whose repeat answers the first delete's success; and the token refresh and the audit
     * entry, whose resend carries the same Idempotency-Key and gets the first outcome. Any other POST creates or
     * rotates something, so it is not repeated.
     *
     * @param cause  the failure, unwrapped
     * @param method HTTP method of the request
     * @param path   path of the request URL, may be null
     * @return true when the policy retries the failure; false for TLS failures, cancellation and anything else
     */
    public static boolean isRetryableFailure(Throwable cause, String method, String path) {
        for (Throwable t = cause; t != null; t = t.getCause()) {
            if (t instanceof SSLException) {
                return false;
            }
        }
        boolean repeatable = "GET".equalsIgnoreCase(method) || "DELETE".equalsIgnoreCase(method)
                || isRefresh(method, path) || isAuditEntry(method, path);
        // A connect timeout counts as a timeout, whatever it holds
        if (cause instanceof HttpTimeoutException) {
            return repeatable;
        }
        for (Throwable t = cause; t != null && t != t.getCause(); t = t.getCause()) {
            if (isUnsent(t)) {
                return true;
            }
        }
        for (Throwable t = cause; t != null && t != t.getCause(); t = t.getCause()) {
            if (isNetworkDrop(t)) {
                return repeatable;
            }
        }
        return false;
    }

    private static boolean isRefresh(String method, String path) {
        return "POST".equalsIgnoreCase(method) && path != null && path.endsWith(REFRESH_PATH);
    }

    private static boolean isAuditEntry(String method, String path) {
        return "POST".equalsIgnoreCase(method) && path != null && AUDIT_ENTRY_PATH.matcher(path).matches();
    }

    private static boolean isUnsent(Throwable t) {
        if (t instanceof ConnectException || t instanceof UnknownHostException || t instanceof NoRouteToHostException
                || t instanceof PortUnreachableException) {
            return true;
        }
        return t instanceof IOException && containsAny(t.getMessage(), UNSENT_MESSAGES);
    }

    private static boolean isNetworkDrop(Throwable t) {
        if (t instanceof SocketException || t instanceof EOFException) {
            return true;
        }
        return t instanceof IOException && containsAny(t.getMessage(), DROP_MESSAGES);
    }

    private static boolean containsAny(String message, String[] markers) {
        if (message == null) {
            return false;
        }
        String lower = message.toLowerCase(Locale.ROOT);
        for (String marker : markers) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Delay before the next attempt.
     *
     * @param config     retry configuration
     * @param hint       server hint, may be null
     * @param retryCount retries made so far
     * @return the server hint, kept within zero and the maximum delay, else exponential backoff
     */
    public static Duration delay(RetryConfig config, Duration hint, int retryCount) {
        if (hint != null) {
            if (hint.isNegative()) {
                return Duration.ZERO;
            }
            return hint.compareTo(config.getMaxDelay()) > 0 ? config.getMaxDelay() : hint;
        }
        return backoff(config, retryCount);
    }

    /**
     * Whether the server asks for a longer wait than the maximum delay. Such an answer is not retried: the
     * request fails at once with it.
     *
     * @param config retry configuration
     * @param hint   server hint, may be null
     * @return true when there is a hint and it is longer than the maximum delay
     */
    public static boolean isHintBeyondMaxDelay(RetryConfig config, Duration hint) {
        return hint != null && hint.compareTo(config.getMaxDelay()) > 0;
    }

    /**
     * Exponential backoff with up to 30% jitter, capped at the maximum delay.
     *
     * @param config     retry configuration
     * @param retryCount retries made so far
     * @return the delay
     */
    public static Duration backoff(RetryConfig config, int retryCount) {
        // The delay doubles on each retry
        long base = (long) (config.getBaseDelay().toMillis() * Math.pow(2, retryCount));
        long jitter = (long) (ThreadLocalRandom.current().nextDouble() * 0.3 * base);
        Duration total = Duration.ofMillis(base + jitter);
        return total.compareTo(config.getMaxDelay()) > 0 ? config.getMaxDelay() : total;
    }

    /**
     * Strip future wrappers from a failure.
     *
     * @param error the failure
     * @return the underlying cause
     */
    public static Throwable unwrap(Throwable error) {
        Throwable cause = error;
        while ((cause instanceof CompletionException || cause instanceof ExecutionException)
                && cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }

    private static String bodyText(Object body) {
        if (body instanceof String) {
            return (String) body;
        }
        if (body instanceof byte[]) {
            return new String((byte[]) body, StandardCharsets.UTF_8);
        }
        return null;
    }
}
