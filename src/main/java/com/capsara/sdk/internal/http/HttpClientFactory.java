package com.capsara.sdk.internal.http;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkVersion;
import com.capsara.sdk.internal.json.JsonMapper;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/** Factory for creating configured HTTP clients. */
public final class HttpClientFactory {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    private HttpClientFactory() {
    }

    /**
     * Creates an HTTP client with the given timeout configuration. Every SDK speaks HTTP/1.1 only, never
     * follows a redirect (a 3xx is an answer like any other), and takes its proxy from the environment as
     * {@link EnvironmentProxySelector} describes.
     */
    public static HttpClient create(HttpTimeoutConfig timeout) {
        return builder(timeout).build();
    }

    /** Creates an HTTP client for blob storage downloads, set up as {@link #create} sets up an API client. */
    public static HttpClient createForBlob(HttpTimeoutConfig timeout) {
        return builder(timeout).build();
    }

    // The other SDKs close a pooled connection after 60 seconds unused, before the API server closes it
    // after 72. The JDK's client has no such setting per client: only the JVM-wide system property
    // jdk.httpclient.keepalive.timeout sets it, which a library leaves to the application (see the README).
    private static HttpClient.Builder builder(HttpTimeoutConfig timeout) {
        return HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(connectTimeout(timeout))
                .followRedirects(HttpClient.Redirect.NEVER)
                .proxy(EnvironmentProxySelector.fromEnvironment());
    }

    private static Duration connectTimeout(HttpTimeoutConfig timeout) {
        return (timeout != null ? timeout : HttpTimeoutConfig.defaults()).getConnectTimeout();
    }

    public static ObjectMapper getObjectMapper() {
        return OBJECT_MAPPER;
    }

    /**
     * Adds the headers every request to the Capsara API carries: {@code User-Agent} (when one is configured),
     * {@code X-SDK-Version}, and {@code Authorization} when the supplier yields a token.
     *
     * @param builder       the request under construction
     * @param userAgent     the full User-Agent value, may be null or empty
     * @param tokenSupplier supplies the bearer token, may be null or yield null
     * @return the same builder
     */
    public static HttpRequest.Builder addStandardHeaders(HttpRequest.Builder builder, String userAgent,
            Supplier<String> tokenSupplier) {
        if (userAgent != null && !userAgent.isEmpty()) {
            builder.header("User-Agent", userAgent);
        }
        builder.header("X-SDK-Version", SdkVersion.VERSION);
        builder.setHeader("Accept", "application/json");

        String token = tokenSupplier != null ? tokenSupplier.get() : null;
        if (token != null && !token.isEmpty()) {
            builder.header("Authorization", "Bearer " + token);
        }
        return builder;
    }

    /** Builds an authenticated POST request with JSON body serialization. */
    public static HttpRequest buildPostRequest(String url, Object body,
            Supplier<String> tokenSupplier, String userAgent, Duration timeout) {
        try {
            String json = OBJECT_MAPPER.writeValueAsString(body);

            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .POST(HttpRequest.BodyPublishers.ofString(json))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json");

            if (timeout != null) {
                builder.timeout(timeout);
            }

            return addStandardHeaders(builder, userAgent, tokenSupplier).build();
        } catch (Exception e) {
            throw new CapsaraException("Failed to serialize request body", e);
        }
    }

    /**
     * Run a send under the request semaphore.
     *
     * @param send   starts the request once a permit is held
     * @param config concurrency limits
     * @param <T>    response body type
     * @return the response
     */
    public static <T> CompletableFuture<HttpResponse<T>> sendAsyncWithLimit(
            Supplier<CompletableFuture<HttpResponse<T>>> send,
            ConcurrencyConfig config) {

        Semaphore sem = config.getRequestSemaphore();
        // Only a permit that was acquired is given back: an interrupted wait got none
        AtomicBoolean held = new AtomicBoolean();

        return CompletableFuture.runAsync(() -> {
            try {
                sem.acquire();
                held.set(true);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new CompletionException(e);
            }
        }, config.getResponseExecutor())
                .thenCompose(v -> send.get())
                .whenComplete((response, ex) -> {
                    if (held.getAndSet(false)) {
                        sem.release();
                    }
                });
    }
}
