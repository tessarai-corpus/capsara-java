package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraAccountException;
import com.capsara.sdk.internal.crypto.JsonText;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.RetryExecutor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.KeyHistoryEntry;
import com.capsara.sdk.models.KeyRotationResult;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.PublicKeyInfo;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Account management service for key rotation and account operations. */
public final class AccountService {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    private final String baseUrl;
    private final Supplier<String> tokenSupplier;
    private final HttpTimeoutConfig timeout;
    private final String userAgent;
    private final RetryExecutor retryExecutor;

    /**
     * Constructs an AccountService with the specified configuration.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public AccountService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                          HttpTimeoutConfig timeout, String userAgent, ConcurrencyConfig concurrencyConfig) {
        this(httpClient, baseUrl, tokenSupplier, timeout, null, userAgent, concurrencyConfig);
    }

    /**
     * Constructs an AccountService with a retry configuration.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retry             retry configuration, null for defaults
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public AccountService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                          HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
                          ConcurrencyConfig concurrencyConfig) {
        this(httpClient, baseUrl, tokenSupplier, timeout, retry, userAgent, concurrencyConfig, SdkLogger.silent());
    }

    /**
     * Constructs an AccountService that reports retries through a logger.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retry             retry configuration, null for defaults
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     * @param logger            receives retry messages when its retry logging is on
     */
    public AccountService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                          HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
                          ConcurrencyConfig concurrencyConfig, SdkLogger logger) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.tokenSupplier = tokenSupplier;
        this.timeout = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        this.userAgent = userAgent;
        this.retryExecutor = new RetryExecutor(httpClient, retry != null ? retry : RetryConfig.defaults(),
                concurrencyConfig, CapsaraAccountException::fromApiError, CapsaraAccountException::networkError,
                logger);
    }

    /**
     * Get current active public key; failures throw rather than report no key.
     *
     * @return current public key info, or null if the party has no key
     */
    public CompletableFuture<PublicKeyInfo> getCurrentPublicKeyAsync() {
        HttpRequest request = buildGetRequest("/api/account/key");

        return retryExecutor.sendWithRetryBytes(request, response -> {
            KeyResponse result = parseKeyResponse(response.body());
            if (result.publicKeyBundle == null) {
                return null;
            }

            PublicKeyInfo info = new PublicKeyInfo();
            info.setPublicKeyBundle(result.publicKeyBundle);
            info.setKeyFingerprint(result.publicKeyFingerprint != null ? result.publicKeyFingerprint : "");
            info.setActive(true);
            return info;
        });
    }

    /**
     * Register a public key bundle as this party's key, replacing the current one.
     *
     * @param publicKeyBundle the public key bundle from key bundle generation
     * @param fingerprint     its fingerprint; the server recomputes it and refuses a mismatch
     * @param reason          optional reason for key rotation
     * @return updated public key info
     */
    public CompletableFuture<PublicKeyInfo> addPublicKeyAsync(PublicKeyBundle publicKeyBundle, String fingerprint,
            String reason) {
        try {
            AddKeyRequest requestBody = new AddKeyRequest();
            requestBody.publicKeyBundle = publicKeyBundle;
            requestBody.publicKeyFingerprint = fingerprint;
            requestBody.reason = reason != null && !reason.isEmpty() ? reason : null;

            String jsonBody = OBJECT_MAPPER.writeValueAsString(requestBody);
            HttpRequest request = buildPostRequest("/api/account/key", jsonBody);

            return retryExecutor.sendWithRetryBytes(request, response -> {
                KeyResponse result = parseKeyResponse(response.body());
                PublicKeyInfo info = new PublicKeyInfo();
                info.setPublicKeyBundle(result.publicKeyBundle != null ? result.publicKeyBundle : publicKeyBundle);
                info.setKeyFingerprint(
                        result.publicKeyFingerprint != null
                                ? result.publicKeyFingerprint : fingerprint);
                info.setCreatedAt(OffsetDateTime.now(ZoneOffset.UTC).toString());
                info.setActive(true);
                return info;
            });
        } catch (Exception e) {
            return CompletableFuture.failedFuture(new CapsaraAccountException("Failed to serialize request body",
                    "ACCOUNT_ERROR", 0, null, null));
        }
    }

    /**
     * Get keys this party rotated away from, newest first (current key excluded).
     *
     * @return historical keys
     */
    public CompletableFuture<KeyHistoryEntry[]> getKeyHistoryAsync() {
        HttpRequest request = buildGetRequest("/api/account/key/history");

        return retryExecutor.sendWithRetry(request, response -> {
            KeyHistoryResponse result = parse(response.body(), KeyHistoryResponse.class);
            return result.keyHistory != null ? result.keyHistory : new KeyHistoryEntry[0];
        });
    }

    /**
     * Rotate key: generate a new key bundle and register its public key bundle.
     *
     * @return new key bundle and updated server info
     */
    public CompletableFuture<KeyRotationResult> rotateKeyAsync() {
        return rotateKeyAsync(null, null);
    }

    /**
     * Rotate key, handing the new key bundle to the caller before its public key bundle is registered.
     *
     * @param onKeyBundleGenerated receives the new key bundle before the request; if it throws, nothing is sent
     * @return new key bundle and updated server info
     */
    public CompletableFuture<KeyRotationResult> rotateKeyAsync(Consumer<GeneratedKeyBundle> onKeyBundleGenerated) {
        return rotateKeyAsync(onKeyBundleGenerated, null);
    }

    /**
     * Rotate key, handing the new key bundle to the caller before its public key bundle is registered. The
     * whole bundle is replaced; capsas already received stay wrapped to the earlier bundle.
     *
     * @param onKeyBundleGenerated receives the new key bundle before the request; if it throws, nothing is sent
     * @param reason               rotation reason recorded in key history, may be null
     * @return new key bundle and updated server info
     */
    public CompletableFuture<KeyRotationResult> rotateKeyAsync(Consumer<GeneratedKeyBundle> onKeyBundleGenerated,
            String reason) {
        return KeyGenerator.generateKeyBundleAsync()
                .thenCompose(keyBundle -> {
                    if (onKeyBundleGenerated != null) {
                        onKeyBundleGenerated.accept(keyBundle);
                    }
                    return addPublicKeyAsync(keyBundle.getPublicKeyBundle(), keyBundle.getPublicKeyFingerprint(),
                            reason)
                            .thenApply(serverInfo -> {
                                KeyRotationResult result = new KeyRotationResult();
                                result.setKeyBundle(keyBundle);
                                result.setServerInfo(serverInfo);
                                return result;
                            });
                });
    }

    /** A fault inside the public key bundle of a key response is that bundle's error. */
    private static String keyResponseFaultCode(List<Object> path) {
        return !path.isEmpty() && "publicKeyBundle".equals(path.get(0))
                ? Suite.INVALID_PUBLIC_KEY
                : Suite.VALIDATION_ERROR;
    }

    /**
     * A key response, read as bytes and parsed by the SDK itself: it holds a public key bundle, so a member
     * name that appears twice is refused, never silently resolved to one of the two values.
     */
    private static KeyResponse parseKeyResponse(byte[] body) {
        // A body that is not valid UTF-8 is not what the server sends, like one that is not JSON
        String text = body == null ? null : StrictJson.decodeUtf8(body);
        if (text == null) {
            throw CapsaraAccountException.invalidResponse(null);
        }
        Object root;
        try {
            root = JsonText.parse(text, AccountService::keyResponseFaultCode);
        } catch (SuiteException e) {
            throw new CapsaraAccountException(e.getMessage(), e.getCode(), 0, null, null);
        } catch (StrictJson.NotJsonException e) {
            throw CapsaraAccountException.invalidResponse(text);
        }
        if (!(root instanceof Map)) {
            throw CapsaraAccountException.invalidResponse(text);
        }
        try {
            return OBJECT_MAPPER.treeToValue(StrictJson.toJsonNode(root), KeyResponse.class);
        } catch (Exception e) {
            throw CapsaraAccountException.invalidResponse(text);
        }
    }

    private static <T> T parse(String body, Class<T> type) {
        JsonNode root;
        try {
            root = OBJECT_MAPPER.readTree(body);
        } catch (Exception e) {
            throw CapsaraAccountException.invalidResponse(body);
        }
        if (root == null || !root.isObject()) {
            throw CapsaraAccountException.invalidResponse(body);
        }
        try {
            return OBJECT_MAPPER.treeToValue(root, type);
        } catch (Exception e) {
            throw CapsaraAccountException.invalidResponse(body);
        }
    }

    private HttpRequest buildGetRequest(String path) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getRequestTimeout())
                .GET();

        return HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();
    }

    private HttpRequest buildPostRequest(String path, String jsonBody) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getRequestTimeout())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));

        return HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();
    }

    private static final class KeyResponse {
        @JsonProperty("publicKeyBundle")
        public PublicKeyBundle publicKeyBundle;

        @JsonProperty("publicKeyFingerprint")
        public String publicKeyFingerprint;
    }

    private static final class AddKeyRequest {
        @JsonProperty("publicKeyBundle")
        public PublicKeyBundle publicKeyBundle;

        @JsonProperty("publicKeyFingerprint")
        public String publicKeyFingerprint;

        @JsonProperty("reason")
        public String reason;
    }

    private static final class KeyHistoryResponse {
        @JsonProperty("keyHistory")
        public KeyHistoryEntry[] keyHistory;
    }
}
