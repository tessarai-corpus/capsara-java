package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraAccountException;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.crypto.JsonText;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.RetryExecutor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.internal.utils.RawCapsaShape;
import com.capsara.sdk.internal.utils.ResponseShapes;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.KeyHistoryEntry;
import com.capsara.sdk.models.KeyRotationResult;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.PublicKeyInfo;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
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
                concurrencyConfig, error -> SdkAccess.errors().accountFromApiError(error),
                CapsaraAccountException::networkError, logger);
    }

    /**
     * Get current active public key; failures throw rather than report no key.
     *
     * @return current public key info, or null if the party has no key
     */
    public CompletableFuture<PublicKeyInfo> getCurrentPublicKeyAsync() {
        HttpRequest request = buildGetRequest("/api/account/key");

        return retryExecutor.sendWithRetryBytes(request, response -> {
            Map<?, ?> root = parseKeyResponse(response.body());
            // Only an absent or null bundle means the account has no key
            Object bundle = root.get("publicKeyBundle");
            if (bundle == null || bundle == StrictJson.NULL) {
                return null;
            }
            return keyInfoOf(root);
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
        // SECURITY: what is sent is the bundle as it was given, so anything that is not a valid public
        // key bundle is refused before any request. A private key bundle given here never leaves.
        try {
            KeyBundles.validatePublicBundle(publicKeyBundle == null ? null : publicKeyBundle.toMap());
        } catch (SuiteException e) {
            return CompletableFuture.failedFuture(
                    new CapsaraAccountException(e.getMessage(), e.getCode(), 0, null, null));
        }
        try {
            AddKeyRequest requestBody = new AddKeyRequest();
            requestBody.publicKeyBundle = publicKeyBundle;
            requestBody.publicKeyFingerprint = fingerprint;
            requestBody.reason = reason != null && !reason.isEmpty() ? reason : null;

            String jsonBody = OBJECT_MAPPER.writeValueAsString(requestBody);
            HttpRequest request = buildPostRequest("/api/account/key", jsonBody);

            // The result is what the server answered, never what was sent
            return retryExecutor.sendWithRetryBytes(request, response -> keyInfoOf(parseKeyResponse(response.body())));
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
            // A fault in any entry fails the whole history: nothing is dropped or read as empty
            Object root = parseObject(response.body());
            requireShape(root, ResponseShapes.KEY_HISTORY);
            try {
                return OBJECT_MAPPER.treeToValue(OBJECT_MAPPER.valueToTree(root), KeyHistoryResponse.class)
                        .keyHistory;
            } catch (Exception e) {
                throw CapsaraAccountException.invalidResponse(response.body());
            }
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
    private static Map<?, ?> parseKeyResponse(byte[] body) {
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
        return (Map<?, ?>) root;
    }

    /**
     * A key answer as the SDK's result: its members are checked against the table, then its bundle is
     * validated. The server does not send when the key was registered, so createdAt is empty text.
     */
    private static PublicKeyInfo keyInfoOf(Map<?, ?> root) {
        requireShape(root, ResponseShapes.PUBLIC_KEY);
        Object bundle = root.get("publicKeyBundle");
        PublicKeyBundle parsed;
        try {
            KeyBundles.validatePublicBundle(bundle);
            parsed = OBJECT_MAPPER.treeToValue(StrictJson.toJsonNode(bundle), PublicKeyBundle.class);
        } catch (SuiteException e) {
            throw new CapsaraAccountException(e.getMessage(), e.getCode(), 0, null, null);
        } catch (Exception e) {
            throw CapsaraAccountException.invalidResponse(null);
        }
        PublicKeyInfo info = new PublicKeyInfo();
        info.setPublicKeyBundle(parsed);
        info.setKeyFingerprint((String) root.get("publicKeyFingerprint"));
        info.setCreatedAt("");
        info.setActive(true);
        return info;
    }

    /** Refuses an answer that breaks a rule of the table, naming the first member at fault. */
    private static void requireShape(Object root, String[] table) {
        String member = RawCapsaShape.shapeFault(root, table);
        if (member != null) {
            throw new CapsaraAccountException(ResponseShapes.INVALID_ACCOUNT_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0,
                    ResponseShapes.malformed(member), null);
        }
    }

    /** The body as plain maps and lists; anything but an object is INVALID_RESPONSE. */
    private static Object parseObject(String body) {
        Object root;
        try {
            root = OBJECT_MAPPER.readValue(body, Object.class);
        } catch (Exception e) {
            throw CapsaraAccountException.invalidResponse(body);
        }
        if (!(root instanceof Map)) {
            throw CapsaraAccountException.invalidResponse(body);
        }
        return root;
    }

    private HttpRequest buildGetRequest(String path) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getApiTimeout())
                .GET();

        return HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();
    }

    private HttpRequest buildPostRequest(String path, String jsonBody) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getApiTimeout())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));

        return HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();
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
