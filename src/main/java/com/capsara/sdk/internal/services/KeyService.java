package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.crypto.JsonText;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.RetryExecutor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.PartyKey;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/** Party key management for fetching public keys. */
public final class KeyService {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    /** Server cap on ids per party-keys request. */
    static final int MAX_IDS_PER_REQUEST = 500;

    private final String baseUrl;
    private final Supplier<String> tokenSupplier;
    private final HttpTimeoutConfig timeout;
    private final String userAgent;
    private final RetryExecutor retryExecutor;

    /**
     * Constructs a KeyService with the specified configuration.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retry             retry configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public KeyService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                      HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
                      ConcurrencyConfig concurrencyConfig) {
        this(httpClient, baseUrl, tokenSupplier, timeout, retry, userAgent, concurrencyConfig, SdkLogger.silent());
    }

    /**
     * Constructs a KeyService that reports retries through a logger.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retry             retry configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     * @param logger            receives retry messages when its retry logging is on
     */
    public KeyService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                      HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
                      ConcurrencyConfig concurrencyConfig, SdkLogger logger) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.tokenSupplier = tokenSupplier;
        this.timeout = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        this.userAgent = userAgent;
        this.retryExecutor = new RetryExecutor(httpClient,
                retry != null ? retry : RetryConfig.defaults(), concurrencyConfig,
                error -> SdkAccess.errors().fromApiError(error), CapsaraException::networkError, logger);
    }

    /**
     * Fetch party keys (with delegates), one request per 500 distinct ids, sent in sequence.
     *
     * @param partyIds array of party IDs
     * @return one party key per party ID across every request, delegate links merged, in first-seen order
     */
    public CompletableFuture<PartyKey[]> fetchPartyKeysAsync(String[] partyIds) {
        List<String> distinct = new ArrayList<>(new LinkedHashSet<>(Arrays.asList(partyIds)));
        CompletableFuture<Map<String, PartyKey>> all = CompletableFuture.completedFuture(new LinkedHashMap<>());
        for (int start = 0; start < Math.max(distinct.size(), 1); start += MAX_IDS_PER_REQUEST) {
            String[] chunk = distinct.subList(start, Math.min(start + MAX_IDS_PER_REQUEST, distinct.size()))
                    .toArray(new String[0]);
            all = all.thenCompose(collected -> fetchChunkAsync(chunk).thenApply(keys -> {
                for (PartyKey key : keys) {
                    collected.merge(key.getId(), key, KeyService::mergePartyKey);
                }
                return collected;
            }));
        }
        return all.thenApply(keys -> keys.values().toArray(new PartyKey[0]));
    }

    private static PartyKey mergePartyKey(PartyKey existing, PartyKey next) {
        LinkedHashSet<String> actingFor = new LinkedHashSet<>();
        if (existing.getIsDelegate() != null) {
            actingFor.addAll(Arrays.asList(existing.getIsDelegate()));
        }
        if (next.getIsDelegate() != null) {
            actingFor.addAll(Arrays.asList(next.getIsDelegate()));
        }
        if (actingFor.isEmpty()) {
            if (existing.getIsDelegate() == null && next.getIsDelegate() != null) {
                existing.setIsDelegate(next.getIsDelegate());
            }
            return existing;
        }
        existing.setIsDelegate(actingFor.toArray(new String[0]));
        return existing;
    }

    private CompletableFuture<PartyKey[]> fetchChunkAsync(String[] partyIds) {
        try {
            PartyIdsRequest requestBody = new PartyIdsRequest();
            requestBody.ids = partyIds;
            String jsonBody = OBJECT_MAPPER.writeValueAsString(requestBody);

            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/party/keys"))
                    .timeout(timeout.getApiTimeout())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));

            HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier);

            return retryExecutor.sendWithRetryBytes(builder.build(), response -> readPartyKeys(response.body()));
        } catch (Exception e) {
            return CompletableFuture.failedFuture(
                    new CapsaraException("Failed to serialize request body", "INVALID_REQUEST", 0, null, null));
        }
    }

    /** Message of the INVALID_RESPONSE for a party keys body that is not the server's shape; same text in every SDK. */
    public static final String INVALID_PARTY_KEYS_RESPONSE_MESSAGE =
            "The server returned an unexpected party keys response body.";

    /** A fault inside a party's public key bundle is that bundle's error; anywhere else it is the response's. */
    private static String faultCode(List<Object> path) {
        return path.size() >= 3 && "parties".equals(path.get(0)) && path.get(1) instanceof Integer
                && "publicKeyBundle".equals(path.get(2))
                ? Suite.INVALID_PUBLIC_KEY
                : Suite.VALIDATION_ERROR;
    }

    /**
     * Read a party keys response body.
     *
     * <p>The body holds public key bundles, so the SDK parses the bytes itself: a member name that appears
     * twice is refused, never silently resolved to one of the two values. The body is then what the server
     * sends, an object whose {@code parties} lists records with a non-empty string {@code id}, a
     * {@code publicKeyBundle}, a non-empty string {@code fingerprint} and an optional {@code isDelegate}
     * list of party ids, or the whole answer is refused: nothing is dropped silently, and the fingerprint
     * a sender could compute is never used in place of a missing one. Whether a bundle is valid, and
     * whether a fingerprint is its fingerprint, is checked by the builder before it wraps to it.
     *
     * @param body the response body
     * @return the party key records, in answer order
     * @throws CapsaraException INVALID_RESPONSE, with no details, for a body or a record that is not the
     *                          server's shape, bytes that are not valid UTF-8 included; the code of the
     *                          object that holds it for a duplicate member name or an unpaired surrogate
     */
    public static PartyKey[] readPartyKeys(byte[] body) {
        // A body that is not valid UTF-8 is not what the server sends, like one that is not JSON
        String text = body == null ? null : StrictJson.decodeUtf8(body);
        if (text == null) {
            throw invalidResponse();
        }
        Object root;
        try {
            root = JsonText.parse(text, KeyService::faultCode);
        } catch (SuiteException e) {
            throw SdkAccess.errors().fromSuite(e, null);
        } catch (StrictJson.NotJsonException e) {
            throw invalidResponse();
        }
        if (!(root instanceof Map)) {
            throw invalidResponse();
        }
        Object received = ((Map<?, ?>) root).get("parties");
        if (!(received instanceof List)) {
            throw invalidResponse();
        }
        // One record per party: an id that appears twice makes the whole answer unreadable
        Set<Object> seenIds = new HashSet<>();
        for (Object party : (List<?>) received) {
            if (!isPartyKey(party) || !seenIds.add(((Map<?, ?>) party).get("id"))) {
                throw invalidResponse();
            }
        }
        try {
            return OBJECT_MAPPER.treeToValue(StrictJson.toJsonNode(received), PartyKey[].class);
        } catch (Exception e) {
            throw invalidResponse();
        }
    }

    private static boolean isPartyKey(Object value) {
        if (!(value instanceof Map)) {
            return false;
        }
        Map<?, ?> party = (Map<?, ?>) value;
        Object delegate = party.get("isDelegate");
        boolean delegateOk = delegate == null;
        if (delegate instanceof List) {
            delegateOk = true;
            for (Object principal : (List<?>) delegate) {
                delegateOk &= principal instanceof String;
            }
        }
        Object bundle = party.get("publicKeyBundle");
        return isNonEmptyText(party.get("id"))
                && bundle != null && bundle != StrictJson.NULL
                && isNonEmptyText(party.get("fingerprint"))
                && delegateOk;
    }

    private static boolean isNonEmptyText(Object value) {
        return value instanceof String && !((String) value).isEmpty();
    }

    private static CapsaraException invalidResponse() {
        return new CapsaraException(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0, null, null);
    }

    private static final class PartyIdsRequest {
        @JsonProperty("ids")
        public String[] ids;
    }
}
