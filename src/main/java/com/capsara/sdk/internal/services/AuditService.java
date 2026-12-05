package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraAuditException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.RetryExecutor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.utils.CapsaIds;
import com.capsara.sdk.internal.utils.OnBehalfOfWire;
import com.capsara.sdk.models.AuditActions;
import com.capsara.sdk.models.CreateAuditEntryRequest;
import com.capsara.sdk.models.GetAuditEntriesFilters;
import com.capsara.sdk.models.GetAuditEntriesResponse;
import com.capsara.sdk.models.OnBehalfOf;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/** Audit trail service for audit entry operations. */
public final class AuditService {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    private final String baseUrl;
    private final Supplier<String> tokenSupplier;
    private final HttpTimeoutConfig timeout;
    private final String userAgent;
    private final RetryExecutor retryExecutor;

    /**
     * Constructs an AuditService with the specified configuration.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public AuditService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                        HttpTimeoutConfig timeout, String userAgent, ConcurrencyConfig concurrencyConfig) {
        this(httpClient, baseUrl, tokenSupplier, timeout, null, userAgent, concurrencyConfig);
    }

    /**
     * Constructs an AuditService with a retry configuration.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retry             retry configuration, null for defaults
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public AuditService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                        HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
                        ConcurrencyConfig concurrencyConfig) {
        this(httpClient, baseUrl, tokenSupplier, timeout, retry, userAgent, concurrencyConfig, SdkLogger.silent());
    }

    /**
     * Constructs an AuditService that reports retries through a logger.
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
    public AuditService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                        HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
                        ConcurrencyConfig concurrencyConfig, SdkLogger logger) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.tokenSupplier = tokenSupplier;
        this.timeout = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        this.userAgent = userAgent;
        this.retryExecutor = new RetryExecutor(httpClient, retry != null ? retry : RetryConfig.defaults(),
                concurrencyConfig, CapsaraAuditException::fromApiError, CapsaraAuditException::networkError, logger);
    }

    /**
     * Get audit trail for a capsa.
     *
     * @param capsaId capsa ID
     * @param filters optional filters
     * @return paginated audit entries; an unreadable 2xx body gives an empty page
     */
    public CompletableFuture<GetAuditEntriesResponse> getAuditEntriesAsync(String capsaId,
                                                                            GetAuditEntriesFilters filters) {
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        String queryString = buildQueryString(filters);
        String url = queryString.isEmpty()
                ? String.format("/api/capsas/%s/audit", capsaId)
                : String.format("/api/capsas/%s/audit?%s", capsaId, queryString);

        return retryExecutor.sendWithRetry(buildGetRequest(url), response -> {
            try {
                JsonNode root = OBJECT_MAPPER.readTree(response.body());
                if (root == null || !root.isObject()) {
                    return new GetAuditEntriesResponse();
                }
                if (!root.path("pagination").isObject()) {
                    ((ObjectNode) root).remove("pagination");
                }
                GetAuditEntriesResponse result = OBJECT_MAPPER.treeToValue(root, GetAuditEntriesResponse.class);
                return result != null ? result : new GetAuditEntriesResponse();
            } catch (JsonProcessingException | IllegalArgumentException e) {
                return new GetAuditEntriesResponse();
            }
        });
    }

    /**
     * Create audit entry for a capsa.
     *
     * @param capsaId capsa ID
     * @param entry   audit entry request
     * @return true on success
     */
    public CompletableFuture<Boolean> createAuditEntryAsync(String capsaId, CreateAuditEntryRequest entry) {
        return createAuditEntryAsync(capsaId, entry, null);
    }

    /**
     * Create audit entry for a capsa, for a delegate that says whom the entry is for.
     *
     * @param capsaId    capsa ID
     * @param entry      audit entry request
     * @param onBehalfOf whom this entry is for, or null; checked before any request
     * @return true on success
     */
    public CompletableFuture<Boolean> createAuditEntryAsync(String capsaId, CreateAuditEntryRequest entry,
                                                             OnBehalfOf onBehalfOf) {
        // The ID is checked before any other argument, so a bad ID gives the same error whatever else is wrong
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        if (AuditActions.LOG.equals(entry.getAction())
                && (entry.getDetails() == null || entry.getDetails().isEmpty())) {
            return CompletableFuture.failedFuture(CapsaraAuditException.missingDetails());
        }
        CapsaraException onBehalfOfProblem = OnBehalfOfWire.problem(onBehalfOf);
        if (onBehalfOfProblem != null) {
            return CompletableFuture.failedFuture(onBehalfOfProblem);
        }

        String jsonBody;
        try {
            // onBehalfOf is sent as a list, or as onBehalfOfAll for all
            ObjectNode body = OBJECT_MAPPER.valueToTree(entry);
            if (onBehalfOf != null) {
                if (onBehalfOf.isAll()) {
                    body.put("onBehalfOfAll", true);
                } else {
                    com.fasterxml.jackson.databind.node.ArrayNode list = body.putArray("onBehalfOf");
                    for (String partyId : onBehalfOf.getParties()) {
                        list.add(partyId);
                    }
                }
            }
            jsonBody = OBJECT_MAPPER.writeValueAsString(body);
        } catch (JsonProcessingException e) {
            return CompletableFuture.failedFuture(new CapsaraAuditException(
                    "Failed to serialize audit entry", "AUDIT_ERROR", 0, null, null));
        }
        String url = String.format("/api/capsas/%s/audit", capsaId);
        return retryExecutor.sendWithRetry(buildPostRequest(url, jsonBody), response -> true);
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

    private String buildQueryString(GetAuditEntriesFilters filters) {
        if (filters == null) {
            return "";
        }

        StringBuilder sb = new StringBuilder();

        appendParam(sb, "action", filters.getAction());
        appendParam(sb, "party", filters.getParty());
        if (filters.getPage() != null) {
            appendParam(sb, "page", filters.getPage().toString());
        }
        if (filters.getLimit() != null) {
            appendParam(sb, "limit", filters.getLimit().toString());
        }

        return sb.toString();
    }

    private void appendParam(StringBuilder sb, String key, String value) {
        if (value == null) {
            return;
        }
        if (sb.length() > 0) {
            sb.append('&');
        }
        sb.append(URLEncoder.encode(key, StandardCharsets.UTF_8));
        sb.append('=');
        sb.append(URLEncoder.encode(value, StandardCharsets.UTF_8));
    }
}
