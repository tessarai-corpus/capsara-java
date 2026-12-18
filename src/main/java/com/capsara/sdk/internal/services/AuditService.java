package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraAuditException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.IdempotencyKey;
import com.capsara.sdk.internal.http.RetryExecutor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.utils.CapsaIds;
import com.capsara.sdk.internal.utils.RawCapsaShape;
import com.capsara.sdk.internal.utils.ResponseShapes;
import com.capsara.sdk.internal.utils.OnBehalfOfWire;
import com.capsara.sdk.internal.utils.PartyIds;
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
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/** Audit trail service for audit entry operations. */
public final class AuditService {

    /** The most bytes the details of an audit entry may take as compact UTF-8 JSON; the server's limit. */
    private static final int MAX_AUDIT_DETAILS_BYTES = 2048;

    /** Message of the VALIDATION_ERROR for audit details over the limit; the server's text. */
    public static final String AUDIT_DETAILS_TOO_LARGE_MESSAGE =
            "details must not exceed 2KB (2048 bytes) when serialized as UTF-8 JSON";

    /** The deepest nesting of objects and arrays the server stores in audit details; the top level is 1. */
    private static final int MAX_AUDIT_DETAILS_DEPTH = 8;

    /** Message of the VALIDATION_ERROR for audit details nested too deep; the server's text. */
    public static final String AUDIT_DETAILS_TOO_DEEP_MESSAGE = "details must not nest deeper than 8 levels";

    /** Message of the VALIDATION_ERROR for an audit details key the database cannot store; the server's text. */
    public static final String AUDIT_DETAILS_KEY_MESSAGE =
            "details keys must not start with \"$\" or contain \".\" or a NUL character";

    /** Message of the VALIDATION_ERROR for audit details with no JSON form; the same text in every SDK. */
    public static final String AUDIT_DETAILS_NOT_SERIALIZABLE_MESSAGE = "Cannot serialize audit details.";

    /** The highest audit page the server serves. */
    private static final int MAX_AUDIT_PAGE = 10_000;

    /** Message of the VALIDATION_ERROR for an audit page outside 1 to 10000. */
    public static final String AUDIT_PAGE_MESSAGE = "page must be a whole number from 1 to 10000";

    /** The most audit entries the server answers on one page. */
    private static final int MAX_AUDIT_LIMIT = 500;

    /** Message of the VALIDATION_ERROR for an audit limit outside 1 to 500. */
    public static final String AUDIT_LIMIT_MESSAGE = "limit must be a whole number from 1 to 500";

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
                concurrencyConfig, error -> SdkAccess.errors().auditFromApiError(error),
                CapsaraAuditException::networkError, logger);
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
        // A party filter that is set names a party
        if (filters != null && filters.getParty() != null && PartyIds.problem(filters.getParty()) != null) {
            return CompletableFuture.failedFuture(PartyIds.problem(filters.getParty()));
        }
        // The server serves pages 1 to 10000
        if (filters != null && filters.getPage() != null
                && (filters.getPage() < 1 || filters.getPage() > MAX_AUDIT_PAGE)) {
            return CompletableFuture.failedFuture(CapsaraException.validationError(AUDIT_PAGE_MESSAGE, null));
        }
        // and at most 500 entries a page
        if (filters != null && filters.getLimit() != null
                && (filters.getLimit() < 1 || filters.getLimit() > MAX_AUDIT_LIMIT)) {
            return CompletableFuture.failedFuture(CapsaraException.validationError(AUDIT_LIMIT_MESSAGE, null));
        }
        String queryString = buildQueryString(filters);
        String url = queryString.isEmpty()
                ? String.format("/api/capsas/%s/audit", capsaId)
                : String.format("/api/capsas/%s/audit?%s", capsaId, queryString);

        return retryExecutor.sendWithRetry(buildGetRequest(url), response -> {
            // The answer is read against the shared table: a fault anywhere fails the whole page
            Object root;
            try {
                root = OBJECT_MAPPER.readValue(response.body(), Object.class);
            } catch (JsonProcessingException | IllegalArgumentException e) {
                root = null;
            }
            if (!(root instanceof Map)) {
                throw new CapsaraAuditException(ResponseShapes.INVALID_AUDIT_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0,
                        null, response.body());
            }
            String member = RawCapsaShape.shapeFault(root, ResponseShapes.AUDIT_ENTRIES);
            if (member != null) {
                throw new CapsaraAuditException(ResponseShapes.INVALID_AUDIT_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0,
                        ResponseShapes.malformed(member), response.body());
            }
            try {
                GetAuditEntriesResponse result = OBJECT_MAPPER.treeToValue(OBJECT_MAPPER.valueToTree(root),
                        GetAuditEntriesResponse.class);
                return result != null ? result : new GetAuditEntriesResponse();
            } catch (JsonProcessingException | IllegalArgumentException e) {
                throw new CapsaraAuditException(ResponseShapes.INVALID_AUDIT_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0,
                        null, response.body());
            }
        });
    }

    /**
     * Create audit entry for a capsa.
     *
     * @param capsaId capsa ID
     * @param entry   audit entry request
     * @return the success member of the server's answer; false when the answer has none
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
     * @return the success member of the server's answer; false when the answer has none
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
        if (entry.getDetails() != null) {
            String detailsProblem = detailsProblem(entry.getDetails());
            if (detailsProblem != null) {
                return CompletableFuture.failedFuture(CapsaraException.validationError(detailsProblem, null));
            }
        }
        CapsaraException onBehalfOfProblem = OnBehalfOfWire.problem(onBehalfOf);
        if (onBehalfOfProblem == null) {
            onBehalfOfProblem = OnBehalfOfWire.attributionProblem(onBehalfOf, entry.getAction());
        }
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
                    for (String partyId : onBehalfOf.getPartyIds()) {
                        list.add(partyId);
                    }
                }
            }
            jsonBody = OBJECT_MAPPER.writeValueAsString(body);
        } catch (JsonProcessingException | IllegalArgumentException e) {
            // The cause is not passed on: its text can quote the caller's value
            return CompletableFuture.failedFuture(
                    CapsaraException.validationError(AUDIT_DETAILS_NOT_SERIALIZABLE_MESSAGE, null));
        }
        String url = String.format("/api/capsas/%s/audit", capsaId);
        // One key for this entry, on the request itself, so every resend of it carries the same key and a resend
        // after a lost answer gets the entry already written rather than a second one
        return retryExecutor.sendWithRetry(buildPostRequest(url, jsonBody, IdempotencyKey.newKey()),
                response -> statedSuccess(response.body()));
    }

    /**
     * Why these details are refused, or null: they have no JSON form (an object no serializer writes, or one
     * that holds itself), they are over 2048 bytes as the server counts them (compact JSON in UTF-8), or the
     * server could not store them, for their nesting or one of their keys.
     */
    private static String detailsProblem(Map<String, Object> details) {
        Nesting nesting = new Nesting();
        if (nesting.holdsItself(details)) {
            return AUDIT_DETAILS_NOT_SERIALIZABLE_MESSAGE;
        }
        try {
            if (OBJECT_MAPPER.writeValueAsBytes(details).length > MAX_AUDIT_DETAILS_BYTES) {
                return AUDIT_DETAILS_TOO_LARGE_MESSAGE;
            }
            return auditDetailsShapeProblem(OBJECT_MAPPER.valueToTree(details));
        } catch (JsonProcessingException | IllegalArgumentException e) {
            // Details too deep to write are refused for their depth
            return nesting.deep ? AUDIT_DETAILS_TOO_DEEP_MESSAGE : AUDIT_DETAILS_NOT_SERIALIZABLE_MESSAGE;
        }
    }

    /** A walk of details before anything serializes them, never deeper than the depth the server stores. */
    private static final class Nesting {
        private final Set<Object> open = Collections.newSetFromMap(new IdentityHashMap<>());
        /** Whether the walk met an object or array below that depth. */
        private boolean deep;

        /** Whether an object or array within that depth holds itself. */
        private boolean holdsItself(Object value) {
            Iterable<?> children;
            if (value instanceof Map) {
                children = ((Map<?, ?>) value).values();
            } else if (value instanceof Collection) {
                children = (Collection<?>) value;
            } else if (value instanceof Object[]) {
                children = Arrays.asList((Object[]) value);
            } else if (value instanceof JsonNode && ((JsonNode) value).isContainerNode()) {
                children = (JsonNode) value;
            } else {
                return false;
            }
            if (open.contains(value)) {
                return true;
            }
            if (open.size() >= MAX_AUDIT_DETAILS_DEPTH) {
                deep = true;
                return false;
            }
            open.add(value);
            for (Object child : children) {
                if (holdsItself(child)) {
                    return true;
                }
            }
            open.remove(value);
            return false;
        }
    }

    /**
     * Why the server would not store these details, or null: the first problem found walking them in
     * order, as the server walks them. An object or array deeper than 8 levels, or an object key that
     * starts with "$" or holds "." or a NUL character.
     *
     * @param details the details as a JSON tree, as they are sent
     * @return the server's message for the first problem, or null when there is none
     */
    public static String auditDetailsShapeProblem(JsonNode details) {
        return walkDetails(details, 1);
    }

    private static String walkDetails(JsonNode value, int depth) {
        if (value == null || !value.isContainerNode()) {
            return null;
        }
        if (depth > MAX_AUDIT_DETAILS_DEPTH) {
            return AUDIT_DETAILS_TOO_DEEP_MESSAGE;
        }
        if (value.isArray()) {
            for (JsonNode item : value) {
                String problem = walkDetails(item, depth + 1);
                if (problem != null) {
                    return problem;
                }
            }
            return null;
        }
        Iterator<Map.Entry<String, JsonNode>> fields = value.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            String key = field.getKey();
            if (key.startsWith("$") || key.contains(".") || key.indexOf(0) >= 0) {
                return AUDIT_DETAILS_KEY_MESSAGE;
            }
            String problem = walkDetails(field.getValue(), depth + 1);
            if (problem != null) {
                return problem;
            }
        }
        return null;
    }

    /** The success member of an audit write's answer; false when it is missing or not a boolean. */
    private static boolean statedSuccess(String responseBody) {
        if (responseBody == null) {
            return false;
        }
        try {
            JsonNode root = OBJECT_MAPPER.readTree(responseBody);
            if (root == null || !root.isObject()) {
                return false;
            }
            JsonNode success = root.get("success");
            return success != null && success.isBoolean() && success.booleanValue();
        } catch (JsonProcessingException e) {
            return false;
        }
    }

    private HttpRequest buildGetRequest(String path) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getApiTimeout())
                .GET();

        return HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();
    }

    private HttpRequest buildPostRequest(String path, String jsonBody, String idempotencyKey) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getApiTimeout())
                .header("Content-Type", "application/json")
                .header(IdempotencyKey.HEADER, idempotencyKey)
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
