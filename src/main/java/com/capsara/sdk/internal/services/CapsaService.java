package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.RetryExecutor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.utils.CapsaIds;
import com.capsara.sdk.internal.utils.RawCapsaShape;
import com.capsara.sdk.internal.utils.OnBehalfOfWire;
import com.capsara.sdk.internal.utils.PartyIds;
import com.capsara.sdk.internal.utils.Rfc3339;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.CapsaListResponse;
import com.capsara.sdk.models.CapsaSummary;
import com.capsara.sdk.models.CursorPagination;
import com.capsara.sdk.models.OnBehalfOf;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/** Capsa CRUD operations service. */
public final class CapsaService {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    private final String baseUrl;
    private final Supplier<String> tokenSupplier;
    private final HttpTimeoutConfig timeout;
    private final String userAgent;
    private final ConcurrencyConfig concurrencyConfig;
    private final RetryExecutor retryExecutor;

    /**
     * Constructs a CapsaService with the specified configuration.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retryConfig       retry configuration for 503/429 errors
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public CapsaService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                        HttpTimeoutConfig timeout, RetryConfig retryConfig, String userAgent,
                        ConcurrencyConfig concurrencyConfig) {
        this(httpClient, baseUrl, tokenSupplier, timeout, retryConfig, userAgent, concurrencyConfig,
                SdkLogger.silent());
    }

    /**
     * Constructs a CapsaService that reports retries through a logger.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retryConfig       retry configuration for 503/429 errors
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     * @param logger            receives retry messages when its retry logging is on
     */
    public CapsaService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                        HttpTimeoutConfig timeout, RetryConfig retryConfig, String userAgent,
                        ConcurrencyConfig concurrencyConfig, SdkLogger logger) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.tokenSupplier = tokenSupplier;
        this.timeout = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        this.userAgent = userAgent;
        this.concurrencyConfig = concurrencyConfig;
        this.retryExecutor = new RetryExecutor(httpClient,
                retryConfig != null ? retryConfig : RetryConfig.defaults(), concurrencyConfig,
                error -> SdkAccess.errors().capsaFromApiError(error), CapsaraCapsaException::networkError, logger);
    }

    /**
     * Get capsa by ID (encrypted), without verifying or decrypting it.
     *
     * @param capsaId capsa ID
     * @return encrypted capsa; a 2xx body that is not a JSON object fails with INVALID_RESPONSE
     */
    public CompletableFuture<Capsa> getCapsaAsync(String capsaId) {
        return getCapsaAsync(capsaId, null);
    }

    /**
     * Get capsa by ID (encrypted), without verifying or decrypting it.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf for a delegate: whom this open is for, or null
     * @return encrypted capsa; a 2xx body that is not a JSON object fails with INVALID_RESPONSE
     */
    public CompletableFuture<Capsa> getCapsaAsync(String capsaId, OnBehalfOf onBehalfOf) {
        return fetchCapsaAsync(capsaId, onBehalfOf)
                .thenApply(fetched -> {
                    // The record is handed out as it is, so it must at least be what the server writes
                    RawCapsaShape.check(fetched.getCapsa(), capsaId);
                    Capsa capsa = CapsaDecryptor.toCapsa(fetched.getCapsa(), capsaId);
                    // The text the server sent, kept beside the members for storing and verifying later
                    SdkAccess.results().setJson(capsa, fetched.getText());
                    return capsa;
                });
    }

    /** A fetched capsa as parsed JSON, and for a delegate the recipients the server recorded the open for. */
    public static final class FetchedCapsa {
        private final Object capsa;
        private final List<String> recordedFor;
        private final String text;
        private final List<DownloadItem> downloads;

        FetchedCapsa(Object capsa, List<String> recordedFor, String text, List<DownloadItem> downloads) {
            this.capsa = capsa;
            this.recordedFor = recordedFor;
            this.text = text;
            this.downloads = downloads;
        }

        /** @return the download item of each file in the capsa's file order; null when none were asked for */
        public List<DownloadItem> getDownloads() {
            return downloads;
        }

        /** @return the response body as text, exactly as the server sent it */
        public String getText() {
            return text;
        }

        /** @return the parsed capsa object */
        public Object getCapsa() {
            return capsa;
        }

        /** @return the recipients the open was recorded for; null when the server did not state it */
        public List<String> getRecordedFor() {
            return recordedFor;
        }
    }

    /**
     * Get capsa by ID as its parsed JSON, for verification.
     *
     * @param capsaId capsa ID
     * @return the parsed capsa object. The response is read as bytes and parsed by the SDK itself, so that
     *     bytes that are not valid UTF-8, a member name that appears twice and an unpaired surrogate are
     *     refused with the code of the object that holds them instead of being silently repaired.
     */
    public CompletableFuture<Object> getParsedCapsaAsync(String capsaId) {
        return fetchCapsaAsync(capsaId, null).thenApply(FetchedCapsa::getCapsa);
    }

    /**
     * Get capsa by ID as its parsed JSON, with whom the server recorded the open for.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf for a delegate: whom this open is for, or null; checked before any request
     * @return the parsed capsa object and the recorded recipients
     */
    public CompletableFuture<FetchedCapsa> fetchCapsaAsync(String capsaId, OnBehalfOf onBehalfOf) {
        return fetchCapsaAsync(capsaId, onBehalfOf, false);
    }

    private CompletableFuture<FetchedCapsa> fetchCapsaAsync(String capsaId, OnBehalfOf onBehalfOf,
            boolean withDownloads) {
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem == null) {
            idProblem = OnBehalfOfWire.problem(onBehalfOf);
        }
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        String query = OnBehalfOfWire.query(onBehalfOf, true);
        if (withDownloads) {
            query = query.isEmpty() ? "?downloads=true" : query + "&downloads=true";
        }
        HttpRequest request = buildGetRequest("/api/capsas/" + capsaId + query);

        return retryExecutor.sendWithRetryBytes(request, response -> {
            Object capsa = CapsaDecryptor.parseCapsaBody(response.body(), capsaId);
            if (!(capsa instanceof java.util.Map)) {
                throw CapsaraCapsaException.invalidResponse(capsaId);
            }
            // For a delegate, the server states whom it recorded this open for next to the capsa. It is not
            // part of the capsa, so it is taken off before the capsa is verified or bound to its model.
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> members = (java.util.Map<String, Object>) capsa;
            boolean stated = members.containsKey("onBehalfOf");
            Object value = members.remove("onBehalfOf");
            List<DownloadItem> downloads = null;
            if (withDownloads) {
                // The items are checked against the files the answer lists before anything is decrypted
                Object listed = members.remove("downloads");
                List<String> fileIds = DownloadItem.fileIdsOf(members.get("files"));
                if (fileIds == null) {
                    throw malformedAnswer(capsaId, "files");
                }
                downloads = DownloadItem.itemsOf(listed, fileIds);
                if (downloads == null) {
                    throw malformedAnswer(capsaId, "downloads");
                }
            }
            try {
                if (stated && value == null) {
                    throw new IllegalArgumentException("onBehalfOf is null");
                }
                return new FetchedCapsa(capsa, OnBehalfOfWire.recorded(value),
                        new String(response.body(), java.nio.charset.StandardCharsets.UTF_8), downloads);
            } catch (IllegalArgumentException e) {
                throw CapsaraCapsaException.invalidResponse(capsaId);
            }
        });
    }

    /**
     * Get capsa by ID as its parsed JSON with a download item for each file, checked against the files it lists.
     * The server records the open and a download of every file it gives a link for in the same write.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf for a delegate: whom this open is for, or null; checked before any request
     * @return the parsed capsa object, the recorded recipients and the download items in the capsa's file order;
     *     download items that are not what the server sends fail with INVALID_RESPONSE
     */
    public CompletableFuture<FetchedCapsa> fetchCapsaWithDownloadsAsync(String capsaId, OnBehalfOf onBehalfOf) {
        return fetchCapsaAsync(capsaId, onBehalfOf, true);
    }

    /**
     * List capsas with cursor-based pagination.
     *
     * @param filters query filters
     * @return paginated capsa list
     */
    public CompletableFuture<CapsaListResponse> listCapsasAsync(CapsaListFilters filters) {
        // The server reads the three date filters as RFC 3339 only; every SDK refuses anything else
        // before the request, with VALIDATION_ERROR and the shared rule
        if (filters != null) {
            String[][] dateFilters = {
                {"startDate", filters.getStartDate()},
                {"endDate", filters.getEndDate()},
                {"expiringBefore", filters.getExpiringBefore()},
            };
            for (String[] filter : dateFilters) {
                if (filter[1] != null && !Rfc3339.isValid(filter[1])) {
                    return CompletableFuture.failedFuture(CapsaraException.validationError(
                            "Invalid " + filter[0] + ": " + filter[1] + ". " + Rfc3339.RULE, null));
                }
            }
            // A creator filter that is set names a party
            if (filters.getCreatedBy() != null && PartyIds.problem(filters.getCreatedBy()) != null) {
                return CompletableFuture.failedFuture(PartyIds.problem(filters.getCreatedBy()));
            }
        }
        String queryString = buildQueryString(filters);
        String url = queryString.isEmpty() ? "/api/capsas" : "/api/capsas?" + queryString;

        HttpRequest request = buildGetRequest(url);

        return retryExecutor.sendWithRetry(request, response -> toListResponse(readObject(response.body()), filters));
    }

    /**
     * The list body as the server sends it: {@code capsas} is an array of
     * items with string {@code id}, {@code createdAt} and {@code creator} (status and expiresAt optional);
     * {@code pagination}, when present, is an object whose fields have their types. Anything else is a
     * malformed server response and fails the whole call with INVALID_RESPONSE, in every SDK alike:
     * nothing is dropped or defaulted silently.
     */
    private static CapsaListResponse toListResponse(JsonNode root, CapsaListFilters filters) {
        if (root == null) {
            throw CapsaraCapsaException.invalidListResponse();
        }
        String member = RawCapsaShape.listFault(OBJECT_MAPPER.convertValue(root, Object.class));
        if (member != null) {
            Map<String, Object> details = new HashMap<>();
            details.put("reason", "MALFORMED_CAPSA");
            details.put("member", member);
            throw new CapsaraCapsaException(CapsaraCapsaException.INVALID_LIST_RESPONSE_MESSAGE,
                    "INVALID_RESPONSE", 0, details, null);
        }
        JsonNode page = root.get("pagination");
        if (page != null && !page.isNull() && !isPagination(page)) {
            throw CapsaraCapsaException.invalidListResponse();
        }

        CapsaListResponse data;
        try {
            data = JsonMapper.forCapsaModels().treeToValue(root, CapsaListResponse.class);
        } catch (Exception e) {
            throw CapsaraCapsaException.invalidListResponse();
        }

        CapsaListResponse result = new CapsaListResponse();
        result.setCapsas(data.getCapsas() != null ? data.getCapsas() : new CapsaSummary[0]);

        // One rule in every SDK: a missing or null pagination, or a null field inside it, counts as
        // absent (defaults apply, the caller's limit is kept)
        CursorPagination pagination = new CursorPagination();
        JsonNode limit = page != null ? page.get("limit") : null;
        if (limit != null && limit.isNumber()) {
            // Already checked integral and within int range
            pagination.setLimit((int) limit.doubleValue());
        } else if (filters != null && filters.getLimit() != null) {
            pagination.setLimit(filters.getLimit());
        }
        if (page != null && page.isObject()) {
            JsonNode hasMore = page.get("hasMore");
            pagination.setHasMore(hasMore != null && hasMore.isBoolean() && hasMore.asBoolean());
            pagination.setNextCursor(textOrNull(page.get("nextCursor")));
            pagination.setPrevCursor(textOrNull(page.get("prevCursor")));
        }
        result.setPagination(pagination);
        return result;
    }

    /** INVALID_RESPONSE for an open answer whose member is not what the server sends. */
    private static CapsaraCapsaException malformedAnswer(String capsaId, String member) {
        Map<String, Object> details = new java.util.LinkedHashMap<>();
        details.put("capsaId", capsaId);
        details.putAll(com.capsara.sdk.internal.utils.ResponseShapes.malformed(member));
        return new CapsaraCapsaException("The server returned an unexpected response body for capsa "
                + capsaId + ".", "INVALID_RESPONSE", 0, details, null);
    }

    private static String textOrNull(JsonNode node) {
        return node != null && node.isTextual() ? node.asText() : null;
    }

    private static boolean isOptionalText(JsonNode node) {
        return node == null || node.isNull() || node.isTextual();
    }

    /**
     * The pagination the server sends. A null field counts as absent; a limit that is not a non-negative
     * integer, or any other field of the wrong type, is not the server's shape.
     */
    private static boolean isPagination(JsonNode page) {
        JsonNode limit = page.get("limit");
        JsonNode hasMore = page.get("hasMore");
        return page.isObject()
                && (limit == null || limit.isNull() || isPaginationLimit(limit))
                && (hasMore == null || hasMore.isNull() || hasMore.isBoolean())
                && isOptionalText(page.get("nextCursor"))
                && isOptionalText(page.get("prevCursor"));
    }

    /**
     * A pagination limit is a JSON number with an integral value in [0, 2147483647]: {@code 20.0} counts as
     * 20, while {@code 20.5}, a negative value and anything above the maximum are not the server's shape.
     * The same rule in every SDK.
     */
    private static boolean isPaginationLimit(JsonNode limit) {
        if (!limit.isNumber()) {
            return false;
        }
        double value = limit.doubleValue();
        return value == Math.rint(value) && value >= 0 && value <= Integer.MAX_VALUE;
    }

    private static JsonNode readObject(String body) {
        try {
            JsonNode root = OBJECT_MAPPER.readTree(body);
            return root != null && root.isObject() ? root : null;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Soft delete a capsa.
     *
     * @param capsaId capsa ID
     */
    public CompletableFuture<Void> deleteCapsaAsync(String capsaId) {
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        HttpRequest request = buildDeleteRequest("/api/capsas/" + capsaId);

        return retryExecutor.sendWithRetry(request, response -> (Void) null);
    }


    private HttpRequest buildGetRequest(String path) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getApiTimeout())
                .GET();

        return HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();
    }

    private HttpRequest buildDeleteRequest(String path) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(timeout.getApiTimeout())
                .DELETE();

        return HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();
    }

    private String buildQueryString(CapsaListFilters filters) {
        if (filters == null) {
            return "";
        }

        StringBuilder sb = new StringBuilder();

        appendParam(sb, "status", filters.getStatus() != null ? filters.getStatus().toApiString() : null);
        appendParam(sb, "createdBy", filters.getCreatedBy());
        appendParam(sb, "startDate", filters.getStartDate());
        appendParam(sb, "endDate", filters.getEndDate());
        appendParam(sb, "expiringBefore", filters.getExpiringBefore());
        if (filters.getLimit() != null) {
            appendParam(sb, "limit", filters.getLimit().toString());
        }
        appendParam(sb, "after", filters.getAfter());
        appendParam(sb, "before", filters.getBefore());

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
