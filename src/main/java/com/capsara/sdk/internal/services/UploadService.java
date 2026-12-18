package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.builder.EncryptedFileData;
import com.capsara.sdk.exceptions.CapsaraAuthException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.http.ApiErrorParser;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.HttpRetry;
import com.capsara.sdk.internal.http.LimitedBodyHandler;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.upload.MultipartBuilder;
import com.capsara.sdk.internal.utils.Arguments;
import com.capsara.sdk.models.CreatedCapsa;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.SendFailure;
import com.capsara.sdk.models.SendResult;
import com.capsara.sdk.models.SystemLimits;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.IntToLongFunction;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/** Service for uploading capsas to the API. */
public final class UploadService {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    /** Server codes meaning our view of the party graph is stale: rebuild and retry. */
    private static final Set<String> STALE_PARTY_GRAPH_CODES =
            Set.of("KEYCHAIN_DELEGATES_MISMATCH", "KEYCHAIN_KEY_OUTDATED");

    /** Keychain rebuilds attempted per batch before giving up. */
    private static final int MAX_KEYCHAIN_REBUILDS = 1;

    /** A builder failed to build its capsa. */
    static final String BUILD_FAILED = "BUILD_FAILED";

    /** Fetching party keys or sending a request failed for a reason other than the transport. */
    static final String UPLOAD_FAILED = "UPLOAD_FAILED";

    /** The upload request timed out. */
    static final String UPLOAD_TIMEOUT = "UPLOAD_TIMEOUT";

    /** The send result body could not be read. */
    static final String INVALID_RESPONSE = "INVALID_RESPONSE";

    /** Used when the API does not advertise a request limit: the server's own default. */
    private static final long FALLBACK_MAX_REQUEST_SIZE = 2147483648L;

    /** No request is planned larger than this, whatever the server allows, so its body fits in one array. */
    static final long MAX_PLANNED_REQUEST_SIZE = 2000000000L;
    private static final long FALLBACK_MAX_REQUEST_FIELD_BYTES = 64L * 1024 * 1024;
    private static final int FALLBACK_MAX_FILES_PER_REQUEST = 500;

    private static final int FALLBACK_MAX_CAPSAS_PER_REQUEST = 500;

    private final String baseUrl;
    private final HttpClient httpClient;
    private final Supplier<String> tokenSupplier;
    private final KeyService keyService;
    private final int maxBatchSize;
    private final RetryConfig retryConfig;
    private final HttpTimeoutConfig timeout;
    private final String userAgent;
    private final ConcurrencyConfig concurrencyConfig;
    private final SdkLogger logger;

    /** Reads the API-advertised limits, so the client splits on the server's number. */
    private Supplier<SystemLimits> limitsSupplier;

    /** Reads the limits from the server again, past any cache. */
    private Supplier<SystemLimits> limitsRefresher;

    /**
     * Constructs an UploadService with the specified configuration.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param keyService        key service for fetching public keys
     * @param maxBatchSize      maximum batch size for capsas
     * @param retryConfig       retry configuration
     * @param timeout           timeout configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public UploadService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                         KeyService keyService, int maxBatchSize, RetryConfig retryConfig,
                         HttpTimeoutConfig timeout, String userAgent, ConcurrencyConfig concurrencyConfig) {
        this(httpClient, baseUrl, tokenSupplier, keyService, maxBatchSize, retryConfig, timeout, userAgent,
                concurrencyConfig, SdkLogger.silent());
    }

    /**
     * Constructs an UploadService that reports retries through a logger.
     *
     * @param httpClient        HTTP client for making requests
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param keyService        key service for fetching public keys
     * @param maxBatchSize      maximum batch size for capsas
     * @param retryConfig       retry configuration
     * @param timeout           timeout configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     * @param logger            receives retry messages when its retry logging is on
     */
    public UploadService(HttpClient httpClient, String baseUrl, Supplier<String> tokenSupplier,
                         KeyService keyService, int maxBatchSize, RetryConfig retryConfig,
                         HttpTimeoutConfig timeout, String userAgent, ConcurrencyConfig concurrencyConfig,
                         SdkLogger logger) {
        this.httpClient = httpClient;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.tokenSupplier = tokenSupplier;
        this.keyService = keyService;
        this.maxBatchSize = Math.max(maxBatchSize, 1);
        this.retryConfig = retryConfig != null ? retryConfig : RetryConfig.defaults();
        this.timeout = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        this.userAgent = userAgent;
        this.concurrencyConfig = concurrencyConfig;
        this.logger = logger != null ? logger : SdkLogger.silent();
    }

    /**
     * Supply the API-advertised limits, used to split requests on the same byte count
     * the server measures. Without one, a conservative default applies.
     *
     * @param limitsSupplier reads the current system limits
     */
    public void setLimitsSupplier(Supplier<SystemLimits> limitsSupplier) {
        this.limitsSupplier = limitsSupplier;
    }

    /**
     * Supply a way to read the limits from the server again. A request refused for its size or file
     * count makes a send read them once more, and plan its capsas again when they have been lowered.
     *
     * @param limitsRefresher reads the system limits past any cache
     */
    public void setLimitsRefresher(Supplier<SystemLimits> limitsRefresher) {
        this.limitsRefresher = limitsRefresher;
    }

    /**
     * Send capsas with automatic batch splitting.
     *
     * @param builders  array of CapsaBuilder instances
     * @param creatorId creator party ID
     * @return send result
     */
    public CompletableFuture<SendResult> sendCapsasAsync(CapsaBuilder[] builders, String creatorId) {
        CapsaraException missing = missingBuilder(builders);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        return CompletableFuture.supplyAsync(() -> {
            if (builders == null || builders.length == 0) {
                throw CapsaraException.validationError("No capsas provided to send", null);
            }

            if (builders.length > 500) {
                throw CapsaraException.validationError("Send limited to 500 capsas per request", null);
            }

            SystemLimits limits = null;
            RuntimeException limitsFailure = null;
            try {
                limits = limitsSupplier == null ? null : limitsSupplier.get();
            } catch (RuntimeException ex) {
                limitsFailure = ex;
            }
            int maxFilesPerRequest = effectiveFileLimit(limits == null ? null : limits.getMaxFilesPerRequest());
            int maxCapsasPerRequest = effectiveCapsaLimit(limits == null ? null : limits.getMaxCapsasPerRequest());

            for (int i = 0; i < builders.length; i++) {
                // A released builder has dropped what it held, so it is refused as released, not as empty
                SdkAccess.builders().requireNotReleased(builders[i]);
                if (builders[i].getRecipientIds().length == 0) {
                    throw CapsaraException.validationError(
                            String.format("Capsa at index %d has no recipient. Call addRecipient() "
                                    + "with the party this capsa is sent to.", i), Map.of("index", i));
                }
            }

            return sendInBalancedBatches(builders, creatorId, limits, limitsFailure, maxFilesPerRequest,
                    maxCapsasPerRequest);
        });
    }

    /**
     * The refusal of a builders array that holds a null, the same as for a missing array: VALIDATION_ERROR,
     * reason MISSING_ARGUMENT, argument {@code builders}.
     *
     * @param builders the builders, may be null
     * @return the refusal, or null when there is no null element
     */
    public static CapsaraException missingBuilder(CapsaBuilder[] builders) {
        if (builders != null) {
            for (CapsaBuilder builder : builders) {
                if (builder == null) {
                    return Arguments.problem("builders", null);
                }
            }
        }
        return null;
    }

    private SendResult sendInBalancedBatches(CapsaBuilder[] builders, String creatorId, SystemLimits limits,
            RuntimeException limitsFailure, int maxFilesPerRequest, int maxCapsasPerRequest) {
        int maxCapsas = Math.min(maxBatchSize, maxCapsasPerRequest);
        List<CapsaBuilder[]> chunks = new ArrayList<>();
        List<CapsaBuilder> currentChunk = new ArrayList<>();
        int currentChunkFileCount = 0;

        for (CapsaBuilder builder : builders) {
            int builderFileCount = builder.getFileCount();
            boolean wouldExceedCapsaLimit = currentChunk.size() >= maxCapsas;
            // A capsa over the file limit on its own goes in a batch by itself
            boolean wouldExceedFileLimit = currentChunkFileCount + builderFileCount > maxFilesPerRequest;

            if (!currentChunk.isEmpty() && (wouldExceedCapsaLimit || wouldExceedFileLimit)) {
                chunks.add(currentChunk.toArray(new CapsaBuilder[0]));
                currentChunk = new ArrayList<>();
                currentChunk.add(builder);
                currentChunkFileCount = builderFileCount;
            } else {
                currentChunk.add(builder);
                currentChunkFileCount += builderFileCount;
            }
        }

        if (!currentChunk.isEmpty()) {
            chunks.add(currentChunk.toArray(new CapsaBuilder[0]));
        }

        StringBuilder summary = new StringBuilder();
        int totalFiles = 0;
        for (CapsaBuilder[] chunk : chunks) {
            int chunkFiles = 0;
            for (CapsaBuilder builder : chunk) {
                chunkFiles += builder.getFileCount();
            }
            totalFiles += chunkFiles;
            summary.append(summary.length() == 0 ? "" : ", ").append(chunk.length).append("capsa/")
                    .append(chunkFiles).append("files");
        }
        logger.logRetry("[Capsara SDK] Smart auto-split: " + builders.length + " capsas (" + totalFiles
                + " files) -> " + chunks.size() + " batches (" + summary + ")");

        List<CreatedCapsa> created = new ArrayList<>();
        List<SendFailure> errors = new ArrayList<>();
        List<String> batchIds = new ArrayList<>();
        int offset = 0;
        int chunkNumber = 0;
        long maxRequestSize = effectiveLimit(limits == null ? null : limits.getMaxRequestSize(),
                FALLBACK_MAX_REQUEST_SIZE);
        long maxRequestFieldBytes = effectiveLimit(limits == null ? null : limits.getMaxRequestFieldBytes(),
                FALLBACK_MAX_REQUEST_FIELD_BYTES);
        SendLimits sendLimits = new SendLimits(
                new RequestLimits(maxRequestSize, maxRequestFieldBytes, maxFilesPerRequest, maxCapsasPerRequest));
        // A refusal every later request would get too: once one comes, nothing more is built or sent
        Throwable stop = null;

        for (CapsaBuilder[] chunk : chunks) {
            chunkNumber++;
            List<Pending> pending = new ArrayList<>();
            Set<String> allPartyIds = new HashSet<>();
            allPartyIds.add(creatorId);
            for (int i = 0; i < chunk.length; i++) {
                pending.add(new Pending(chunk[i], offset + i, null));
                Collections.addAll(allPartyIds, chunk[i].getRecipientIds());
            }
            offset += chunk.length;
            if (stop != null) {
                for (Pending p : pending) {
                    errors.add(failure(p.position, null, stop, UPLOAD_FAILED));
                }
                continue;
            }
            logger.logRetry("[Capsara SDK] Sending batch " + chunkNumber + "/" + chunks.size() + " ("
                    + chunk.length + " capsas, offset: " + (offset - chunk.length) + ")");
            String[] partyIds = allPartyIds.toArray(new String[0]);

            PartyKey[] partyKeys;
            try {
                partyKeys = keyService.fetchPartyKeysAsync(partyIds).join();
            } catch (RuntimeException ex) {
                for (Pending p : pending) {
                    errors.add(failure(p.position, null, ex, UPLOAD_FAILED));
                }
                logBatchFailure(chunkNumber, chunks.size(), ex);
                if (repeats(ex)) {
                    stop = ex;
                }
                continue;
            }

            List<Pending> built = buildAll(pending, partyKeys, errors);
            if (built.isEmpty()) {
                continue;
            }

            List<List<Pending>> groups;
            try {
                if (limitsFailure != null) {
                    throw limitsFailure;
                }
                groups = splitByRequestSize(built, creatorId, sendLimits.current);
            } catch (RuntimeException ex) {
                failAll(built, ex, errors);
                logBatchFailure(chunkNumber, chunks.size(), ex);
                continue;
            }

            if (groups.size() > 1) {
                logger.logRetry("[Capsara SDK] Batch " + chunkNumber + " split into " + groups.size()
                        + " requests to stay within the request size limit");
            }

            BatchPlan plan = new BatchPlan(creatorId, partyIds, partyKeys, chunkNumber, sendLimits);
            java.util.ArrayDeque<List<Pending>> queue = new java.util.ArrayDeque<>(groups);
            RequestLimits planned = sendLimits.current;
            for (List<Pending> group = queue.poll(); group != null; group = queue.poll()) {
                if (sendLimits.current != planned) {
                    // The requests still to send were planned before the limits were read again: they are
                    // planned again
                    planned = sendLimits.current;
                    queue.addFirst(group);
                    List<List<Pending>> replanned = new ArrayList<>();
                    for (List<Pending> rest : queue) {
                        replanned.addAll(splitByRequestSize(rest, creatorId, planned));
                    }
                    queue = new java.util.ArrayDeque<>(replanned);
                    continue;
                }
                if (stop != null) {
                    failAll(group, stop, errors);
                    continue;
                }
                try {
                    GroupOutcome outcome = sendGroup(group, plan, 0);
                    created.addAll(outcome.created);
                    errors.addAll(outcome.errors);
                    if (outcome.batchId != null) {
                        batchIds.add(outcome.batchId);
                    }
                    if (outcome.failure != null) {
                        logBatchFailure(chunkNumber, chunks.size(), outcome.failure);
                        if (repeats(outcome.failure)) {
                            stop = outcome.failure;
                        }
                    }
                } catch (RuntimeException ex) {
                    failAll(group, ex, errors);
                    logBatchFailure(chunkNumber, chunks.size(), ex);
                    if (repeats(ex)) {
                        stop = ex;
                    }
                }
            }

            logger.logRetry("[Capsara SDK] Batch " + chunkNumber + "/" + chunks.size() + " completed");
        }

        created.sort(Comparator.comparingInt(CreatedCapsa::getIndex));
        errors.sort(Comparator.comparingInt(SendFailure::getIndex));

        SendResult aggregated = new SendResult();
        aggregated.setBatchId(batchIds.isEmpty() ? "batch_" + System.currentTimeMillis() : batchIds.get(0));
        aggregated.setSuccessful(created.size());
        aggregated.setFailed(errors.size());
        aggregated.setCreated(created);
        aggregated.setErrors(errors.isEmpty() ? null : errors);

        logger.logRetry("[Capsara SDK] All batches completed: " + aggregated.getSuccessful() + "/"
                + builders.length + " succeeded, " + aggregated.getFailed() + "/" + builders.length + " failed");
        return aggregated;
    }

    private void logBatchFailure(int batchNumber, int batchCount, Throwable failure) {
        Throwable cause = failure;
        while (cause instanceof CompletionException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        logger.logRetry("[Capsara SDK] Batch " + batchNumber + "/" + batchCount + " failed: "
                + (cause.getMessage() != null ? cause.getMessage() : "Unknown error"));
    }

    /** A builder, its position in the caller's array, and its built capsa once built. */
    private static final class Pending {
        private final CapsaBuilder builder;
        private final int position;
        private final BuiltCapsa built;

        Pending(CapsaBuilder builder, int position, BuiltCapsa built) {
            this.builder = builder;
            this.position = position;
            this.built = built;
        }
    }

    /** Created and failed capsas reported for one request, indexed by caller position. */
    private static final class GroupOutcome {
        private final String batchId;
        private final List<CreatedCapsa> created;
        private final List<SendFailure> errors;
        /** The failure of the whole request after a rebuild, or null. */
        private final Throwable failure;

        GroupOutcome(String batchId, List<CreatedCapsa> created, List<SendFailure> errors) {
            this(batchId, created, errors, null);
        }

        GroupOutcome(String batchId, List<CreatedCapsa> created, List<SendFailure> errors, Throwable failure) {
            this.batchId = batchId;
            this.created = created;
            this.errors = errors;
            this.failure = failure;
        }
    }

    /**
     * Build each pending capsa, recording a failure for any that does not build.
     *
     * @param pending   capsas to build
     * @param partyKeys public keys of every party referenced
     * @param errors    receives a failure per capsa that did not build
     * @return the capsas that built
     */
    private static List<Pending> buildAll(List<Pending> pending, PartyKey[] partyKeys,
                                          List<SendFailure> errors) {
        List<Pending> built = new ArrayList<>();
        for (Pending p : pending) {
            try {
                built.add(new Pending(p.builder, p.position,
                        SdkAccess.builders().buildAsync(p.builder, partyKeys).join()));
            } catch (RuntimeException ex) {
                errors.add(failure(p.position, null, ex, BUILD_FAILED));
            }
        }
        return built;
    }

    /**
     * A per-capsa failure; an SDK exception keeps its own code.
     *
     * @param position     capsa position in the caller's array
     * @param packageId    built capsa id, may be null
     * @param error        the failure
     * @param fallbackCode code used when the failure is not an SDK exception
     * @return the failure entry
     */
    private static SendFailure failure(int position, String packageId, Throwable error,
                                                String fallbackCode) {
        Throwable cause = error instanceof CompletionException && error.getCause() != null
                ? error.getCause()
                : error;
        SendFailure sendError = new SendFailure();
        sendError.setIndex(position);
        sendError.setPackageId(packageId);
        boolean coded = cause instanceof CapsaraException;
        sendError.setCode(coded ? ((CapsaraException) cause).getCode() : fallbackCode);
        if (coded) {
            CapsaraException exception = (CapsaraException) cause;
            sendError.setDetails(exception.getDetails());
            Double retryAfter = exception.getRetryAfter();
            sendError.setRetryAfter(retryAfter == null ? null : (long) Math.ceil(retryAfter));
            sendError.setRequestId(exception.getRequestId());
        }
        sendError.setError(!coded && UPLOAD_FAILED.equals(fallbackCode)
                ? withoutSecrets(cause.getMessage())
                : cause.getMessage());
        return sendError;
    }

    private static final Pattern URL_TEXT = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*://\\S+");
    private static final Pattern BEARER_TEXT = Pattern.compile("(?i)bearer\\s+\\S+");

    /**
     * The message of an unexpected failure with every URL and bearer token taken out, so that a signed URL, a
     * query string or a token never reaches a send result.
     *
     * @param message the raw message, may be null
     * @return the message with each URL replaced by {@code [url]} and each bearer token by
     *     {@code Bearer [redacted]}
     */
    static String withoutSecrets(String message) {
        if (message == null) {
            return null;
        }
        String text = URL_TEXT.matcher(message).replaceAll("[url]");
        return BEARER_TEXT.matcher(text).replaceAll("Bearer [redacted]");
    }

    private static long encryptedSize(BuiltCapsa built) {
        long total = 0;
        for (EncryptedFileData file : built.getFiles()) {
            total += file.getData().length;
        }
        return total;
    }

    /**
     * UTF-8 byte length of a capsa's JSON form field, serialized as it is sent.
     *
     * @param capsa capsa upload data
     * @return bytes of the serialized field
     */
    static long jsonBytes(Object capsa) {
        try {
            return OBJECT_MAPPER.writeValueAsString(capsa).getBytes(StandardCharsets.UTF_8).length;
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize capsa metadata", e);
        }
    }

    /**
     * An advertised limit, or the fallback when it is missing or not positive.
     *
     * @param advertised value from the API, may be null
     * @param fallback   value used otherwise
     * @return the limit to apply
     */
    static long effectiveLimit(Long advertised, long fallback) {
        return advertised != null && advertised > 0 ? advertised : fallback;
    }

    /**
     * The advertised files-per-request limit, or 500 when it is missing or not positive.
     *
     * @param advertised value from the API, may be null
     * @return the file count limit to apply per request
     */
    static int effectiveFileLimit(Integer advertised) {
        return advertised != null && advertised > 0 ? advertised : FALLBACK_MAX_FILES_PER_REQUEST;
    }

    /**
     * The advertised capsas-per-request limit, or 500 when it is missing or not positive.
     *
     * @param advertised value from the API, may be null
     * @return the capsa count limit to apply per request
     */
    static int effectiveCapsaLimit(Integer advertised) {
        return advertised != null && advertised > 0 ? advertised : FALLBACK_MAX_CAPSAS_PER_REQUEST;
    }

    /**
     * Plan requests greedily in send order under the request byte and JSON field byte limits.
     *
     * @param jsonBytes            JSON field bytes per capsa
     * @param fileBytes            encrypted file bytes per capsa
     * @param maxRequestSize       maximum JSON plus file bytes per request
     * @param maxRequestFieldBytes maximum JSON field bytes per request
     * @return capsa indexes per request; a capsa over a limit on its own goes alone
     */
    static List<List<Integer>> planRequests(long[] jsonBytes, long[] fileBytes, long maxRequestSize,
            long maxRequestFieldBytes) {
        return planRequests(jsonBytes, fileBytes, count -> 0L, maxRequestSize, maxRequestFieldBytes);
    }

    /**
     * Plan requests greedily in send order, counting each request's metadata part in both budgets as the
     * server does, and never planning a request over {@link #MAX_PLANNED_REQUEST_SIZE} bytes.
     *
     * @param jsonBytes            JSON field bytes per capsa
     * @param fileBytes            encrypted file bytes per capsa
     * @param metadataBytes        bytes of the metadata part of a request that carries the given number of capsas
     * @param maxRequestSize       maximum field plus file bytes per request
     * @param maxRequestFieldBytes maximum field bytes per request, the metadata part included
     * @return capsa indexes per request; a capsa over a limit on its own goes alone
     */
    static List<List<Integer>> planRequests(long[] jsonBytes, long[] fileBytes, IntToLongFunction metadataBytes,
            long maxRequestSize, long maxRequestFieldBytes) {
        return planRequests(jsonBytes, fileBytes, new int[jsonBytes.length], metadataBytes,
                new RequestLimits(maxRequestSize, maxRequestFieldBytes, Integer.MAX_VALUE, Integer.MAX_VALUE));
    }

    /**
     * Plan requests greedily in send order, counting each request's metadata part in both budgets as the
     * server does, never planning a request over {@link #MAX_PLANNED_REQUEST_SIZE} bytes, and keeping each
     * request within the files the server takes in one request.
     *
     * @param jsonBytes     JSON field bytes per capsa
     * @param fileBytes     encrypted file bytes per capsa
     * @param fileCounts    files per capsa
     * @param metadataBytes bytes of the metadata part of a request that carries the given number of capsas
     * @param limits        the request budgets
     * @return capsa indexes per request; a capsa over a limit on its own goes alone
     */
    static List<List<Integer>> planRequests(long[] jsonBytes, long[] fileBytes, int[] fileCounts,
            IntToLongFunction metadataBytes, RequestLimits limits) {
        long maxRequestSize = limits.maxRequestSize;
        long maxRequestFieldBytes = limits.maxRequestFieldBytes;
        long sizeLimit = Math.min(maxRequestSize, MAX_PLANNED_REQUEST_SIZE);
        List<List<Integer>> plan = new ArrayList<>();
        List<Integer> current = new ArrayList<>();
        long requestCost = 0;
        long requestJson = 0;
        long requestFiles = 0;
        for (int i = 0; i < jsonBytes.length; i++) {
            long cost = jsonBytes[i] + fileBytes[i];
            // The metadata part grows with the count it states, so it is counted for the request as it would be
            long metadata = metadataBytes.applyAsLong(current.size() + 1);
            if (!current.isEmpty()
                    && (requestCost + cost + metadata > sizeLimit
                            || requestJson + jsonBytes[i] + metadata > maxRequestFieldBytes
                            || requestFiles + fileCounts[i] > limits.maxFilesPerRequest
                            || current.size() >= limits.maxCapsasPerRequest)) {
                plan.add(current);
                current = new ArrayList<>();
                requestCost = 0;
                requestJson = 0;
                requestFiles = 0;
            }
            current.add(i);
            requestCost += cost;
            requestJson += jsonBytes[i];
            requestFiles += fileCounts[i];
        }
        if (!current.isEmpty()) {
            plan.add(current);
        }
        return plan;
    }

    private static List<List<Pending>> splitByRequestSize(List<Pending> pairs, String creatorId,
            RequestLimits limits) {
        long[] json = new long[pairs.size()];
        long[] files = new long[pairs.size()];
        int[] fileCounts = new int[pairs.size()];
        for (int i = 0; i < pairs.size(); i++) {
            json[i] = jsonBytes(pairs.get(i).built.getCapsa());
            files[i] = encryptedSize(pairs.get(i).built);
            fileCounts[i] = pairs.get(i).built.getFiles().length;
        }
        List<List<Pending>> groups = new ArrayList<>();
        for (List<Integer> request : planRequests(json, files, fileCounts,
                count -> MultipartBuilder.metadataBytes(count, creatorId), limits)) {
            List<Pending> group = new ArrayList<>();
            for (int index : request) {
                group.add(pairs.get(index));
            }
            groups.add(group);
        }
        return groups;
    }

    /** The request budgets requests are planned to. */
    static final class RequestLimits {
        private final long maxRequestSize;
        private final long maxRequestFieldBytes;
        private final int maxFilesPerRequest;
        private final int maxCapsasPerRequest;

        RequestLimits(long maxRequestSize, long maxRequestFieldBytes, int maxFilesPerRequest,
                int maxCapsasPerRequest) {
            this.maxRequestSize = Math.min(maxRequestSize, MAX_PLANNED_REQUEST_SIZE);
            this.maxRequestFieldBytes = maxRequestFieldBytes;
            this.maxFilesPerRequest = maxFilesPerRequest;
            this.maxCapsasPerRequest = maxCapsasPerRequest;
        }

        static RequestLimits of(SystemLimits limits) {
            return new RequestLimits(
                    effectiveLimit(limits.getMaxRequestSize(), FALLBACK_MAX_REQUEST_SIZE),
                    effectiveLimit(limits.getMaxRequestFieldBytes(), FALLBACK_MAX_REQUEST_FIELD_BYTES),
                    effectiveFileLimit(limits.getMaxFilesPerRequest()),
                    effectiveCapsaLimit(limits.getMaxCapsasPerRequest()));
        }

        /**
         * Whether these allow less than {@code current} in any of their budgets.
         *
         * @param current the limits in use
         * @return true when any budget is smaller
         */
        boolean lowerThan(RequestLimits current) {
            return maxRequestSize < current.maxRequestSize
                    || maxRequestFieldBytes < current.maxRequestFieldBytes
                    || maxFilesPerRequest < current.maxFilesPerRequest
                    || maxCapsasPerRequest < current.maxCapsasPerRequest;
        }
    }

    /** The limits a send plans its requests to, and whether it has read them from the server again. */
    private static final class SendLimits {
        private RequestLimits current;
        private boolean refreshed;

        SendLimits(RequestLimits current) {
            this.current = current;
        }
    }

    /** What every request of one batch is sent with. */
    private static final class BatchPlan {
        private final String creatorId;
        private final String[] partyIds;
        private final PartyKey[] partyKeys;
        private final int batchNumber;
        private final SendLimits limits;

        BatchPlan(String creatorId, String[] partyIds, PartyKey[] partyKeys, int batchNumber, SendLimits limits) {
            this.creatorId = creatorId;
            this.partyIds = partyIds;
            this.partyKeys = partyKeys;
            this.batchNumber = batchNumber;
            this.limits = limits;
        }
    }

    /**
     * Read the limits again, once per send, after a request was refused for its size or file count.
     *
     * @param limits the send's limits, replaced when the server's are lower
     * @return whether the server's limits are now lower, so the capsas are planned again
     */
    private boolean lowerLimitsAfterRefusal(SendLimits limits) {
        if (limits.refreshed || limitsRefresher == null) {
            return false;
        }
        limits.refreshed = true;
        RequestLimits refreshed = RequestLimits.of(limitsRefresher.get());
        if (!refreshed.lowerThan(limits.current)) {
            return false;
        }
        limits.current = refreshed;
        return true;
    }

    /**
     * Assemble and send one group, rebuilding once if the party graph moved. The rebuilt capsas are planned
     * again, since a rebuilt keychain can be larger, and each request of that plan is sent.
     *
     * @param group    built capsas with their caller positions
     * @param plan     the enclosing batch
     * @param rebuilds how many rebuilds these capsas have had
     * @return created and failed capsas, indexed by caller position
     */
    private GroupOutcome sendGroup(List<Pending> group, BatchPlan plan, int rebuilds) {
        MultipartBuilder multipartBuilder = new MultipartBuilder();
        multipartBuilder.addMetadata(group.size(), plan.creatorId);
        for (int capsaIndex = 0; capsaIndex < group.size(); capsaIndex++) {
            BuiltCapsa builtCapsa = group.get(capsaIndex).built;
            multipartBuilder.addCapsaMetadata(builtCapsa.getCapsa(), capsaIndex);
            for (EncryptedFileData file : builtCapsa.getFiles()) {
                multipartBuilder.addFileBinary(file.getData(), file.getMetadata().getFileId());
            }
        }

        try {
            JsonNode body = sendRequestAsync(multipartBuilder.build(), multipartBuilder.getContentType()).join();
            return mapResponse(body, group);
        } catch (CompletionException e) {
            // The server may have lowered its limits since they were read: they are read again, once per
            // send, and the capsas are planned again to them
            if (rebuilds == 0 && isLimitRefusal(e) && lowerLimitsAfterRefusal(plan.limits)) {
                logger.logRetry("[Capsara SDK] Request refused as too large - the server's limits were lowered; "
                        + "rebuilding batch " + plan.batchNumber + " to the new limits");
                return rebuildAndSend(group, plan, plan.partyKeys, rebuilds);
            }
            if (!isStalePartyGraph(e) || rebuilds >= MAX_KEYCHAIN_REBUILDS) {
                if (rebuilds == 0) {
                    throw e;
                }
                // After a rebuild, a failure of the whole request is the failure of the capsas it carried,
                // under the IDs they were rebuilt with
                List<SendFailure> errors = new ArrayList<>();
                for (Pending p : group) {
                    errors.add(failure(p.position, p.built.getCapsa().getPackageId(), e, UPLOAD_FAILED));
                }
                return new GroupOutcome(null, new ArrayList<>(), errors, e);
            }
        }

        logger.logRetry("[Capsara SDK] Recipient keys or delegates changed during upload - "
                + "re-fetching party keys and rebuilding batch " + plan.batchNumber);
        PartyKey[] partyKeys = keyService.fetchPartyKeysAsync(plan.partyIds).join();
        return rebuildAndSend(group, plan, partyKeys, rebuilds);
    }

    /**
     * Build a group's capsas again with {@code partyKeys}, plan them to the send's current limits, and send
     * each request of that plan as a rebuilt request.
     *
     * @param group     built capsas with their caller positions
     * @param plan      the enclosing batch
     * @param partyKeys the keys the capsas are built for
     * @param rebuilds  how many rebuilds these capsas have had before this one
     * @return created and failed capsas, indexed by caller position
     */
    private GroupOutcome rebuildAndSend(List<Pending> group, BatchPlan plan, PartyKey[] partyKeys, int rebuilds) {
        // A capsa that does not rebuild keeps its own failure
        List<SendFailure> errors = new ArrayList<>();
        List<Pending> rebuilt = buildAll(group, partyKeys, errors);
        List<CreatedCapsa> created = new ArrayList<>();
        String batchId = null;
        Throwable failure = null;
        Throwable stop = null;
        if (!rebuilt.isEmpty()) {
            for (List<Pending> request : splitByRequestSize(rebuilt, plan.creatorId, plan.limits.current)) {
                if (stop != null) {
                    failAll(request, stop, errors);
                    continue;
                }
                GroupOutcome part = sendGroup(request, plan, rebuilds + 1);
                created.addAll(part.created);
                errors.addAll(part.errors);
                batchId = batchId != null ? batchId : part.batchId;
                if (part.failure != null) {
                    failure = part.failure;
                    if (repeats(part.failure)) {
                        stop = part.failure;
                    }
                }
            }
        }
        return new GroupOutcome(batchId, created, errors, failure);
    }

    /**
     * Whether a failure of a whole request will be the answer to every later request of the same send: this
     * SDK version is no longer accepted, the account is inactive, or the session could not be renewed.
     *
     * @param error the failure
     * @return true when nothing more is worth sending
     */
    static boolean repeats(Throwable error) {
        Throwable cause = error;
        while (cause instanceof CompletionException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        if (!(cause instanceof CapsaraException)) {
            return false;
        }
        CapsaraException exception = (CapsaraException) cause;
        return ApiErrorParser.SDK_UPGRADE_REQUIRED.equals(exception.getCode())
                || "ACCOUNT_INACTIVE".equals(exception.getCode())
                || exception.getStatusCode() == 401
                || exception instanceof CapsaraAuthException;
    }

    /** Fails every built capsa of a request with the same failure, which ended the send before it was sent. */
    private static void failAll(List<Pending> request, Throwable stop, List<SendFailure> errors) {
        for (Pending p : request) {
            errors.add(failure(p.position, p.built.getCapsa().getPackageId(), stop, UPLOAD_FAILED));
        }
    }

    /**
     * Map a send result body to caller positions using each item's index within the request.
     *
     * @param body send result body
     * @param sent capsas in the order they were sent
     * @return created and failed capsas, indexed by caller position
     */
    private static GroupOutcome mapResponse(JsonNode body, List<Pending> sent) {
        String batchId = text(body, "batchId");

        // Every item is checked, created items first and then errors, each in order; the first fault fails
        // every capsa of the request
        boolean[] answered = new boolean[sent.size()];
        String fault = firstFault("created", body.get("created"), true, answered);
        if (fault == null) {
            fault = firstFault("errors", body.get("errors"), false, answered);
        }
        if (fault != null) {
            List<SendFailure> errors = new ArrayList<>();
            for (Pending p : sent) {
                errors.add(invalidResponse(p, fault));
            }
            return new GroupOutcome(batchId, new ArrayList<>(), errors);
        }
        List<JsonNode> createdItems = items(body, "created");
        List<JsonNode> errorItems = items(body, "errors");

        List<CreatedCapsa> created = new ArrayList<>();
        for (JsonNode item : createdItems) {
            CreatedCapsa createdCapsa = new CreatedCapsa();
            createdCapsa.setIndex(sent.get(item.get("index").asInt()).position);
            createdCapsa.setPackageId(text(item, "packageId"));
            createdCapsa.setCreatedAt(text(item, "createdAt"));
            createdCapsa.setRecipientKeyFingerprints(List.of(
                    sent.get(item.get("index").asInt()).built.getRecipientKeyFingerprints()));
            created.add(createdCapsa);
        }

        List<SendFailure> errors = new ArrayList<>();
        for (JsonNode item : errorItems) {
            SendFailure sendError = new SendFailure();
            sendError.setIndex(sent.get(item.get("index").asInt()).position);
            sendError.setPackageId(text(item, "packageId"));
            sendError.setCode(text(item, "code"));
            sendError.setError(text(item, "message"));
            // What an item says beyond its code and message is kept when it is of the right type
            JsonNode details = item.get("details");
            if (details != null && !details.isNull()) {
                sendError.setDetails(OBJECT_MAPPER.convertValue(details, Object.class));
            }
            JsonNode retryAfter = item.get("retryAfter");
            if (retryAfter != null && retryAfter.isNumber()) {
                // Whole seconds, rounded up, as every wait is given
                sendError.setRetryAfter((long) Math.ceil(Math.max(retryAfter.asDouble(), 0)));
            }
            sendError.setRequestId(text(item, "requestId"));
            errors.add(sendError);
        }

        for (int i = 0; i < sent.size(); i++) {
            if (!answered[i]) {
                errors.add(invalidResponse(sent.get(i), "Send response did not report this capsa"));
            }
        }

        return new GroupOutcome(batchId, created, errors);
    }

    /** Message of the INVALID_RESPONSE for a result item whose index cannot place it in the request. */
    static final String BAD_INDEX_MESSAGE = "Send response has a missing, duplicate or out-of-range capsa index";

    /** Start of the message of the INVALID_RESPONSE for a result member of the wrong type; the path follows. */
    static final String MALFORMED_MEMBER_MESSAGE = "Send response has a malformed member: ";

    /**
     * The first fault of a {@code created} or {@code errors} list, marking each index it places as answered.
     * The list is an array when present (null counts as absent). Each item is an object whose index is an
     * integer of zero or more that places it once within the request; then:
     * a created item has a non-empty string {@code packageId} and, when present, a string {@code createdAt};
     * an errors item has, when present, a string {@code packageId}, a non-empty string {@code code} and a
     * string {@code message}. Other members are ignored.
     *
     * @param field    {@code created} or {@code errors}
     * @param list     the list, null when absent
     * @param created  true for the created list
     * @param answered the indexes placed so far
     * @return the INVALID_RESPONSE message for the first fault, or null when there is none
     */
    private static String firstFault(String field, JsonNode list, boolean created, boolean[] answered) {
        if (list == null || list.isNull()) {
            return null;
        }
        if (!list.isArray()) {
            return MALFORMED_MEMBER_MESSAGE + field;
        }
        for (int i = 0; i < list.size(); i++) {
            JsonNode item = list.get(i);
            String path = field + "." + i;
            if (!item.isObject()) {
                return MALFORMED_MEMBER_MESSAGE + path;
            }
            JsonNode stated = item.get("index");
            if (stated == null || !stated.isNumber() || stated.doubleValue() < 0
                    || stated.doubleValue() != Math.rint(stated.doubleValue())) {
                return MALFORMED_MEMBER_MESSAGE + path + ".index";
            }
            int index = requestIndex(item, answered.length);
            if (index < 0 || answered[index]) {
                return BAD_INDEX_MESSAGE;
            }
            answered[index] = true;
            String member = created
                    ? firstBad(item, "packageId", true, true, "createdAt", false, false)
                    : firstBad(item, "packageId", false, false, "code", true, true, "message", true, false);
            if (member != null) {
                return MALFORMED_MEMBER_MESSAGE + path + "." + member;
            }
        }
        return null;
    }

    /**
     * The first string member of an item that is not as required.
     *
     * @param item  the item
     * @param rules each member's name, whether it is required, and whether it must not be empty
     * @return the name of the first member that breaks its rule, or null
     */
    private static String firstBad(JsonNode item, Object... rules) {
        for (int i = 0; i + 2 < rules.length; i += 3) {
            String name = (String) rules[i];
            boolean required = (Boolean) rules[i + 1];
            boolean nonEmpty = (Boolean) rules[i + 2];
            JsonNode value = item.get(name);
            // A null member counts as absent
            if (value == null || value.isNull()) {
                if (required) {
                    return name;
                }
                continue;
            }
            if (!value.isTextual() || (nonEmpty && value.asText().isEmpty())) {
                return name;
            }
        }
        return null;
    }

    /**
     * Position of a result item within its request.
     *
     * @param item        a created or errors item
     * @param requestSize number of capsas in the request
     * @return the index, or -1 when it is missing, not an integer or out of range
     */
    private static int requestIndex(JsonNode item, int requestSize) {
        JsonNode index = item == null ? null : item.get("index");
        if (index == null || !index.isNumber()) {
            return -1;
        }
        double value = index.doubleValue();
        if (value != Math.rint(value) || value < 0 || value >= requestSize) {
            return -1;
        }
        return (int) value;
    }

    private static SendFailure invalidResponse(Pending pending, String message) {
        SendFailure sendError = new SendFailure();
        sendError.setIndex(pending.position);
        sendError.setPackageId(pending.built.getCapsa().getPackageId());
        sendError.setCode(INVALID_RESPONSE);
        sendError.setError(message);
        return sendError;
    }

    private static List<JsonNode> items(JsonNode body, String field) {
        List<JsonNode> items = new ArrayList<>();
        JsonNode array = body.get(field);
        if (array != null && array.isArray()) {
            array.forEach(items::add);
        }
        return items;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        return value != null && value.isTextual() ? value.asText() : null;
    }

    /**
     * Whether a failed upload was rejected because our party graph view was stale.
     *
     * @param error the failure thrown by the upload
     * @return true if the server reported outdated keys or delegates
     */
    /** A whole request refused for its size or its file count: the server's limits may have dropped. */
    private static boolean isLimitRefusal(Throwable error) {
        Throwable cause = error.getCause() != null ? error.getCause() : error;
        if (!(cause instanceof CapsaraException)) {
            return false;
        }
        CapsaraException refusal = (CapsaraException) cause;
        return refusal.getStatusCode() == 413
                || "REQUEST_TOO_LARGE".equals(refusal.getCode())
                || "TOO_MANY_FILES".equals(refusal.getCode())
                || "TOO_MANY_CAPSAS".equals(refusal.getCode());
    }

    private static boolean isStalePartyGraph(Throwable error) {
        Throwable cause = error.getCause() != null ? error.getCause() : error;
        return cause instanceof CapsaraException
                && STALE_PARTY_GRAPH_CODES.contains(((CapsaraException) cause).getCode());
    }

    /**
     * POST one multipart request under the shared retry policy.
     *
     * @param body        the pieces of the multipart body, sent as they are without joining them
     * @param contentType multipart content type with boundary
     * @return send result body for this request, indexes relative to the request
     */
    private CompletableFuture<JsonNode> sendRequestAsync(List<byte[]> body, String contentType) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/capsas"))
                .timeout(timeout.getUploadTimeout())
                .header("Content-Type", contentType)
                .POST(HttpRequest.BodyPublishers.fromPublisher(
                        HttpRequest.BodyPublishers.ofByteArrays(body), MultipartBuilder.length(body)));

        HttpRequest request = HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier).build();

        return HttpRetry.send(httpClient, request, LimitedBodyHandler.forApiText(), retryConfig,
                        concurrencyConfig, logger)
                .handle((response, error) -> {
                    if (error != null) {
                        throw uploadFailure(HttpRetry.unwrap(error));
                    }
                    int status = response.statusCode();
                    String responseBody = response.body();

                    if (status >= 200 && status < 300) {
                        JsonNode result = readJsonObject(responseBody);
                        if (result == null) {
                            throw new CapsaraException(INVALID_SEND_RESPONSE_MESSAGE, INVALID_RESPONSE,
                                    status, null, responseBody);
                        }
                        return result;
                    }

                    if (status == 422) {
                        JsonNode result = readJsonObject(responseBody);
                        if (result != null && (result.path("created").isArray() || result.path("errors").isArray())) {
                            return result;
                        }
                    }

                    throw SdkAccess.errors().capsaFromApiError(
                            ApiErrorParser.parse(status, responseBody, response.headers()));
                });
    }

    /** Message of the INVALID_RESPONSE for a send response body that is not what the server sends. */
    static final String INVALID_SEND_RESPONSE_MESSAGE = "The server returned an unexpected send response body.";

    private RuntimeException uploadFailure(Throwable cause) {
        if (cause instanceof CapsaraException) {
            return (CapsaraException) cause;
        }
        if (LimitedBodyHandler.isApiBodyTooLarge(cause)) {
            return new CapsaraException(LimitedBodyHandler.API_BODY_TOO_LARGE_MESSAGE, INVALID_RESPONSE, 0, null,
                    null);
        }
        // A connection that could not be made in time never reached the server: it is a network error, not an
        // upload that stalled
        if (cause instanceof HttpConnectTimeoutException) {
            return CapsaraException.networkError(cause);
        }
        if (cause instanceof HttpTimeoutException) {
            return new CapsaraException(
                    "Upload timeout after " + timeout.getUploadTimeout().toSeconds() + " seconds",
                    UPLOAD_TIMEOUT, 0, null, null, null, cause);
        }
        if (cause instanceof IOException) {
            return CapsaraException.networkError(cause);
        }
        return cause instanceof RuntimeException ? (RuntimeException) cause : new CompletionException(cause);
    }

    /**
     * Parse a response body as a JSON object.
     *
     * @param responseBody response body
     * @return the object, or null when the body is not a JSON object
     */
    private static JsonNode readJsonObject(String responseBody) {
        try {
            JsonNode root = OBJECT_MAPPER.readTree(responseBody);
            return root != null && root.isObject() ? root : null;
        } catch (Exception e) {
            return null;
        }
    }

}
