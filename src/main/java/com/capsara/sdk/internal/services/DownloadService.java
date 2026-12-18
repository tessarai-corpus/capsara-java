package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.HttpRetry;
import com.capsara.sdk.internal.http.LimitedBodyHandler;
import com.capsara.sdk.internal.http.RetryExecutor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.utils.CapsaIds;
import com.capsara.sdk.internal.utils.OnBehalfOfWire;
import com.capsara.sdk.internal.utils.RawCapsaShape;
import com.capsara.sdk.internal.utils.ResponseShapes;
import com.capsara.sdk.internal.utils.UrlText;
import com.capsara.sdk.models.OnBehalfOf;
import java.util.List;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/** File download service for downloading encrypted files from capsas. */
public final class DownloadService {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    /** Maximum download URL lifetime in minutes (server-enforced). */
    private static final int MAX_DOWNLOAD_URL_EXPIRES_MINUTES = 60;

    private final String baseUrl;
    private final HttpClient blobDownloadClient;
    private final Supplier<String> tokenSupplier;
    private final HttpTimeoutConfig timeout;
    private final RetryConfig retryConfig;
    private final String userAgent;
    private final ConcurrencyConfig concurrencyConfig;
    private final RetryExecutor retryExecutor;
    private final SdkLogger logger;

    /**
     * Constructs a DownloadService with the specified configuration.
     *
     * @param apiHttpClient     HTTP client for API requests
     * @param blobHttpClient    HTTP client for blob storage downloads
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retryConfig       retry configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     */
    public DownloadService(HttpClient apiHttpClient, HttpClient blobHttpClient, String baseUrl,
                           Supplier<String> tokenSupplier, HttpTimeoutConfig timeout,
                           RetryConfig retryConfig, String userAgent, ConcurrencyConfig concurrencyConfig) {
        this(apiHttpClient, blobHttpClient, baseUrl, tokenSupplier, timeout, retryConfig, userAgent,
                concurrencyConfig, SdkLogger.silent());
    }

    /**
     * Constructs a DownloadService that reports retries through a logger.
     *
     * @param apiHttpClient     HTTP client for API requests
     * @param blobHttpClient    HTTP client for blob storage downloads
     * @param baseUrl           base URL for the API
     * @param tokenSupplier     supplier for authentication tokens
     * @param timeout           timeout configuration
     * @param retryConfig       retry configuration
     * @param userAgent         user agent string
     * @param concurrencyConfig concurrency configuration for limiting parallel requests
     * @param logger            receives retry messages when its retry logging is on
     */
    public DownloadService(HttpClient apiHttpClient, HttpClient blobHttpClient, String baseUrl,
                           Supplier<String> tokenSupplier, HttpTimeoutConfig timeout,
                           RetryConfig retryConfig, String userAgent, ConcurrencyConfig concurrencyConfig,
                           SdkLogger logger) {
        this.blobDownloadClient = blobHttpClient;
        this.logger = logger != null ? logger : SdkLogger.silent();
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.tokenSupplier = tokenSupplier;
        this.timeout = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        this.retryConfig = retryConfig != null ? retryConfig : RetryConfig.defaults();
        this.userAgent = userAgent;
        this.concurrencyConfig = concurrencyConfig;
        this.retryExecutor = new RetryExecutor(apiHttpClient,
                this.retryConfig, concurrencyConfig, error -> SdkAccess.errors().capsaFromApiError(error),
                CapsaraCapsaException::networkError, this.logger);
    }

    /**
     * Get download URL for encrypted file.
     *
     * @param capsaId          capsa ID
     * @param fileId           file ID
     * @param expiresInMinutes URL lifetime in minutes (default: 60); clamped to the range 1-60,
     *                         the maximum of 60 minutes is enforced by the server
     * @return download URL and expiration
     */
    public CompletableFuture<DownloadUrlResult> getFileDownloadUrlAsync(String capsaId, String fileId,
                                                                         int expiresInMinutes) {
        return getFileDownloadUrlAsync(capsaId, fileId, expiresInMinutes, null);
    }

    /**
     * Get download URL for encrypted file, for a delegate that says whom it downloads for.
     *
     * @param capsaId          capsa ID
     * @param fileId           file ID
     * @param expiresInMinutes URL lifetime in minutes; clamped to the range 1-60
     * @param onBehalfOf       whom this download is for, or null
     * @return download URL and expiration
     */
    public CompletableFuture<DownloadUrlResult> getFileDownloadUrlAsync(String capsaId, String fileId,
                                                                         int expiresInMinutes,
                                                                         OnBehalfOf onBehalfOf) {
        // Both IDs and onBehalfOf are checked before any other argument and before any request
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem == null) {
            idProblem = CapsaIds.fileIdProblem(fileId);
        }
        if (idProblem == null) {
            idProblem = OnBehalfOfWire.problem(onBehalfOf);
        }
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        int expires = Math.min(Math.max(expiresInMinutes, 1), MAX_DOWNLOAD_URL_EXPIRES_MINUTES);
        String url = String.format("/api/capsas/%s/files/%s/download?expires=%d",
                capsaId, fileId, expires) + OnBehalfOfWire.query(onBehalfOf, false);

        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + url))
                .timeout(timeout.getApiTimeout())
                .GET();

        HttpClientFactory.addStandardHeaders(builder, userAgent, tokenSupplier);

        return retryExecutor.sendWithRetry(builder.build(), response -> {
            JsonNode root;
            try {
                root = OBJECT_MAPPER.readTree(response.body());
            } catch (Exception e) {
                root = null;
            }
            if (root == null || !root.isObject()) {
                throw CapsaraCapsaException.invalidResponse(capsaId, fileId);
            }
            // The body must carry the URL: without one there is nothing to fetch
            String member = RawCapsaShape.shapeFault(OBJECT_MAPPER.convertValue(root, Object.class),
                    ResponseShapes.DOWNLOAD_URL);
            String downloadUrl = text(root.get("downloadUrl"));
            if (member == null && (downloadUrl == null || downloadUrl.isEmpty())) {
                member = "downloadUrl";
            }
            if (member != null) {
                throw malformedDownloadAnswer(capsaId, fileId, member);
            }
            // For a delegate, the server states whom it recorded this download for
            List<String> recordedFor = null;
            if (root.has("onBehalfOf")) {
                Object stated = OBJECT_MAPPER.convertValue(root.get("onBehalfOf"), Object.class);
                try {
                    if (stated == null) {
                        throw new IllegalArgumentException("onBehalfOf is null");
                    }
                    recordedFor = OnBehalfOfWire.recorded(stated);
                } catch (IllegalArgumentException e) {
                    throw CapsaraCapsaException.invalidResponse(capsaId, fileId);
                }
            }
            return new DownloadUrlResult(downloadUrl, text(root.get("expiresAt")), recordedFor);
        });
    }

    /** The answer is an object with {@code member} missing or of the wrong type. */
    private static CapsaraCapsaException malformedDownloadAnswer(String capsaId, String fileId, String member) {
        java.util.Map<String, Object> details = new java.util.LinkedHashMap<>();
        details.put("capsaId", capsaId);
        details.put("fileId", fileId);
        details.put("reason", "MALFORMED_RESPONSE");
        details.put("member", member);
        return new CapsaraCapsaException("The server returned an unexpected download response body for file "
                + fileId + " in capsa " + capsaId + ".", "INVALID_RESPONSE", 0, details, null);
    }

    private static String text(JsonNode node) {
        return node != null && node.isTextual() ? node.asText() : null;
    }

    /**
     * Download encrypted file from blob storage.
     *
     * @param capsaId capsa ID
     * @param fileId  file ID
     * @return encrypted file data; API failures keep their code, blob failures are DOWNLOAD_FAILED
     */
    public CompletableFuture<byte[]> downloadEncryptedFileAsync(String capsaId, String fileId) {
        return getFileDownloadUrlAsync(capsaId, fileId, 60)
                .thenCompose(result -> downloadBlobAsync(capsaId, fileId, result.getDownloadUrl(),
                        HttpResponse.BodyHandlers.ofByteArray()));
    }

    /**
     * Download an encrypted file whose signed size is known.
     *
     * @param capsaId   capsa ID
     * @param fileId    file ID
     * @param maxLength the file's signed size in bytes; the transfer is abandoned as soon as more arrives,
     *                  so nothing longer is ever buffered
     * @return encrypted file data; a body longer than {@code maxLength} cannot be the signed file and is
     *     FILE_HASH_MISMATCH, API failures keep their code, other blob failures are DOWNLOAD_FAILED
     */
    public CompletableFuture<byte[]> downloadEncryptedFileAsync(String capsaId, String fileId, long maxLength) {
        return downloadEncryptedFileAsync(capsaId, fileId, maxLength, null);
    }

    /**
     * Download an encrypted file whose signed size is known, for a delegate that says whom it downloads for.
     *
     * @param capsaId    capsa ID
     * @param fileId     file ID
     * @param maxLength  the file's signed size in bytes
     * @param onBehalfOf whom this download is for, or null
     * @return encrypted file data, as for the overload without onBehalfOf
     */
    public CompletableFuture<byte[]> downloadEncryptedFileAsync(String capsaId, String fileId, long maxLength,
                                                                 OnBehalfOf onBehalfOf) {
        return getFileDownloadUrlAsync(capsaId, fileId, 60, onBehalfOf)
                .thenCompose(result -> downloadBlobAsync(capsaId, fileId, result.getDownloadUrl(),
                        new LimitedBodyHandler(maxLength)));
    }

    /**
     * Download an encrypted file whose signed size is known, with whom the server recorded the download for.
     *
     * @param capsaId    capsa ID
     * @param fileId     file ID
     * @param maxLength  the file's signed size in bytes
     * @param onBehalfOf whom this download is for, or null
     * @return the encrypted file data and the recorded parties, as for the overload without them
     */
    public CompletableFuture<Downloaded> downloadEncryptedFileRecordedAsync(String capsaId, String fileId,
                                                                           long maxLength, OnBehalfOf onBehalfOf) {
        return getFileDownloadUrlAsync(capsaId, fileId, 60, onBehalfOf)
                .thenCompose(result -> downloadBlobAsync(capsaId, fileId, result.getDownloadUrl(),
                        new LimitedBodyHandler(maxLength))
                        .thenApply(data -> new Downloaded(data, result.getRecordedFor())));
    }

    /**
     * Download the encrypted bytes of a file from a link the server already gave, bounded by the file's signed
     * size as {@link #downloadEncryptedFileRecordedAsync} is.
     *
     * @param capsaId     capsa ID
     * @param fileId      file ID
     * @param downloadUrl the link
     * @param maxLength   the file's signed size; a longer body fails with FILE_HASH_MISMATCH
     * @return the encrypted bytes
     */
    public CompletableFuture<byte[]> downloadFromLinkAsync(String capsaId, String fileId, String downloadUrl,
            long maxLength) {
        return downloadBlobAsync(capsaId, fileId, downloadUrl, new LimitedBodyHandler(maxLength));
    }

    /** An encrypted file and whom the server recorded its download for. */
    public static final class Downloaded {
        private final byte[] data;
        private final List<String> recordedFor;

        Downloaded(byte[] data, List<String> recordedFor) {
            this.data = data;
            this.recordedFor = recordedFor;
        }

        /** The encrypted bytes. */
        public byte[] getData() {
            return data;
        }

        /** Whom the server recorded the download for, or null when it did not say. */
        public List<String> getRecordedFor() {
            return recordedFor;
        }
    }

    private CompletableFuture<byte[]> downloadBlobAsync(String capsaId, String fileId, String downloadUrl,
            HttpResponse.BodyHandler<byte[]> bodyHandler) {
        HttpRequest request;
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(downloadUrl))
                    .timeout(timeout.getDownloadTimeout())
                    .GET();
            // The SDK's own User-Agent, as on every request of every SDK; no other SDK header
            if (userAgent != null && !userAgent.isEmpty()) {
                builder.header("User-Agent", userAgent);
            }
            request = builder.build();
        } catch (RuntimeException e) {
            // The library's own message quotes the URL, which is signed: it is not passed on
            return CompletableFuture.failedFuture(CapsaraCapsaException.downloadFailed(capsaId, fileId,
                    new IllegalArgumentException("The download URL is not a valid URL")));
        }

        return HttpRetry.send(blobDownloadClient, request, bodyHandler, retryConfig, concurrencyConfig, logger)
                .handle((response, error) -> {
                    if (error != null) {
                        Throwable cause = HttpRetry.unwrap(error);
                        if (isBodyTooLong(cause)) {
                            throw SdkAccess.errors().capsaFromSuite(new SuiteException(Suite.FILE_HASH_MISMATCH,
                                    "the download is longer than the signed size"), capsaId, fileId);
                        }
                        throw CapsaraCapsaException.downloadFailed(capsaId, fileId,
                                UrlText.withoutUrls(cause, downloadUrl));
                    }
                    if (response.statusCode() >= 200 && response.statusCode() < 300) {
                        return response.body();
                    }
                    throw CapsaraCapsaException.downloadFailed(capsaId, fileId,
                            new IllegalStateException("Request failed with status code " + response.statusCode()));
                });
    }

    private static boolean isBodyTooLong(Throwable cause) {
        for (Throwable t = cause; t != null && t != t.getCause(); t = t.getCause()) {
            if (t instanceof LimitedBodyHandler.BodyTooLongException) {
                return true;
            }
        }
        return false;
    }

    /** Result containing a download URL and its expiration timestamp. */
    public static class DownloadUrlResult {
        private final String downloadUrl;
        private final String expiresAt;
        private final List<String> recordedFor;

        public DownloadUrlResult(String downloadUrl, String expiresAt) {
            this(downloadUrl, expiresAt, null);
        }

        /**
         * A download URL, its expiry and whom the server recorded the download for.
         *
         * @param downloadUrl the URL
         * @param expiresAt   when it expires
         * @param recordedFor whom the server recorded the download for, or null when it did not say
         */
        public DownloadUrlResult(String downloadUrl, String expiresAt, List<String> recordedFor) {
            this.downloadUrl = downloadUrl;
            this.expiresAt = expiresAt;
            this.recordedFor = recordedFor;
        }

        /** Whom the server recorded the download for, or null when it did not say. */
        public List<String> getRecordedFor() {
            return recordedFor;
        }

        public String getDownloadUrl() {
            return downloadUrl;
        }

        public String getExpiresAt() {
            return expiresAt;
        }
    }
}
