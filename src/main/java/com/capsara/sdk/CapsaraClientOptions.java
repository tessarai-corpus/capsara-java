package com.capsara.sdk;


import java.time.Duration;
import java.util.List;
import java.util.function.Consumer;

/** Configuration options for CapsaraClient. */
public final class CapsaraClientOptions {

    private String accessToken;
    private String expectedIssuer;
    private String expectedAudience;
    private HttpTimeoutConfig timeout;
    private RetryConfig retry;
    private int maxBatchSize = 150;
    private String userAgent;
    private Duration cacheTTL;
    private boolean enableLogging;
    private Consumer<String> logger;
    private List<String> previousPrivateKeys;
    private Long maxDecompressedSize;

    /** Get pre-authenticated access token. */
    public String getAccessToken() {
        return accessToken;
    }

    /** Set pre-authenticated access token. */
    public void setAccessToken(String accessToken) {
        this.accessToken = accessToken;
    }

    /** Get expected JWT issuer, or null for the default {@code capsara.api}. */
    public String getExpectedIssuer() {
        return expectedIssuer;
    }

    /**
     * Set the expected JWT issuer (default: {@code capsara.api}). Each decoded access token's {@code iss}
     * claim is compared with it; a mismatch is reported through the logger and never fails the call.
     */
    public void setExpectedIssuer(String expectedIssuer) {
        this.expectedIssuer = expectedIssuer;
    }

    /** Get expected JWT audience, or null for the default {@code capsara.api:app}. */
    public String getExpectedAudience() {
        return expectedAudience;
    }

    /**
     * Set the expected JWT audience (default: {@code capsara.api:app}). Each decoded access token's {@code aud}
     * claim (a string, or an array matched by any member) is compared with it; a mismatch is reported through
     * the logger and never fails the call.
     */
    public void setExpectedAudience(String expectedAudience) {
        this.expectedAudience = expectedAudience;
    }

    /** Get HTTP timeout configuration. */
    public HttpTimeoutConfig getTimeout() {
        return timeout;
    }

    /** Set HTTP timeout configuration. */
    public void setTimeout(HttpTimeoutConfig timeout) {
        this.timeout = timeout;
    }

    /** Get retry configuration. */
    public RetryConfig getRetry() {
        return retry;
    }

    /** Set retry configuration. */
    public void setRetry(RetryConfig retry) {
        this.retry = retry;
    }

    /** Get maximum batch size for bulk operations. */
    public int getMaxBatchSize() {
        return maxBatchSize;
    }

    /** Set maximum batch size for bulk operations. */
    public void setMaxBatchSize(int maxBatchSize) {
        this.maxBatchSize = maxBatchSize;
    }

    /** Appended to the default SDK user agent string. */
    public String getUserAgent() {
        return userAgent;
    }

    /** Set custom user agent suffix. */
    public void setUserAgent(String userAgent) {
        this.userAgent = userAgent;
    }

    /** Get cache time-to-live duration. */
    public Duration getCacheTTL() {
        return cacheTTL;
    }

    /** Set cache time-to-live duration. */
    public void setCacheTTL(Duration cacheTTL) {
        this.cacheTTL = cacheTTL;
    }

    /** Whether each retry attempt is reported through the logger (default: false). */
    public boolean isEnableLogging() {
        return enableLogging;
    }

    /**
     * Set whether each retry attempt is reported through the logger. Warnings go to the logger
     * whatever this is set to; with no logger, nothing is reported.
     */
    public void setEnableLogging(boolean enableLogging) {
        this.enableLogging = enableLogging;
    }

    /** Private keys this party rotated away from, used to open capsas encrypted to them. */
    public List<String> getPreviousPrivateKeys() {
        return previousPrivateKeys;
    }

    /**
     * The largest decompressed file this client accepts, in bytes, or null for the default.
     *
     * @return the limit, or null when the default of 1073741824 (1 GiB) applies
     */
    public Long getMaxDecompressedSize() {
        return maxDecompressedSize;
    }

    /**
     * Set the largest decompressed file this client accepts.
     *
     * @param maxDecompressedSize the limit in bytes, or null for the default of 1073741824 (1 GiB). A
     *                            compressed file whose signed original size is larger fails with
     *                            DOWNLOAD_FAILED before anything is decompressed. Raise it knowingly if
     *                            your application handles larger files.
     */
    public void setMaxDecompressedSize(Long maxDecompressedSize) {
        this.maxDecompressedSize = maxDecompressedSize;
    }

    /** Set earlier private key bundles (their text), for capsas wrapped to a key bundle since rotated. */
    public void setPreviousPrivateKeys(List<String> previousPrivateKeys) {
        this.previousPrivateKeys = previousPrivateKeys;
    }

    /** The logger that receives every SDK message, or null when none is set. */
    public Consumer<String> getLogger() {
        return logger;
    }

    /**
     * Set the logger that receives every message the SDK emits: retry attempts (only when
     * {@link #setEnableLogging(boolean)} is on), token refresh failures, JWT issuer/audience mismatches,
     * content skipped for a missing auth tag, and the system limits fallback. With no logger, the SDK writes
     * nothing to stdout or stderr.
     * A logger that throws is ignored; the SDK call carries on.
     */
    public void setLogger(Consumer<String> logger) {
        this.logger = logger;
    }
}
