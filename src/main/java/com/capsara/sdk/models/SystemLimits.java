package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Server-enforced limits for file and capsa operations. Every field carries a value: one the server left out
 * takes the SDK's built-in fallback, and {@link #isFromDefaults()} says so.
 */
public final class SystemLimits {

    /**
     * The fallback limits, used when /api/limits cannot be reached; they match the server defaults. This one
     * instance is shared, so it is read-only: its setters throw UnsupportedOperationException. Set values on
     * a new SystemLimits instead.
     */
    public static final SystemLimits DEFAULT = defaults();

    private static SystemLimits defaults() {
        SystemLimits limits = new SystemLimits();
        limits.maxFileSize = 50L * 1024 * 1024;
        limits.maxFilesPerCapsa = 500;
        limits.maxTotalSize = 1024L * 1024 * 1024;
        limits.maxRequestSize = 2L * 1024 * 1024 * 1024;
        limits.maxRequestFieldBytes = 64L * 1024 * 1024;
        limits.maxFilesPerRequest = 500;
        limits.maxCapsasPerRequest = 500;
        limits.maxExpirationDays = 3650d;
        limits.fromDefaults = true;
        limits.readOnly = true;
        return limits;
    }

    /** True only for {@link #DEFAULT}, which every caller shares. */
    @com.fasterxml.jackson.annotation.JsonIgnore
    private transient boolean readOnly;

    private void checkWritable() {
        if (readOnly) {
            throw new UnsupportedOperationException(
                    "SystemLimits.DEFAULT is shared and read-only: set values on a new SystemLimits");
        }
    }

    @JsonProperty("maxFileSize")
    private long maxFileSize;

    @JsonProperty("maxFilesPerCapsa")
    private int maxFilesPerCapsa;

    @JsonProperty("maxTotalSize")
    private long maxTotalSize;

    @JsonProperty("maxRequestSize")
    private long maxRequestSize;

    @JsonProperty("maxExpirationDays")
    private double maxExpirationDays;

    @JsonProperty("maxRequestFieldBytes")
    private long maxRequestFieldBytes;

    @JsonProperty("maxFilesPerRequest")
    private int maxFilesPerRequest;

    @JsonProperty("maxCapsasPerRequest")
    private int maxCapsasPerRequest;

    @JsonProperty("fromDefaults")
    private boolean fromDefaults;

    public SystemLimits() {
    }

    /** Maximum bytes in one file. */
    public long getMaxFileSize() {
        return maxFileSize;
    }

    public void setMaxFileSize(long maxFileSize) {
        checkWritable();
        this.maxFileSize = maxFileSize;
    }

    /** Maximum files in one capsa. */
    public int getMaxFilesPerCapsa() {
        return maxFilesPerCapsa;
    }

    public void setMaxFilesPerCapsa(int maxFilesPerCapsa) {
        checkWritable();
        this.maxFilesPerCapsa = maxFilesPerCapsa;
    }

    /** Maximum bytes in one capsa. */
    public long getMaxTotalSize() {
        return maxTotalSize;
    }

    public void setMaxTotalSize(long maxTotalSize) {
        checkWritable();
        this.maxTotalSize = maxTotalSize;
    }

    /** Maximum bytes in one upload request, which may batch several capsas. */
    public long getMaxRequestSize() {
        return maxRequestSize;
    }

    public void setMaxRequestSize(long maxRequestSize) {
        checkWritable();
        this.maxRequestSize = maxRequestSize;
    }

    /** Most days in the future a capsa or file may expire. */
    public double getMaxExpirationDays() {
        return maxExpirationDays;
    }

    public void setMaxExpirationDays(double maxExpirationDays) {
        checkWritable();
        this.maxExpirationDays = maxExpirationDays;
    }

    /** Maximum total UTF-8 bytes of the capsa JSON fields in one upload request. */
    public long getMaxRequestFieldBytes() {
        return maxRequestFieldBytes;
    }

    public void setMaxRequestFieldBytes(long maxRequestFieldBytes) {
        checkWritable();
        this.maxRequestFieldBytes = maxRequestFieldBytes;
    }

    /** Maximum number of files in one upload request, across all of its capsas. */
    public int getMaxFilesPerRequest() {
        return maxFilesPerRequest;
    }

    public void setMaxFilesPerRequest(int maxFilesPerRequest) {
        checkWritable();
        this.maxFilesPerRequest = maxFilesPerRequest;
    }

    /** Maximum number of capsas in one upload request. */
    public int getMaxCapsasPerRequest() {
        return maxCapsasPerRequest;
    }

    public void setMaxCapsasPerRequest(int maxCapsasPerRequest) {
        checkWritable();
        this.maxCapsasPerRequest = maxCapsasPerRequest;
    }

    /**
     * True when any value here is the SDK's built-in fallback: the limits could not be read, or the server
     * left a value out. False when every value came from the server.
     */
    public boolean isFromDefaults() {
        return fromDefaults;
    }

    public void setFromDefaults(boolean fromDefaults) {
        checkWritable();
        this.fromDefaults = fromDefaults;
    }
}
