package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Error detail for a failed capsa in a batch send operation. */
public final class SendFailure {

    @JsonProperty("index")
    private int index;

    @JsonProperty("packageId")
    private String packageId;

    @JsonProperty("code")
    private String code;

    @JsonProperty("error")
    private String error;

    @JsonProperty("details")
    private Object details;

    @JsonProperty("retryAfter")
    private Long retryAfter;

    @JsonProperty("requestId")
    private String requestId;

    /**
     * More about the failure: the server's error details when it sent some, or the SDK's own details for a
     * code of its own; null when there are none. A server that asked for a wait longer than the client allows
     * gives it here as {@code retryAfter}, in whole seconds.
     *
     * @return the details (a map, list or string), or null
     */
    public Object getDetails() {
        return details;
    }

    /**
     * Sets the details of the failure.
     *
     * @param details the details, or null
     */
    public void setDetails(Object details) {
        this.details = details;
    }

    /**
     * How long the server asked the client to wait before trying again: its Retry-After header, otherwise the
     * retryAfter of its answer, in whole seconds rounded up. The same value as {@code retryAfter} in the details.
     *
     * @return the seconds, or null when the server gave no wait
     */
    public Long getRetryAfter() {
        return retryAfter;
    }

    /**
     * Sets how long the server asked the client to wait.
     *
     * @param retryAfter the whole seconds, or null
     */
    public void setRetryAfter(Long retryAfter) {
        this.retryAfter = retryAfter;
    }

    /**
     * The server's ID for the request that failed, to quote when asking for support.
     *
     * @return the request ID, or null when the answer carried none
     */
    public String getRequestId() {
        return requestId;
    }

    /**
     * Sets the server's request ID.
     *
     * @param requestId the request ID, or null
     */
    public void setRequestId(String requestId) {
        this.requestId = requestId;
    }

    public int getIndex() {
        return index;
    }

    public void setIndex(int index) {
        this.index = index;
    }

    public String getPackageId() {
        return packageId;
    }

    public void setPackageId(String packageId) {
        this.packageId = packageId;
    }

    /** Server error code for this capsa (verbatim), or an SDK code when it was never sent. */
    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }

    /** Why this capsa was not created: the server's message, or the SDK's. */
    public String getError() {
        return error;
    }

    public void setError(String error) {
        this.error = error;
    }
}
