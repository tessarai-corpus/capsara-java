package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;

/** The server's answer to an audit entry write. */
public final class CreateAuditEntryResponse {

    @JsonProperty("success")
    private boolean success;

    /** Whether the entry was written. */
    public boolean isSuccess() {
        return success;
    }

    public void setSuccess(boolean success) {
        this.success = success;
    }
}
