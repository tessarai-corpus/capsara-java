package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

/** Result of a batch send operation, summarizing created capsas and any errors. */
public final class SendResult {

    @JsonProperty("batchId")
    private String batchId;

    @JsonProperty("successful")
    private int successful;

    @JsonProperty("failed")
    private int failed;

    @JsonProperty("created")
    private List<CreatedCapsa> created;

    @JsonProperty("errors")
    private List<SendFailure> errors;

    public String getBatchId() {
        return batchId;
    }

    public void setBatchId(String batchId) {
        this.batchId = batchId;
    }

    public int getSuccessful() {
        return successful;
    }

    public void setSuccessful(int successful) {
        this.successful = successful;
    }

    public int getFailed() {
        return failed;
    }

    public void setFailed(int failed) {
        this.failed = failed;
    }

    public List<CreatedCapsa> getCreated() {
        return created;
    }

    public void setCreated(List<CreatedCapsa> created) {
        this.created = created;
    }

    public List<SendFailure> getErrors() {
        return errors;
    }

    public void setErrors(List<SendFailure> errors) {
        this.errors = errors;
    }

}
