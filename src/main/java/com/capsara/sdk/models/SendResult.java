package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonIgnore;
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
    private List<SendError> errors;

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

    public List<SendError> getErrors() {
        return errors;
    }

    public void setErrors(List<SendError> errors) {
        this.errors = errors;
    }

    /** Successfully created capsa with its package ID and its position in the builders passed to send. */
    public static final class CreatedCapsa {
        @JsonProperty("packageId")
        private String packageId;

        @JsonProperty("index")
        private int index;

        @JsonProperty("createdAt")
        private String createdAt;

        @JsonIgnore
        private List<RecipientKeyFingerprint> recipientKeyFingerprints = List.of();

        /**
         * The keys this capsa went to.
         *
         * @return one element per keychain entry of the capsa, in keychain order: the party and the
         *     fingerprint computed from the key bundle that entry was built for
         */
        @JsonIgnore
        public List<RecipientKeyFingerprint> getRecipientKeyFingerprints() {
            return recipientKeyFingerprints;
        }

        @JsonIgnore
        public void setRecipientKeyFingerprints(List<RecipientKeyFingerprint> recipientKeyFingerprints) {
            this.recipientKeyFingerprints = recipientKeyFingerprints;
        }

        /** Original creation time (ISO 8601), also for a resend the server replayed. */
        public String getCreatedAt() {
            return createdAt;
        }

        public void setCreatedAt(String createdAt) {
            this.createdAt = createdAt;
        }

        public String getPackageId() {
            return packageId;
        }

        public void setPackageId(String packageId) {
            this.packageId = packageId;
        }

        public int getIndex() {
            return index;
        }

        public void setIndex(int index) {
            this.index = index;
        }
    }

    /** Error detail for a failed capsa in a batch send operation. */
    public static final class SendError {
        @JsonProperty("index")
        private int index;

        @JsonProperty("packageId")
        private String packageId;

        @JsonProperty("code")
        private String code;

        @JsonProperty("message")
        private String message;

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

        public String getMessage() {
            return message;
        }

        public void setMessage(String message) {
            this.message = message;
        }
    }
}
