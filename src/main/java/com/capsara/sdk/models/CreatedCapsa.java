package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/** Successfully created capsa with its package ID and its position in the builders passed to send. */
public final class CreatedCapsa {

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
