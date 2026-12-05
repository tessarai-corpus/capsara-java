package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Resolved public key bundle for a recipient party, used during encryption. */
public final class PartyKey {

    @JsonProperty("id")
    private String id = "";

    @JsonProperty("publicKeyBundle")
    private PublicKeyBundle publicKeyBundle;

    @JsonProperty("fingerprint")
    private String fingerprint = "";

    @JsonProperty("isDelegate")
    private String[] isDelegate;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public PublicKeyBundle getPublicKeyBundle() {
        return publicKeyBundle;
    }

    public void setPublicKeyBundle(PublicKeyBundle publicKeyBundle) {
        this.publicKeyBundle = publicKeyBundle;
    }

    public String getFingerprint() {
        return fingerprint;
    }

    public void setFingerprint(String fingerprint) {
        this.fingerprint = fingerprint;
    }

    /** Party IDs this delegate acts for, or null if not a delegate. */
    public String[] getIsDelegate() {
        return isDelegate;
    }

    public void setIsDelegate(String[] isDelegate) {
        this.isDelegate = isDelegate;
    }
}
