package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Server-registered public key bundle details including fingerprint and active status. */
public final class PublicKeyInfo {

    @JsonProperty("publicKeyBundle")
    private PublicKeyBundle publicKeyBundle;

    @JsonProperty("keyFingerprint")
    private String keyFingerprint = "";

    @JsonProperty("createdAt")
    private String createdAt = "";

    @JsonProperty("isActive")
    private boolean isActive;

    public PublicKeyBundle getPublicKeyBundle() {
        return publicKeyBundle;
    }

    public void setPublicKeyBundle(PublicKeyBundle publicKeyBundle) {
        this.publicKeyBundle = publicKeyBundle;
    }

    public String getKeyFingerprint() {
        return keyFingerprint;
    }

    public void setKeyFingerprint(String keyFingerprint) {
        this.keyFingerprint = keyFingerprint;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(String createdAt) {
        this.createdAt = createdAt;
    }

    public boolean isActive() {
        return isActive;
    }

    public void setActive(boolean isActive) {
        this.isActive = isActive;
    }
}
