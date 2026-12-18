package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Keychain containing encrypted master key copies for authorized parties. */
public final class CapsaKeychain {

    @JsonProperty("keys")
    private KeychainEntry[] keys = new KeychainEntry[0];

    @JsonProperty("digests")
    private String[] digests;

    /** Creates an empty value, to be filled through its setters. */
    public CapsaKeychain() {
    }

    // Reading from JSON goes through here, so a member the server always sends cannot be left out
    @JsonCreator
    private CapsaKeychain(
            @JsonProperty(value = "keys", required = true) KeychainEntry[] keys) {
        this.keys = RequiredMember.of(keys, "keys");
    }

    public KeychainEntry[] getKeys() {
        return keys;
    }

    public void setKeys(KeychainEntry[] keys) {
        this.keys = keys;
    }

    /**
     * Digests of every entry of the capsa's keychain, in keychain order.
     *
     * @return the digests the server returned beside the caller's own entry, or null for a capsa that was
     *     not fetched from the server
     */
    public String[] getDigests() {
        return digests;
    }

    public void setDigests(String[] digests) {
        this.digests = digests;
    }
}
