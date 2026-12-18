package com.capsara.sdk.models;

import com.capsara.sdk.internal.utils.Arguments;

/**
 * The creator key a capsa must have been signed with, for {@link VerifyCapsaOptions}: the fingerprint of
 * the creator's key bundle, or the bundle itself.
 */
public final class ExpectedCreatorKey {

    private final String fingerprint;
    private final PublicKeyBundle publicKeyBundle;

    private ExpectedCreatorKey(String fingerprint, PublicKeyBundle publicKeyBundle) {
        this.fingerprint = fingerprint;
        this.publicKeyBundle = publicKeyBundle;
    }

    /**
     * The creator's key, by its fingerprint.
     *
     * @param fingerprint 64 lowercase hex characters
     * @return the value
     */
    public static ExpectedCreatorKey fromFingerprint(String fingerprint) {
        Arguments.require("fingerprint", fingerprint);
        return new ExpectedCreatorKey(fingerprint, null);
    }

    /**
     * The creator's key, as its public key bundle.
     *
     * @param publicKeyBundle the creator's public key bundle
     * @return the value
     */
    public static ExpectedCreatorKey fromBundle(PublicKeyBundle publicKeyBundle) {
        Arguments.require("publicKeyBundle", publicKeyBundle);
        return new ExpectedCreatorKey(null, publicKeyBundle);
    }

    /** @return the fingerprint given, or null for {@link #fromBundle} */
    public String getFingerprint() {
        return fingerprint;
    }

    /** @return the public key bundle given, or null for {@link #fromFingerprint} */
    public PublicKeyBundle getPublicKeyBundle() {
        return publicKeyBundle;
    }
}
