package com.capsara.sdk.models;

import com.capsara.sdk.internal.utils.Arguments;

/** A newly generated key bundle: the public bundle to register and the private bundle to store. */
public final class GeneratedKeyBundle {

    private final PublicKeyBundle publicKeyBundle;
    private final String privateKeyBundle;
    private final String publicKeyFingerprint;

    /**
     * Holds a generated key bundle.
     *
     * @param publicKeyBundle      the public key bundle
     * @param privateKeyBundle     the private key bundle text
     * @param publicKeyFingerprint fingerprint of the public key bundle
     */
    public GeneratedKeyBundle(PublicKeyBundle publicKeyBundle, String privateKeyBundle,
            String publicKeyFingerprint) {
        Arguments.require("publicKeyBundle", publicKeyBundle, "privateKeyBundle", privateKeyBundle,
                "publicKeyFingerprint", publicKeyFingerprint);
        this.publicKeyBundle = publicKeyBundle;
        this.privateKeyBundle = privateKeyBundle;
        this.publicKeyFingerprint = publicKeyFingerprint;
    }

    /** The public key bundle to register with {@code addPublicKeyAsync}. */
    public PublicKeyBundle getPublicKeyBundle() {
        return publicKeyBundle;
    }

    /**
     * The private key bundle text: the value {@code setPrivateKey} takes.
     *
     * @return plaintext secret material; storing it securely is the application's responsibility
     */
    public String getPrivateKeyBundle() {
        return privateKeyBundle;
    }

    /** Fingerprint of the public key bundle, 64 lowercase hex characters. */
    public String getPublicKeyFingerprint() {
        return publicKeyFingerprint;
    }

    /** The suite identifier, {@code CAPSARA-PQ1}. */
    public String getSuite() {
        return PublicKeyBundle.SUITE;
    }
}
