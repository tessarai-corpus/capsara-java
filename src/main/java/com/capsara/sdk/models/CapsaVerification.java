package com.capsara.sdk.models;

import java.util.List;

/**
 * What verifying a capsa established. It exists only for a capsa whose two creator signatures both
 * verified: a capsa that fails is refused with an exception, never returned with a flag.
 */
public final class CapsaVerification {

    private static final List<String> ALGORITHMS = List.of("ML-DSA-87", "ECDSA-P384-SHA384");

    private final String capsaId;
    private final String suite;
    private final String creator;
    private final String creatorKeyFingerprint;

    CapsaVerification(String capsaId, String suite, String creator, String creatorKeyFingerprint) {
        this.capsaId = capsaId;
        this.suite = suite;
        this.creator = creator;
        this.creatorKeyFingerprint = creatorKeyFingerprint;
    }

    /** Both creator signatures verified. Always true. */
    public boolean isVerified() {
        return true;
    }

    /** The capsa that was verified. The ID is part of what the creator signed. */
    public String getCapsaId() {
        return capsaId;
    }

    /** Cryptographic suite: CAPSARA-PQ1. */
    public String getSuite() {
        return suite;
    }

    /** The party that created and signed the capsa. */
    public String getCreator() {
        return creator;
    }

    /**
     * Fingerprint of the creator key bundle both signatures were verified against, computed from the
     * signing keys the capsa carries.
     *
     * @return 64 lowercase hex characters. To know that this key is the creator's, compare it with a
     *     fingerprint you obtained from the creator, or with the server's attestation in the capsa's
     *     "created" audit entry (details.attestation.creatorKeyFingerprint)
     */
    public String getCreatorKeyFingerprint() {
        return creatorKeyFingerprint;
    }

    /** The two signature algorithms, both required: ML-DSA-87, then ECDSA-P384-SHA384. */
    public List<String> getAlgorithms() {
        return ALGORITHMS;
    }
}
