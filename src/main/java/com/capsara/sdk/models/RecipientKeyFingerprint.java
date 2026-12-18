package com.capsara.sdk.models;

import com.capsara.sdk.internal.utils.Arguments;

/**
 * The party of one keychain entry of a built capsa and the fingerprint of the key bundle that entry was built
 * for. Log these to record which keys a capsa went to.
 */
public final class RecipientKeyFingerprint {

    private final String party;
    private final String fingerprint;

    /** Pairs a keychain entry's party with the fingerprint computed from its key bundle. */
    public RecipientKeyFingerprint(String party, String fingerprint) {
        Arguments.require("party", party, "fingerprint", fingerprint);
        this.party = party;
        this.fingerprint = fingerprint;
    }

    public String getParty() {
        return party;
    }

    /** Fingerprint of the key bundle, 64 lowercase hex characters. */
    public String getFingerprint() {
        return fingerprint;
    }
}
