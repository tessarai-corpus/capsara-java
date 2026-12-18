package com.capsara.sdk.builder;

import com.capsara.sdk.models.RecipientKeyFingerprint;

/**
 * Result of building a capsa, ready for upload.
 */
public final class BuiltCapsa {

    private CapsaUploadData capsa;
    private EncryptedFileData[] files;
    private RecipientKeyFingerprint[] recipientKeyFingerprints = new RecipientKeyFingerprint[0];

    /**
     * The keys this capsa was wrapped to.
     *
     * @return one element per keychain entry, in keychain order: the party and the fingerprint computed
     *     from the key bundle that entry was built for
     */
    public RecipientKeyFingerprint[] getRecipientKeyFingerprints() {
        return recipientKeyFingerprints;
    }

    public void setRecipientKeyFingerprints(RecipientKeyFingerprint[] recipientKeyFingerprints) {
        this.recipientKeyFingerprints = recipientKeyFingerprints;
    }

    public CapsaUploadData getCapsa() {
        return capsa;
    }

    public void setCapsa(CapsaUploadData capsa) {
        this.capsa = capsa;
    }

    public EncryptedFileData[] getFiles() {
        return files;
    }

    public void setFiles(EncryptedFileData[] files) {
        this.files = files;
    }

}
