package com.capsara.sdk.builder;

import com.capsara.sdk.models.EncryptedFile;

/**
 * Encrypted file data with content.
 */
public final class EncryptedFileData {

    private EncryptedFile metadata;
    private byte[] data;

    public EncryptedFile getMetadata() {
        return metadata;
    }

    public void setMetadata(EncryptedFile metadata) {
        this.metadata = metadata;
    }

    public byte[] getData() {
        return data;
    }

    public void setData(byte[] data) {
        this.data = data;
    }
}
