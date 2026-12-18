package com.capsara.sdk.models;

/** A file getCapsaWithFilesAsync could not download, and why. */
public final class FailedFile {

    private final String fileId;
    private final String code;
    private final String message;

    FailedFile(String fileId, String code, String message) {
        this.fileId = fileId;
        this.code = code;
        this.message = message;
    }

    /** The file's ID. */
    public String getFileId() {
        return fileId;
    }

    /**
     * FILE_EXPIRED for a file past its own expiry; FILE_HASH_MISMATCH or DOWNLOAD_FAILED for bytes that are not
     * the signed ones or cannot be fetched or decrypted.
     */
    public String getCode() {
        return code;
    }

    /** What went wrong, in words. */
    public String getMessage() {
        return message;
    }
}
