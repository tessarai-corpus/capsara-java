package com.capsara.sdk.internal.cache;

import com.capsara.sdk.models.EncryptedFile;

/**
 * Cached file metadata for decryption. It is always taken from a capsa whose signatures were verified,
 * never from a download response.
 */
public final class CachedFileMetadata {

    private String fileId = "";
    private String iv = "";
    private String authTag = "";
    private boolean compressed;
    private long size;
    private String hash = "";
    private Long originalSize;
    private String encryptedFilename = "";
    private String filenameIV = "";
    private String filenameAuthTag = "";

    /**
     * The metadata a download of one file needs, taken from a capsa whose signatures were verified.
     *
     * @param file the file's entry in the verified capsa
     * @return the cached form
     */
    public static CachedFileMetadata from(EncryptedFile file) {
        CachedFileMetadata cached = new CachedFileMetadata();
        cached.setFileId(file.getFileId());
        cached.setIv(file.getIv());
        cached.setAuthTag(file.getAuthTag());
        cached.setCompressed(file.getCompressed() != null && file.getCompressed());
        cached.setOriginalSize(file.getOriginalSize());
        cached.setSize(file.getSize());
        cached.setHash(file.getHash());
        cached.setEncryptedFilename(file.getEncryptedFilename());
        cached.setFilenameIV(file.getFilenameIV());
        cached.setFilenameAuthTag(file.getFilenameAuthTag());
        return cached;
    }

    public String getFileId() {
        return fileId;
    }

    public void setFileId(String fileId) {
        this.fileId = fileId;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public String getAuthTag() {
        return authTag;
    }

    public void setAuthTag(String authTag) {
        this.authTag = authTag;
    }

    public boolean isCompressed() {
        return compressed;
    }

    public void setCompressed(boolean compressed) {
        this.compressed = compressed;
    }

    /** The signed size of the encrypted file in bytes; a download of another length is refused. */
    public long getSize() {
        return size;
    }

    public void setSize(long size) {
        this.size = size;
    }

    /** SHA-256 of the encrypted file, lowercase hex; a download is checked against it before it is decrypted. */
    public String getHash() {
        return hash;
    }

    public void setHash(String hash) {
        this.hash = hash;
    }

    /** The signed size of the content before compression, or null when the file is not compressed. */
    public Long getOriginalSize() {
        return originalSize;
    }

    public void setOriginalSize(Long originalSize) {
        this.originalSize = originalSize;
    }

    public String getEncryptedFilename() {
        return encryptedFilename;
    }

    public void setEncryptedFilename(String encryptedFilename) {
        this.encryptedFilename = encryptedFilename;
    }

    public String getFilenameIV() {
        return filenameIV;
    }

    public void setFilenameIV(String filenameIV) {
        this.filenameIV = filenameIV;
    }

    public String getFilenameAuthTag() {
        return filenameAuthTag;
    }

    public void setFilenameAuthTag(String filenameAuthTag) {
        this.filenameAuthTag = filenameAuthTag;
    }
}
