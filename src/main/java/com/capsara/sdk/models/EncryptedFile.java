package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;

/** Matches API response. */
public final class EncryptedFile {

    @JsonProperty("fileId")
    private String fileId = "";

    @JsonProperty("encryptedFilename")
    private String encryptedFilename = "";

    @JsonProperty("filenameIV")
    private String filenameIV = "";

    @JsonProperty("filenameAuthTag")
    private String filenameAuthTag = "";

    @JsonProperty("iv")
    private String iv = "";

    @JsonProperty("authTag")
    private String authTag = "";

    @JsonProperty("mimetype")
    private String mimetype = "";

    @JsonProperty("size")
    private long size;

    @JsonProperty("hash")
    private String hash = "";

    @JsonProperty("hashAlgorithm")
    private String hashAlgorithm = "SHA-256";

    @JsonProperty("expiresAt")
    private String expiresAt;

    @JsonProperty("compressed")
    private Boolean compressed;

    @JsonProperty("compressionAlgorithm")
    private String compressionAlgorithm;

    private Long originalSize;

    @JsonProperty("transform")
    private String transform;

    /** Creates an empty value, to be filled through its setters. */
    public EncryptedFile() {
    }

    // Reading from JSON goes through here, so a member the server always sends cannot be left out
    @JsonCreator
    private EncryptedFile(
            @JsonProperty(value = "fileId", required = true) String fileId,
            @JsonProperty(value = "encryptedFilename", required = true) String encryptedFilename,
            @JsonProperty(value = "filenameIV", required = true) String filenameIV,
            @JsonProperty(value = "filenameAuthTag", required = true) String filenameAuthTag,
            @JsonProperty(value = "iv", required = true) String iv,
            @JsonProperty(value = "authTag", required = true) String authTag,
            @JsonProperty(value = "mimetype", required = true) String mimetype,
            @JsonProperty(value = "size", required = true) JsonNode size,
            @JsonProperty(value = "hash", required = true) String hash,
            @JsonProperty(value = "hashAlgorithm", required = true) String hashAlgorithm) {
        this.fileId = RequiredMember.of(fileId, "fileId");
        this.encryptedFilename = RequiredMember.of(encryptedFilename, "encryptedFilename");
        this.filenameIV = RequiredMember.of(filenameIV, "filenameIV");
        this.filenameAuthTag = RequiredMember.of(filenameAuthTag, "filenameAuthTag");
        this.iv = RequiredMember.of(iv, "iv");
        this.authTag = RequiredMember.of(authTag, "authTag");
        this.mimetype = RequiredMember.of(mimetype, "mimetype");
        this.size = RequiredMember.size(size, "size", 1);
        this.hash = RequiredMember.of(hash, "hash");
        this.hashAlgorithm = RequiredMember.of(hashAlgorithm, "hashAlgorithm");
    }

    public String getFileId() {
        return fileId;
    }

    public void setFileId(String fileId) {
        this.fileId = fileId;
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

    public String getMimetype() {
        return mimetype;
    }

    public void setMimetype(String mimetype) {
        this.mimetype = mimetype;
    }

    public long getSize() {
        return size;
    }

    public void setSize(long size) {
        this.size = size;
    }

    public String getHash() {
        return hash;
    }

    public void setHash(String hash) {
        this.hash = hash;
    }

    public String getHashAlgorithm() {
        return hashAlgorithm;
    }

    public void setHashAlgorithm(String hashAlgorithm) {
        this.hashAlgorithm = hashAlgorithm;
    }

    public String getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(String expiresAt) {
        this.expiresAt = expiresAt;
    }

    public Boolean getCompressed() {
        return compressed;
    }

    public void setCompressed(Boolean compressed) {
        this.compressed = compressed;
    }

    public String getCompressionAlgorithm() {
        return compressionAlgorithm;
    }

    public void setCompressionAlgorithm(String compressionAlgorithm) {
        this.compressionAlgorithm = compressionAlgorithm;
    }

    @JsonProperty("originalSize")
    public Long getOriginalSize() {
        return originalSize;
    }

    @JsonIgnore
    public void setOriginalSize(Long originalSize) {
        this.originalSize = originalSize;
    }

    @JsonProperty("originalSize")
    private void readOriginalSize(JsonNode node) {
        this.originalSize = node == null || node.isNull() ? null : RequiredMember.size(node, "originalSize", 1);
    }

    /** One-way transform reference (URL or @partyId/id). */
    public String getTransform() {
        return transform;
    }

    public void setTransform(String transform) {
        this.transform = transform;
    }
}
