package com.capsara.sdk.models;

import com.capsara.sdk.internal.crypto.SecureMemory;

import java.util.List;
import java.util.Map;

/**
 * Decrypted capsa with plaintext subject, body, and structured data.
 * <p>
 * File contents remain encrypted until explicitly downloaded via
 * {@link com.capsara.sdk.CapsaraClient#downloadFileAsync}.
 * <p>
 * Implements AutoCloseable to securely clear the master key from memory.
 * Call {@link #close()} or use try-with-resources when done.
 */
public final class DecryptedCapsa implements AutoCloseable {

    private byte[] masterKey;
    private boolean disposed;

    private String id = "";
    private String creator = "";
    private String createdAt = "";
    private String updatedAt = "";
    private String status;
    private String subject;
    private String body;
    private Object structured;
    private EncryptedFile[] files = new EncryptedFile[0];
    private CapsaAccessControl accessControl;
    private CapsaKeychain keychain;
    private CapsaSignature[] signatures = new CapsaSignature[0];
    private String creatorKeyFingerprint = "";
    private String version = "";
    private String suite = "";
    private CapsaMetadata metadata;
    private long totalSize;
    private Capsa encryptedCapsa;
    private List<String> onBehalfOf;

    /** Capsa identifier. */
    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    /** Creator party ID. */
    public String getCreator() {
        return creator;
    }

    public void setCreator(String creator) {
        this.creator = creator;
    }

    /** Creation timestamp (ISO 8601). */
    public String getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(String createdAt) {
        this.createdAt = createdAt;
    }

    /** Last update timestamp (ISO 8601). */
    public String getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(String updatedAt) {
        this.updatedAt = updatedAt;
    }

    /** Status string as the server sent it, or null when missing. */
    public String getStatus() {
        return status;
    }

    /** Status as a {@link CapsaStatus}, or null when missing or not a known value. */
    public CapsaStatus getStatusValue() {
        return CapsaStatus.fromString(status);
    }

    public void setStatus(String status) {
        this.status = status;
    }

    /** Decrypted subject. */
    public String getSubject() {
        return subject;
    }

    public void setSubject(String subject) {
        this.subject = subject;
    }

    /** Decrypted body/message. */
    public String getBody() {
        return body;
    }

    public void setBody(String body) {
        this.body = body;
    }

    /** Decrypted structured data when it is a JSON object, else null. */
    @SuppressWarnings("unchecked")
    public Map<String, Object> getStructured() {
        return structured instanceof Map ? (Map<String, Object>) structured : null;
    }

    /** Decrypted structured data as parsed: a Map, List, String, Number, Boolean, or null. */
    public Object getStructuredValue() {
        return structured;
    }

    public void setStructured(Object structured) {
        this.structured = structured;
    }

    /** Encrypted file metadata. Files are decrypted on download. */
    public EncryptedFile[] getFiles() {
        return files;
    }

    public void setFiles(EncryptedFile[] files) {
        this.files = files;
    }

    /** Access control settings including expiration. */
    public CapsaAccessControl getAccessControl() {
        return accessControl;
    }

    public void setAccessControl(CapsaAccessControl accessControl) {
        this.accessControl = accessControl;
    }

    /** Keychain entries. */
    public CapsaKeychain getKeychain() {
        return keychain;
    }

    public void setKeychain(CapsaKeychain keychain) {
        this.keychain = keychain;
    }

    /** The creator's two signatures. */
    public CapsaSignature[] getSignatures() {
        return signatures;
    }

    public void setSignatures(CapsaSignature[] signatures) {
        this.signatures = signatures;
    }

    /**
     * Fingerprint of the creator key bundle both signatures were verified against.
     *
     * @return 64 lowercase hex characters; compare it with a fingerprint you obtained from the creator to
     *     know which key signed this capsa
     */
    public String getCreatorKeyFingerprint() {
        return creatorKeyFingerprint;
    }

    public void setCreatorKeyFingerprint(String creatorKeyFingerprint) {
        this.creatorKeyFingerprint = creatorKeyFingerprint;
    }

    /** Capsa format version. */
    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    /** Cryptographic suite. */
    public String getSuite() {
        return suite;
    }

    public void setSuite(String suite) {
        this.suite = suite;
    }

    /** Unencrypted metadata (visible to server). */
    public CapsaMetadata getMetadata() {
        return metadata;
    }

    public void setMetadata(CapsaMetadata metadata) {
        this.metadata = metadata;
    }

    /** Sum of the signed sizes of all encrypted files, in bytes. */
    public long getTotalSize() {
        return totalSize;
    }

    public void setTotalSize(long totalSize) {
        this.totalSize = totalSize;
    }

    /** Number of files in this capsa. */
    public int getFileCount() {
        return files != null ? files.length : 0;
    }

    /**
     * For a delegate: the recipients the server recorded this open for, as it stated them. Empty when it
     * recorded none (a delegate of several recipients that did not say whom it acted for). Null for a party
     * that is not a delegate on the capsa.
     */
    public List<String> getOnBehalfOf() {
        return onBehalfOf;
    }

    public void setOnBehalfOf(List<String> onBehalfOf) {
        this.onBehalfOf = onBehalfOf;
    }

    /** Original encrypted capsa for reference. */
    public Capsa getEncryptedCapsa() {
        return encryptedCapsa;
    }

    public void setEncryptedCapsa(Capsa encryptedCapsa) {
        this.encryptedCapsa = encryptedCapsa;
    }

    /**
     * Get the decrypted master key for file decryption.
     * <p>
     * SECURITY: This key is only valid for THIS capsa. Compromise does not
     * affect other capsas or the party's private key.
     * <p>
     * Call {@link #clearMasterKey()} or {@link #close()} when done.
     *
     * @return decrypted AES-256 master key
     * @throws IllegalStateException if disposed or key not available
     */
    public byte[] getMasterKey() {
        if (disposed) {
            throw new IllegalStateException("DecryptedCapsa has been disposed");
        }
        if (masterKey == null) {
            throw new IllegalStateException("Master key not available");
        }
        return masterKey;
    }

    /** Set by the SDK when the capsa is decrypted; {@link #close()} clears it. */
    public void setMasterKey(byte[] key) {
        this.masterKey = key;
    }

    /**
     * Clear the master key from memory.
     */
    public void clearMasterKey() {
        if (masterKey != null) {
            SecureMemory.clear(masterKey);
            masterKey = null;
        }
    }

    /**
     * Dispose and clear master key.
     */
    @Override
    public void close() {
        if (!disposed) {
            clearMasterKey();
            disposed = true;
        }
    }
}
