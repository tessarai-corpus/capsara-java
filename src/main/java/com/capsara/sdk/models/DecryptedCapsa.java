package com.capsara.sdk.models;

import com.capsara.sdk.internal.access.DecryptedCapsaFields;
import com.capsara.sdk.internal.access.SdkAccess;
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

    static {
        SdkAccess.register(new Access());
    }

    private byte[] masterKey;
    private boolean disposed;

    private String id = "";
    private String creator = "";
    private String createdAt = "";
    private String updatedAt = "";
    private CapsaStatus status;
    private String subject;
    private String body;
    private Object structured;
    private EncryptedFile[] files = new EncryptedFile[0];
    private CapsaAccessControl accessControl;
    private CapsaKeychain keychain;
    private CapsaSignature[] signatures = new CapsaSignature[0];
    private String creatorKeyFingerprint = "";
    private CapsaVerification verification;
    private String version = "";
    private String suite = "";
    private CapsaMetadata metadata;
    private CapsaStats stats = new CapsaStats(0, 0, null);
    private Capsa encryptedCapsa;
    private List<String> onBehalfOf;

    /** Capsa identifier. */
    public String getId() {
        return id;
    }

    /** Creator party ID. */
    public String getCreator() {
        return creator;
    }

    /** Creation timestamp (ISO 8601). */
    public String getCreatedAt() {
        return createdAt;
    }

    /** Last update timestamp (ISO 8601). */
    public String getUpdatedAt() {
        return updatedAt;
    }

    /** Lifecycle status, or null when missing; a status this SDK does not know is {@link CapsaStatus#UNKNOWN}. */
    public CapsaStatus getStatus() {
        return status;
    }

    /** Decrypted subject. */
    public String getSubject() {
        return subject;
    }

    /** Decrypted body/message. */
    public String getBody() {
        return body;
    }

    /** Decrypted structured data, a JSON object; null when the capsa has none. */
    @SuppressWarnings("unchecked")
    public Map<String, Object> getStructured() {
        return structured instanceof Map ? (Map<String, Object>) structured : null;
    }

    /** Encrypted file metadata. Files are decrypted on download. */
    public EncryptedFile[] getFiles() {
        return files;
    }

    /** Access control settings including expiration. */
    public CapsaAccessControl getAccessControl() {
        return accessControl;
    }

    /** Keychain entries. */
    public CapsaKeychain getKeychain() {
        return keychain;
    }

    /** The creator's two signatures. */
    public CapsaSignature[] getSignatures() {
        return signatures;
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

    /** What verifying this capsa established, before it was decrypted. */
    public CapsaVerification getVerification() {
        return verification;
    }

    /** Capsa format version. */
    public String getVersion() {
        return version;
    }

    /** Cryptographic suite. */
    public String getSuite() {
        return suite;
    }

    /** Unencrypted metadata (visible to server). */
    public CapsaMetadata getMetadata() {
        return metadata;
    }

    /** Size figures: the sum of the signed file sizes, the file count and the last access. */
    public CapsaStats getStats() {
        return stats;
    }

    /**
     * For a delegate: the recipients the server recorded this open for, as it stated them. Empty when it
     * recorded none (a delegate of several recipients that did not say whom it acted for). Null for a party
     * that is not a delegate on the capsa.
     */
    public List<String> getOnBehalfOf() {
        return onBehalfOf;
    }

    /** Original encrypted capsa for reference. */
    public Capsa getEncryptedCapsa() {
        return encryptedCapsa;
    }


    /**
     * Overwrites and drops this object's copy of the capsa's master key. The client keeps its own cached
     * copy, which later downloads use, until clearCache() or close().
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

    /** Made by the SDK when it decrypts a capsa. */
    DecryptedCapsa() {
    }

    /** The SDK's own access to the fields it fills in. */
    private static final class Access implements SdkAccess.Results {
        @Override
        public DecryptedCapsa decryptedCapsa(DecryptedCapsaFields fields) {
            DecryptedCapsa decrypted = new DecryptedCapsa();
            decrypted.id = fields.id;
            decrypted.creator = fields.creator;
            decrypted.creatorKeyFingerprint = fields.creatorKeyFingerprint;
            decrypted.verification = capsaVerification(fields.id, fields.suite, fields.creator,
                    fields.creatorKeyFingerprint);
            decrypted.createdAt = fields.createdAt;
            decrypted.updatedAt = fields.updatedAt;
            decrypted.status = fields.status;
            decrypted.version = fields.version;
            decrypted.suite = fields.suite;
            decrypted.subject = fields.subject;
            decrypted.body = fields.body;
            decrypted.structured = fields.structured;
            decrypted.files = fields.files;
            decrypted.accessControl = fields.accessControl;
            decrypted.keychain = fields.keychain;
            decrypted.signatures = fields.signatures;
            decrypted.metadata = fields.metadata;
            decrypted.stats = new CapsaStats(fields.totalSize, fields.files == null ? 0 : fields.files.length, null);
            decrypted.encryptedCapsa = fields.encryptedCapsa;
            decrypted.masterKey = fields.masterKey;
            return decrypted;
        }

        @Override
        public CapsaVerification capsaVerification(String capsaId, String suite, String creator,
                String creatorKeyFingerprint) {
            return new CapsaVerification(capsaId, suite, creator, creatorKeyFingerprint);
        }

        @Override
        public void setJson(Capsa capsa, String text) {
            capsa.setFetchedJson(text);
        }

        @Override
        public byte[] masterKey(DecryptedCapsa capsa) {
            if (capsa.disposed) {
                throw new IllegalStateException("DecryptedCapsa has been disposed");
            }
            if (capsa.masterKey == null) {
                throw new IllegalStateException("Master key not available");
            }
            return capsa.masterKey;
        }

        @Override
        public void setOnBehalfOf(DecryptedCapsa capsa, List<String> onBehalfOf) {
            capsa.onBehalfOf = onBehalfOf;
        }

        @Override
        public void setOnBehalfOf(DecryptedFileResult file, List<String> onBehalfOf) {
            file.setOnBehalfOf(onBehalfOf);
        }

        @Override
        public void setFileId(DecryptedFileResult file, String fileId) {
            file.setFileId(fileId);
        }

        @Override
        public DecryptedFileInfo fileInfo(String filename, String safeFilename, long size, List<String> onBehalfOf) {
            return new DecryptedFileInfo(filename, safeFilename, size, onBehalfOf);
        }

        @Override
        public FailedFile failedFile(String fileId, String code, String message) {
            return new FailedFile(fileId, code, message);
        }

        @Override
        public CapsaWithFiles capsaWithFiles(DecryptedCapsa capsa, List<DecryptedFileResult> files,
                List<FailedFile> failedFiles) {
            return new CapsaWithFiles(capsa, files, failedFiles);
        }
    }
}
