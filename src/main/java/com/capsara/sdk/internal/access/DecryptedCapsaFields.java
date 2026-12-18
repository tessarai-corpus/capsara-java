package com.capsara.sdk.internal.access;

import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaAccessControl;
import com.capsara.sdk.models.CapsaKeychain;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.CapsaSignature;
import com.capsara.sdk.models.CapsaStatus;
import com.capsara.sdk.models.EncryptedFile;

/** The parts a decrypted capsa is made from, as the decryptor has them. Not for application use. */
public final class DecryptedCapsaFields {
    /** Capsa ID. */
    public String id = "";
    /** Creator party ID. */
    public String creator = "";
    /** Fingerprint of the creator key bundle both signatures were verified against. */
    public String creatorKeyFingerprint = "";
    /** Creation time. */
    public String createdAt = "";
    /** Last update time. */
    public String updatedAt = "";
    /** Lifecycle status. */
    public CapsaStatus status;
    /** Capsa format version. */
    public String version = "";
    /** Cryptographic suite. */
    public String suite = "";
    /** Decrypted subject. */
    public String subject;
    /** Decrypted body. */
    public String body;
    /** Decrypted structured data. */
    public Object structured;
    /** The files, still encrypted. */
    public EncryptedFile[] files = new EncryptedFile[0];
    /** Access control. */
    public CapsaAccessControl accessControl;
    /** Keychain. */
    public CapsaKeychain keychain;
    /** The two signatures, verified. */
    public CapsaSignature[] signatures = new CapsaSignature[0];
    /** Unencrypted metadata. */
    public CapsaMetadata metadata;
    /** The sum of the signed file sizes. */
    public long totalSize;
    /** The capsa as received. */
    public Capsa encryptedCapsa;
    /** The master key; the decrypted capsa takes it over. */
    public byte[] masterKey;
}
