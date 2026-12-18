package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;

/** Matches API GET /capsas/:id response. */
public final class Capsa {

    @JsonIgnore
    private transient String json;

    @JsonProperty("id")
    private String id = "";

    @JsonProperty("createdAt")
    private String createdAt = "";

    @JsonProperty("updatedAt")
    private String updatedAt = "";

    @JsonProperty("status")
    private CapsaStatus status;

    @JsonProperty("creator")
    private String creator = "";

    @JsonProperty("version")
    private String version = "";

    @JsonProperty("suite")
    private String suite = "";

    @JsonProperty("keyCommitment")
    private String keyCommitment = "";

    @JsonProperty("creatorSigningKeys")
    private CreatorSigningKeys creatorSigningKeys;

    @JsonProperty("signatures")
    private CapsaSignature[] signatures = new CapsaSignature[0];

    @JsonProperty("keychain")
    private CapsaKeychain keychain = new CapsaKeychain();

    @JsonProperty("files")
    private EncryptedFile[] files = new EncryptedFile[0];

    @JsonProperty("encryptedStructured")
    private String encryptedStructured;

    @JsonProperty("structuredIV")
    private String structuredIV;

    @JsonProperty("structuredAuthTag")
    private String structuredAuthTag;

    @JsonProperty("encryptedSubject")
    private String encryptedSubject;

    @JsonProperty("subjectIV")
    private String subjectIV;

    @JsonProperty("subjectAuthTag")
    private String subjectAuthTag;

    @JsonProperty("encryptedBody")
    private String encryptedBody;

    @JsonProperty("bodyIV")
    private String bodyIV;

    @JsonProperty("bodyAuthTag")
    private String bodyAuthTag;

    @JsonProperty("accessControl")
    private CapsaAccessControl accessControl = new CapsaAccessControl();

    @JsonProperty("metadata")
    private CapsaMetadata metadata;

    private long totalSize;

    /** Creates an empty value, to be filled through its setters. */
    public Capsa() {
    }

    // Reading from JSON goes through here, so a member the server always sends cannot be left out
    @JsonCreator
    private Capsa(
            @JsonProperty(value = "id", required = true) String id,
            @JsonProperty(value = "createdAt", required = true) String createdAt,
            @JsonProperty(value = "updatedAt", required = true) String updatedAt,
            @JsonProperty(value = "creator", required = true) String creator,
            @JsonProperty(value = "version", required = true) String version,
            @JsonProperty(value = "suite", required = true) String suite,
            @JsonProperty(value = "keyCommitment", required = true) String keyCommitment,
            @JsonProperty(value = "signatures", required = true) CapsaSignature[] signatures,
            @JsonProperty(value = "keychain", required = true) CapsaKeychain keychain,
            @JsonProperty(value = "files", required = true) EncryptedFile[] files,
            @JsonProperty(value = "accessControl", required = true) CapsaAccessControl accessControl,
            @JsonProperty(value = "totalSize", required = true) JsonNode totalSize) {
        this.id = RequiredMember.of(id, "id");
        this.createdAt = RequiredMember.of(createdAt, "createdAt");
        this.updatedAt = RequiredMember.of(updatedAt, "updatedAt");
        this.creator = RequiredMember.of(creator, "creator");
        this.version = RequiredMember.of(version, "version");
        this.suite = RequiredMember.of(suite, "suite");
        this.keyCommitment = RequiredMember.of(keyCommitment, "keyCommitment");
        this.signatures = RequiredMember.of(signatures, "signatures");
        this.keychain = RequiredMember.of(keychain, "keychain");
        this.files = RequiredMember.of(files, "files");
        this.accessControl = RequiredMember.of(accessControl, "accessControl");
        this.totalSize = RequiredMember.size(totalSize, "totalSize", 0);
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(String createdAt) {
        this.createdAt = createdAt;
    }

    public String getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(String updatedAt) {
        this.updatedAt = updatedAt;
    }

    /** Lifecycle status, or null when missing; a status this SDK does not know is {@link CapsaStatus#UNKNOWN}. */
    public CapsaStatus getStatus() {
        return status;
    }

    public void setStatus(CapsaStatus status) {
        this.status = status;
    }

    public String getCreator() {
        return creator;
    }

    public void setCreator(String creator) {
        this.creator = creator;
    }

    /** Capsa format version, {@code 3.0.0}. */
    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    /** Cryptographic suite, {@code CAPSARA-PQ1}. */
    public String getSuite() {
        return suite;
    }

    public void setSuite(String suite) {
        this.suite = suite;
    }

    /** Commitment to the capsa's master key, 64 lowercase hex characters. */
    public String getKeyCommitment() {
        return keyCommitment;
    }

    public void setKeyCommitment(String keyCommitment) {
        this.keyCommitment = keyCommitment;
    }

    /** The creator's signing keys the server verified both signatures with at upload. */
    public CreatorSigningKeys getCreatorSigningKeys() {
        return creatorSigningKeys;
    }

    public void setCreatorSigningKeys(CreatorSigningKeys creatorSigningKeys) {
        this.creatorSigningKeys = creatorSigningKeys;
    }

    /** The creator's two signatures: ML-DSA-87, then ECDSA-P384-SHA384. */
    public CapsaSignature[] getSignatures() {
        return signatures;
    }

    public void setSignatures(CapsaSignature[] signatures) {
        this.signatures = signatures;
    }

    public CapsaKeychain getKeychain() {
        return keychain;
    }

    public void setKeychain(CapsaKeychain keychain) {
        this.keychain = keychain;
    }

    public EncryptedFile[] getFiles() {
        return files;
    }

    public void setFiles(EncryptedFile[] files) {
        this.files = files;
    }

    public String getEncryptedStructured() {
        return encryptedStructured;
    }

    public void setEncryptedStructured(String encryptedStructured) {
        this.encryptedStructured = encryptedStructured;
    }

    public String getStructuredIV() {
        return structuredIV;
    }

    public void setStructuredIV(String structuredIV) {
        this.structuredIV = structuredIV;
    }

    public String getStructuredAuthTag() {
        return structuredAuthTag;
    }

    public void setStructuredAuthTag(String structuredAuthTag) {
        this.structuredAuthTag = structuredAuthTag;
    }

    public String getEncryptedSubject() {
        return encryptedSubject;
    }

    public void setEncryptedSubject(String encryptedSubject) {
        this.encryptedSubject = encryptedSubject;
    }

    public String getSubjectIV() {
        return subjectIV;
    }

    public void setSubjectIV(String subjectIV) {
        this.subjectIV = subjectIV;
    }

    public String getSubjectAuthTag() {
        return subjectAuthTag;
    }

    public void setSubjectAuthTag(String subjectAuthTag) {
        this.subjectAuthTag = subjectAuthTag;
    }

    public String getEncryptedBody() {
        return encryptedBody;
    }

    public void setEncryptedBody(String encryptedBody) {
        this.encryptedBody = encryptedBody;
    }

    public String getBodyIV() {
        return bodyIV;
    }

    public void setBodyIV(String bodyIV) {
        this.bodyIV = bodyIV;
    }

    public String getBodyAuthTag() {
        return bodyAuthTag;
    }

    public void setBodyAuthTag(String bodyAuthTag) {
        this.bodyAuthTag = bodyAuthTag;
    }

    public CapsaAccessControl getAccessControl() {
        return accessControl;
    }

    public void setAccessControl(CapsaAccessControl accessControl) {
        this.accessControl = accessControl;
    }

    public CapsaMetadata getMetadata() {
        return metadata;
    }

    public void setMetadata(CapsaMetadata metadata) {
        this.metadata = metadata;
    }

    /**
     * Total encrypted file bytes as the response states it. A capsa whose JSON leaves it out, or gives a
     * value that is not a whole number from 0 to 2^53 - 1, fails to read.
     */
    @JsonProperty("totalSize")
    public long getTotalSize() {
        return totalSize;
    }

    @JsonIgnore
    public void setTotalSize(long totalSize) {
        this.totalSize = totalSize;
    }

    /**
     * The JSON text the server sent for this capsa, on a capsa that getCapsaRawAsync returned; null on any
     * other capsa. Store it to keep the capsa, and pass it to CapsaraClient.verifyCapsa to verify it later.
     * It is not written when the capsa itself is turned into JSON.
     *
     * @return the JSON text, or null
     */
    @JsonIgnore
    public String getJson() {
        return json;
    }

    /** Set by the SDK when it fetches a capsa. */
    void setFetchedJson(String text) {
        this.json = text;
    }
}
