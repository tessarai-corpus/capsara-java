package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * What a capsa carries so that a receiver can verify its creator: the creator's two signing public keys and
 * a hash of its two encryption keys. The creator's encryption keys themselves are not in a capsa.
 */
public final class CreatorSigningKeys {

    @JsonProperty("mlDsa87PublicKey")
    private String mlDsa87PublicKey = "";

    @JsonProperty("ecdsaP384PublicKey")
    private String ecdsaP384PublicKey = "";

    @JsonProperty("encryptionKeysHash")
    private String encryptionKeysHash = "";

    /** Creates an empty value, to be filled through its setters. */
    public CreatorSigningKeys() {
    }

    // Reading from JSON goes through here, so a member the server always sends cannot be left out
    @JsonCreator
    private CreatorSigningKeys(
            @JsonProperty(value = "mlDsa87PublicKey", required = true) String mlDsa87PublicKey,
            @JsonProperty(value = "ecdsaP384PublicKey", required = true) String ecdsaP384PublicKey,
            @JsonProperty(value = "encryptionKeysHash", required = true) String encryptionKeysHash) {
        this.mlDsa87PublicKey = RequiredMember.of(mlDsa87PublicKey, "mlDsa87PublicKey");
        this.ecdsaP384PublicKey = RequiredMember.of(ecdsaP384PublicKey, "ecdsaP384PublicKey");
        this.encryptionKeysHash = RequiredMember.of(encryptionKeysHash, "encryptionKeysHash");
    }

    /** ML-DSA-87 public key, unpadded base64url. */
    public String getMlDsa87PublicKey() {
        return mlDsa87PublicKey;
    }

    public void setMlDsa87PublicKey(String mlDsa87PublicKey) {
        this.mlDsa87PublicKey = mlDsa87PublicKey;
    }

    /** P-384 signature public key, unpadded base64url. */
    public String getEcdsaP384PublicKey() {
        return ecdsaP384PublicKey;
    }

    public void setEcdsaP384PublicKey(String ecdsaP384PublicKey) {
        this.ecdsaP384PublicKey = ecdsaP384PublicKey;
    }

    /** Hash of the creator's two encryption keys, 64 lowercase hex characters. */
    public String getEncryptionKeysHash() {
        return encryptionKeysHash;
    }

    public void setEncryptionKeysHash(String encryptionKeysHash) {
        this.encryptionKeysHash = encryptionKeysHash;
    }
}
