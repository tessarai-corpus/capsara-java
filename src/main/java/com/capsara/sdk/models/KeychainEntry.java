package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Single entry in a capsa keychain, holding an encrypted master key for one party. */
public final class KeychainEntry {

    @JsonProperty("party")
    private String party = "";

    @JsonProperty("encryptedKey")
    private String encryptedKey = "";

    @JsonProperty("kemCiphertext")
    private String kemCiphertext = "";

    @JsonProperty("iv")
    private String iv = "";

    @JsonProperty("salt")
    private String salt = "";

    @JsonProperty("fingerprint")
    private String fingerprint = "";

    @JsonProperty("permissions")
    private String[] permissions = new String[0];

    @JsonProperty("actingFor")
    private String[] actingFor;

    @JsonProperty("revoked")
    private Boolean revoked;

    /** Creates an empty value, to be filled through its setters. */
    public KeychainEntry() {
    }

    // Reading from JSON goes through here, so a member the server always sends cannot be left out
    @JsonCreator
    private KeychainEntry(
            @JsonProperty(value = "party", required = true) String party,
            @JsonProperty(value = "encryptedKey", required = true) String encryptedKey,
            @JsonProperty(value = "kemCiphertext", required = true) String kemCiphertext,
            @JsonProperty(value = "iv", required = true) String iv,
            @JsonProperty(value = "salt", required = true) String salt,
            @JsonProperty(value = "fingerprint", required = true) String fingerprint,
            @JsonProperty(value = "permissions", required = true) String[] permissions) {
        this.party = RequiredMember.of(party, "party");
        this.encryptedKey = RequiredMember.of(encryptedKey, "encryptedKey");
        this.kemCiphertext = RequiredMember.of(kemCiphertext, "kemCiphertext");
        this.iv = RequiredMember.of(iv, "iv");
        this.salt = RequiredMember.of(salt, "salt");
        this.fingerprint = RequiredMember.of(fingerprint, "fingerprint");
        this.permissions = RequiredMember.of(permissions, "permissions");
    }

    public String getParty() {
        return party;
    }

    public void setParty(String party) {
        this.party = party;
    }

    public String getEncryptedKey() {
        return encryptedKey;
    }

    public void setEncryptedKey(String encryptedKey) {
        this.encryptedKey = encryptedKey;
    }

    /** Key encapsulation ciphertext for this party, unpadded base64url; empty when the entry has no key. */
    public String getKemCiphertext() {
        return kemCiphertext;
    }

    public void setKemCiphertext(String kemCiphertext) {
        this.kemCiphertext = kemCiphertext;
    }

    /** Random value of this entry that keeps its digest opaque, unpadded base64url of 16 bytes. */
    public String getSalt() {
        return salt;
    }

    public void setSalt(String salt) {
        this.salt = salt;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public String getFingerprint() {
        return fingerprint;
    }

    public void setFingerprint(String fingerprint) {
        this.fingerprint = fingerprint;
    }

    public String[] getPermissions() {
        return permissions;
    }

    public void setPermissions(String[] permissions) {
        this.permissions = permissions;
    }

    public String[] getActingFor() {
        return actingFor;
    }

    public void setActingFor(String[] actingFor) {
        this.actingFor = actingFor;
    }

    public Boolean getRevoked() {
        return revoked;
    }

    public void setRevoked(Boolean revoked) {
        this.revoked = revoked;
    }
}
