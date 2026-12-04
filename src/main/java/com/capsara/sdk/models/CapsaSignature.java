package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * One of the two signatures of a capsa by its creator. Every capsa carries exactly two, over the same data:
 * {@code ML-DSA-87} first, then {@code ECDSA-P384-SHA384}.
 */
public final class CapsaSignature {

    @JsonProperty("algorithm")
    private String algorithm = "";

    @JsonProperty("signature")
    private String signature = "";

    /** Creates an empty signature, for deserialization. */
    public CapsaSignature() {
    }

    /** Creates a signature with its algorithm name and unpadded base64url value. */
    public CapsaSignature(String algorithm, String signature) {
        this.algorithm = algorithm;
        this.signature = signature;
    }

    /** {@code ML-DSA-87} or {@code ECDSA-P384-SHA384}. */
    public String getAlgorithm() {
        return algorithm;
    }

    public void setAlgorithm(String algorithm) {
        this.algorithm = algorithm;
    }

    /** The signature bytes, unpadded base64url. */
    public String getSignature() {
        return signature;
    }

    public void setSignature(String signature) {
        this.signature = signature;
    }
}
