package com.capsara.sdk.models;

import com.capsara.sdk.internal.utils.Arguments;

import com.fasterxml.jackson.annotation.JsonCreator;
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
        Arguments.require("algorithm", algorithm, "signature", signature);
        this.algorithm = algorithm;
        this.signature = signature;
    }

    // Reading from JSON goes through here, so a member the server always sends cannot be left out
    @JsonCreator
    private static CapsaSignature read(
            @JsonProperty(value = "algorithm", required = true) String algorithm,
            @JsonProperty(value = "signature", required = true) String signature) {
        return new CapsaSignature(
                RequiredMember.of(algorithm, "algorithm"), RequiredMember.of(signature, "signature"));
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
