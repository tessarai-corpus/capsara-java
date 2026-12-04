package com.capsara.sdk.internal.crypto;

import com.capsara.sdk.models.CapsaSignature;

/**
 * The two signatures every capsa carries, over the same message: ML-DSA-87 and ECDSA P-384. The set of
 * algorithms is fixed here and is never read from a capsa.
 */
public final class SignatureProvider {

    private static final Pq1Backend BACKEND = Pq1Backend.get();

    private SignatureProvider() {
    }

    /**
     * Sign a canonical string with both of the creator's signing keys.
     *
     * @param canonicalString the string to sign; its UTF-8 bytes are signed directly
     * @param creator         the creator's private key bundle
     * @return the ML-DSA-87 signature, then the ECDSA-P384-SHA384 signature, in wire form
     */
    public static CapsaSignature[] sign(String canonicalString, LoadedPrivateKeyBundle creator) {
        byte[] message = Bytes.utf8(canonicalString);
        // The ECDSA key of a bundle is never its ECDH key
        byte[] mlDsa = BACKEND.mlDsaSign(creator.getMlDsaSeed(), message);
        byte[] ecdsa = BACKEND.ecdsaP384Sign(creator.getEcdsaScalar(), message);
        return new CapsaSignature[] {
            new CapsaSignature(Suite.ALG_ML_DSA, Bytes.b64u(mlDsa)),
            new CapsaSignature(Suite.ALG_ECDSA, Bytes.b64u(ecdsa)),
        };
    }

    /**
     * Verify both signatures over a canonical string.
     *
     * @param canonicalString the string that was signed
     * @param mlDsaPublicKey  the creator's ML-DSA-87 public key
     * @param ecdsaPublicKey  the creator's ECDSA P-384 public key
     * @param mlDsaSignature  the first signature, 4627 bytes
     * @param ecdsaSignature  the second signature, raw r then s, 96 bytes; s may be high or low
     * @return true only when both verify
     */
    public static boolean verify(String canonicalString, byte[] mlDsaPublicKey, byte[] ecdsaPublicKey,
            byte[] mlDsaSignature, byte[] ecdsaSignature) {
        byte[] message = Bytes.utf8(canonicalString);
        // SECURITY: both verifications always run, and the result is an explicit AND; there is no path
        // that accepts one valid signature
        boolean okMlDsa = BACKEND.mlDsaVerify(mlDsaPublicKey, message, mlDsaSignature);
        boolean okEcdsa = BACKEND.ecdsaP384Verify(ecdsaPublicKey, message, ecdsaSignature);
        return okMlDsa & okEcdsa;
    }
}
