package com.capsara.sdk.internal.crypto;

/**
 * The cryptographic primitives the CAPSARA-PQ1 suite is composed from. Every primitive comes from the one
 * library behind this interface; the SDK writes only the composition around them.
 */
public interface Pq1Backend {

    /** The backend every part of the SDK uses. */
    static Pq1Backend get() {
        return BouncyCastleBackend.INSTANCE;
    }

    /** Bytes from the cryptographically secure random source. */
    byte[] randomBytes(int length);

    /** SHA-256 over the parts in order. */
    byte[] sha256(byte[]... parts);

    /** SHA3-256 over the parts in order. */
    byte[] sha3256(byte[]... parts);

    /** HMAC-SHA-256. */
    byte[] hmacSha256(byte[] key, byte[] data);

    /** HKDF-SHA-256, extract then expand. */
    byte[] hkdfSha256(byte[] inputKey, byte[] salt, byte[] info, int length);

    /**
     * AES-256-GCM encryption with associated data.
     *
     * @return the ciphertext followed by the 16-byte tag
     */
    byte[] aesGcmEncrypt(byte[] key, byte[] iv, byte[] associatedData, byte[] plaintext);

    /**
     * AES-256-GCM decryption with associated data.
     *
     * @param ciphertextAndTag the ciphertext followed by the 16-byte tag
     * @return the plaintext, or null when the tag does not verify
     */
    byte[] aesGcmDecrypt(byte[] key, byte[] iv, byte[] associatedData, byte[] ciphertextAndTag);

    /** The 1568-byte ML-KEM-1024 public key of a 64-byte seed. */
    byte[] mlKemPublicFromSeed(byte[] seed);

    /** Whether 1568 bytes are an ML-KEM-1024 public key that passes the encapsulation key check. */
    boolean mlKemPublicIsValid(byte[] publicKey);

    /**
     * ML-KEM-1024 encapsulation with fresh randomness.
     *
     * @return the 1568-byte ciphertext and the 32-byte shared secret
     */
    KemResult mlKemEncapsulate(byte[] publicKey);

    /** ML-KEM-1024 decapsulation; a changed ciphertext gives a different secret, never an error. */
    byte[] mlKemDecapsulate(byte[] seed, byte[] ciphertext);

    /** The 2592-byte ML-DSA-87 public key of a 32-byte seed. */
    byte[] mlDsaPublicFromSeed(byte[] seed);

    /** A hedged ML-DSA-87 signature with the empty context, 4627 bytes. */
    byte[] mlDsaSign(byte[] seed, byte[] message);

    /** ML-DSA-87 verification with the empty context; any library failure counts as false. */
    boolean mlDsaVerify(byte[] publicKey, byte[] message, byte[] signature);

    /** A fresh P-384 key pair from the library's key generation. */
    P384KeyPair p384Generate();

    /** The 97-byte uncompressed public point of a 48-byte P-384 scalar. */
    byte[] p384PublicFromScalar(byte[] scalar);

    /** Whether 97 bytes decode to a point on P-384 that is not the point at infinity. */
    boolean p384PublicIsValid(byte[] point);

    /**
     * P-384 ECDH.
     *
     * @return the x-coordinate of the shared point as exactly 48 bytes
     * @throws RuntimeException if the peer point is invalid or the shared point is the point at infinity
     */
    byte[] p384Ecdh(byte[] scalar, byte[] peerPoint);

    /** An ECDSA P-384 signature over the SHA-384 of a message, as raw r then s, 96 bytes. */
    byte[] ecdsaP384Sign(byte[] scalar, byte[] message);

    /** ECDSA P-384 verification of a raw 96-byte signature; any library failure counts as false. */
    boolean ecdsaP384Verify(byte[] publicKey, byte[] message, byte[] signature);

    /** An ML-KEM encapsulation: the ciphertext to send and the secret to keep. */
    final class KemResult {
        private final byte[] ciphertext;
        private final byte[] sharedSecret;

        /** Pairs a ciphertext with its shared secret. */
        public KemResult(byte[] ciphertext, byte[] sharedSecret) {
            this.ciphertext = ciphertext;
            this.sharedSecret = sharedSecret;
        }

        public byte[] getCiphertext() {
            return ciphertext;
        }

        public byte[] getSharedSecret() {
            return sharedSecret;
        }
    }

    /** A P-384 key pair as raw bytes: the 48-byte scalar and the 97-byte uncompressed point. */
    final class P384KeyPair {
        private final byte[] scalar;
        private final byte[] publicKey;

        /** Pairs a scalar with its public point. */
        public P384KeyPair(byte[] scalar, byte[] publicKey) {
            this.scalar = scalar;
            this.publicKey = publicKey;
        }

        public byte[] getScalar() {
            return scalar;
        }

        public byte[] getPublicKey() {
            return publicKey;
        }
    }
}
