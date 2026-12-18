package com.capsara.sdk.internal.crypto;

import java.util.Arrays;

/**
 * The hybrid key encapsulation of the suite (ML-KEM-1024 with ECDH on P-384), the wrap of a capsa's master
 * key under the secret it gives, and the commitment to the master key.
 */
public final class KeyWrap {

    private static final Pq1Backend BACKEND = Pq1Backend.get();

    private static final byte[] KEM_LABEL = Bytes.utf8("MLKEM1024-P384");
    private static final byte[] WRAP_SALT = Bytes.utf8("CAPSARA-PQ1-WRAP");
    private static final byte[] KEY_COMMIT_SALT = Bytes.utf8("CAPSARA-PQ1-COMMIT");
    private static final byte[] KEY_COMMIT_LABEL = Bytes.utf8("CAPSARA-PQ1-KEY-COMMIT");

    private KeyWrap() {
    }

    /**
     * Combine the two shared secrets into the hybrid one.
     *
     * @param ssPq the ML-KEM shared secret, 32 bytes
     * @param ssT  the ECDH shared secret, 48 bytes
     * @param ctT  the sender's ephemeral P-384 public key, 97 bytes
     * @param ekT  the recipient's ECDH public key, 97 bytes
     * @return SHA3-256 over the four fields and the label, which are always 288 bytes together
     */
    public static byte[] combine(byte[] ssPq, byte[] ssT, byte[] ctT, byte[] ekT) {
        if (ssPq.length != 32 || ssT.length != Suite.P384_SCALAR || ctT.length != Suite.P384_PUBLIC
                || ekT.length != Suite.P384_PUBLIC) {
            throw new IllegalArgumentException("combiner: wrong field length");
        }
        return BACKEND.sha3256(ssPq, ssT, ctT, ekT, KEM_LABEL);
    }

    /** The result of encapsulating to a bundle: the ciphertext for the keychain entry and the secret. */
    public static final class Encapsulation {
        private final byte[] kemCiphertext;
        private final byte[] sharedSecret;

        Encapsulation(byte[] kemCiphertext, byte[] sharedSecret) {
            this.kemCiphertext = kemCiphertext;
            this.sharedSecret = sharedSecret;
        }

        public byte[] getKemCiphertext() {
            return kemCiphertext;
        }

        public byte[] getSharedSecret() {
            return sharedSecret;
        }
    }

    /**
     * Encapsulate to a recipient's bundle.
     *
     * @param recipient a validated bundle
     * @return the 1665-byte ciphertext and the 32-byte hybrid secret; a fresh ephemeral key pair is used
     *     for this one encapsulation and never again
     */
    public static Encapsulation encapsulate(RawPublic recipient) {
        Pq1Backend.KemResult pq = BACKEND.mlKemEncapsulate(recipient.getMlKem());
        Pq1Backend.P384KeyPair ephemeral = BACKEND.p384Generate();
        byte[] ssT = null;
        try {
            ssT = BACKEND.p384Ecdh(ephemeral.getScalar(), recipient.getEcdh());
            return new Encapsulation(
                    Bytes.concat(pq.getCiphertext(), ephemeral.getPublicKey()),
                    combine(pq.getSharedSecret(), ssT, ephemeral.getPublicKey(), recipient.getEcdh()));
        } finally {
            Bytes.zero(ephemeral.getScalar(), pq.getSharedSecret(), ssT);
        }
    }

    /**
     * Decapsulate a keychain entry's ciphertext.
     *
     * @param bundle        the receiver's private key bundle
     * @param kemCiphertext the entry's ciphertext
     * @return the 32-byte hybrid secret
     * @throws SuiteException INVALID_KEM_CIPHERTEXT if the ciphertext is not 1665 bytes or its ephemeral
     *                        point is not a valid P-384 point. A ciphertext changed inside its ML-KEM part
     *                        does not fail here: it gives a different secret.
     */
    public static byte[] decapsulate(LoadedPrivateKeyBundle bundle, byte[] kemCiphertext) {
        if (kemCiphertext.length != Suite.KEM_CIPHERTEXT) {
            throw new SuiteException(Suite.INVALID_KEM_CIPHERTEXT, "length");
        }
        byte[] ctPq = Arrays.copyOfRange(kemCiphertext, 0, Suite.ML_KEM_CIPHERTEXT);
        byte[] ctT = Arrays.copyOfRange(kemCiphertext, Suite.ML_KEM_CIPHERTEXT, Suite.KEM_CIPHERTEXT);
        // SECURITY: the ephemeral point is validated before any secret is used
        if (!KeyBundles.isValidP384Public(ctT)) {
            throw new SuiteException(Suite.INVALID_KEM_CIPHERTEXT, "the ephemeral point is not a valid P-384 point");
        }
        byte[] ssPq = BACKEND.mlKemDecapsulate(bundle.getMlKemSeed(), ctPq);
        byte[] ssT = null;
        try {
            try {
                ssT = BACKEND.p384Ecdh(bundle.getEcdhScalar(), ctT);
            } catch (RuntimeException e) {
                throw new SuiteException(Suite.INVALID_KEM_CIPHERTEXT, "ECDH failed");
            }
            return combine(ssPq, ssT, ctT, bundle.getPublicKeys().getEcdh());
        } finally {
            Bytes.zero(ssPq, ssT);
        }
    }

    /**
     * The bytes that bind a wrapped key to its capsa, party and bundle.
     *
     * @param capsaId     the capsa ID
     * @param partyId     the keychain entry's party
     * @param fingerprint the entry's fingerprint, 64 lowercase hex characters; its 32 raw bytes are bound
     * @return the binding, used as both the key derivation info and the associated data of the wrap
     */
    public static byte[] wrapBinding(String capsaId, String partyId, String fingerprint) {
        byte[] fingerprintBytes = Bytes.unhex(fingerprint);
        if (fingerprintBytes.length != Suite.FINGERPRINT) {
            throw new IllegalArgumentException("fingerprint must be 32 bytes");
        }
        return Bytes.concat(Bytes.lp16(Bytes.utf8(Suite.SUITE)), Bytes.lp16(Bytes.utf8(capsaId)),
                Bytes.lp16(Bytes.utf8(partyId)), Bytes.lp16(fingerprintBytes));
    }

    /** The wrap key: HKDF-SHA-256 of the hybrid secret, with the fixed salt and the binding as info. */
    public static byte[] deriveWrapKey(byte[] sharedSecret, byte[] binding) {
        return BACKEND.hkdfSha256(sharedSecret, WRAP_SALT, binding, 32);
    }

    /** Wrap a master key: AES-256-GCM with the binding as associated data, ciphertext then tag, 48 bytes. */
    public static byte[] wrapMasterKey(byte[] wrapKey, byte[] iv, byte[] binding, byte[] masterKey) {
        if (masterKey.length != Suite.MASTER_KEY) {
            throw new IllegalArgumentException("master key must be 32 bytes");
        }
        return BACKEND.aesGcmEncrypt(wrapKey, iv, binding, masterKey);
    }

    /**
     * Unwrap a master key.
     *
     * @return the 32-byte master key, or null when the tag does not verify
     */
    public static byte[] unwrapMasterKey(byte[] wrapKey, byte[] iv, byte[] binding, byte[] encryptedKey) {
        if (encryptedKey.length != Suite.ENCRYPTED_KEY) {
            return null;
        }
        return BACKEND.aesGcmDecrypt(wrapKey, iv, binding, encryptedKey);
    }

    private static byte[] keyCommitmentBytes(byte[] masterKey, String capsaId) {
        if (masterKey.length != Suite.MASTER_KEY) {
            throw new IllegalArgumentException("master key must be 32 bytes");
        }
        byte[] capsa = Bytes.lp16(Bytes.utf8(capsaId));
        // The master key is only ever an AES key: the commitment is made with a separate key derived from it
        byte[] commitKey = BACKEND.hkdfSha256(masterKey, KEY_COMMIT_SALT,
                Bytes.concat(Bytes.lp16(Bytes.utf8(Suite.SUITE)), capsa), 32);
        try {
            return BACKEND.hmacSha256(commitKey, Bytes.concat(KEY_COMMIT_LABEL, capsa));
        } finally {
            Bytes.zero(commitKey);
        }
    }

    /** The commitment to a capsa's master key, 64 lowercase hex characters. */
    public static String keyCommitmentOf(byte[] masterKey, String capsaId) {
        return Bytes.hex(keyCommitmentBytes(masterKey, capsaId));
    }

    /**
     * Whether a master key is the one a capsa commits to.
     *
     * @param masterKey the unwrapped master key
     * @param capsaId   the capsa ID
     * @param stated    the capsa's key commitment
     * @return true when the recomputed commitment equals the stated one
     */
    public static boolean keyCommitmentMatches(byte[] masterKey, String capsaId, String stated) {
        if (!Suite.matches(Suite.HEX64, stated)) {
            return false;
        }
        // SECURITY: constant-time comparison
        return java.security.MessageDigest.isEqual(keyCommitmentBytes(masterKey, capsaId), Bytes.unhex(stated));
    }
}
