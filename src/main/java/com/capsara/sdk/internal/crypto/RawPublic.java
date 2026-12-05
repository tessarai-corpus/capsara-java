package com.capsara.sdk.internal.crypto;

/** The four raw public keys of a validated key bundle. */
public final class RawPublic {

    private final byte[] mlKem;
    private final byte[] ecdh;
    private final byte[] mlDsa;
    private final byte[] ecdsa;

    /**
     * Holds four decoded public keys.
     *
     * @param mlKem ML-KEM-1024 public key, 1568 bytes
     * @param ecdh  P-384 ECDH public key, 97 bytes
     * @param mlDsa ML-DSA-87 public key, 2592 bytes
     * @param ecdsa P-384 ECDSA public key, 97 bytes
     */
    public RawPublic(byte[] mlKem, byte[] ecdh, byte[] mlDsa, byte[] ecdsa) {
        this.mlKem = mlKem;
        this.ecdh = ecdh;
        this.mlDsa = mlDsa;
        this.ecdsa = ecdsa;
    }

    public byte[] getMlKem() {
        return mlKem;
    }

    public byte[] getEcdh() {
        return ecdh;
    }

    public byte[] getMlDsa() {
        return mlDsa;
    }

    public byte[] getEcdsa() {
        return ecdsa;
    }
}
