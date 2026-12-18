package com.capsara.sdk.internal.crypto;

/**
 * A private key bundle that has been validated and loaded. It holds the decoded seeds and scalars only,
 * not the text it was loaded from, and {@link #zero()} overwrites those arrays. Java strings cannot be
 * overwritten, so the text the bundle was loaded from, and any base64 strings parsed out of it, stay in
 * memory until the garbage collector reclaims them; a caller that needs them gone sooner has to avoid
 * holding the text.
 */
public final class LoadedPrivateKeyBundle {

    private final byte[] mlKemSeed;
    private final byte[] ecdhScalar;
    private final byte[] mlDsaSeed;
    private final byte[] ecdsaScalar;
    private final RawPublic publicKeys;
    private final String fingerprint;

    LoadedPrivateKeyBundle(byte[] mlKemSeed, byte[] ecdhScalar, byte[] mlDsaSeed, byte[] ecdsaScalar,
            RawPublic publicKeys, String fingerprint) {
        this.mlKemSeed = mlKemSeed;
        this.ecdhScalar = ecdhScalar;
        this.mlDsaSeed = mlDsaSeed;
        this.ecdsaScalar = ecdsaScalar;
        this.publicKeys = publicKeys;
        this.fingerprint = fingerprint;
    }

    public byte[] getMlKemSeed() {
        return mlKemSeed;
    }

    public byte[] getEcdhScalar() {
        return ecdhScalar;
    }

    public byte[] getMlDsaSeed() {
        return mlDsaSeed;
    }

    public byte[] getEcdsaScalar() {
        return ecdsaScalar;
    }

    /** The public keys the private values derive. */
    public RawPublic getPublicKeys() {
        return publicKeys;
    }

    /** Fingerprint of the derived public key bundle, 64 lowercase hex characters. */
    public String getFingerprint() {
        return fingerprint;
    }

    /**
     * A copy of the bundle with its own seeds and scalars, so that overwriting one leaves the other usable.
     *
     * @return the copy
     */
    public LoadedPrivateKeyBundle copy() {
        return new LoadedPrivateKeyBundle(mlKemSeed.clone(), ecdhScalar.clone(), mlDsaSeed.clone(),
                ecdsaScalar.clone(), publicKeys, fingerprint);
    }

    /** Overwrite the seeds and scalars. The bundle cannot be used afterwards. */
    public void zero() {
        Bytes.zero(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar);
    }
}
