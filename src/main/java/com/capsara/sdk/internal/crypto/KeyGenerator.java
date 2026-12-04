package com.capsara.sdk.internal.crypto;

import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PublicKeyBundle;

import java.util.concurrent.CompletableFuture;

/** Key bundle generation and fingerprint calculation. */
public final class KeyGenerator {

    private KeyGenerator() {
    }

    /**
     * Generate a key bundle.
     *
     * @return the public key bundle, the private key bundle text and the fingerprint; every key is
     *     generated for this bundle and must be used nowhere else
     */
    public static GeneratedKeyBundle generateKeyBundle() {
        KeyBundles.Generated generated = KeyBundles.generate();
        return new GeneratedKeyBundle(publicBundleOf(generated.getPublicKeys()), generated.getPrivateKeyBundle(),
                generated.getFingerprint());
    }

    /**
     * Generate a key bundle on a separate thread.
     *
     * @return the public key bundle, the private key bundle text and the fingerprint
     */
    public static CompletableFuture<GeneratedKeyBundle> generateKeyBundleAsync() {
        return CompletableFuture.supplyAsync(KeyGenerator::generateKeyBundle);
    }

    /** The wire form of four raw public keys. */
    public static PublicKeyBundle publicBundleOf(RawPublic keys) {
        return new PublicKeyBundle(Bytes.b64u(keys.getMlKem()), Bytes.b64u(keys.getEcdh()),
                Bytes.b64u(keys.getMlDsa()), Bytes.b64u(keys.getEcdsa()));
    }

    /**
     * Validate a public key bundle and compute its fingerprint.
     *
     * @param publicKeyBundle the bundle
     * @return the fingerprint, computed from the bundle and never taken from a record
     * @throws SuiteException INVALID_PUBLIC_KEY
     */
    public static String calculateFingerprint(PublicKeyBundle publicKeyBundle) {
        return KeyBundles.fingerprintOf(
                KeyBundles.validatePublicBundle(publicKeyBundle == null ? null : publicKeyBundle.toMap()));
    }

    /**
     * Fingerprint of the public key bundle a private key bundle derives.
     *
     * @param privateKeyBundle the private key bundle text
     * @return the fingerprint
     * @throws SuiteException INVALID_PRIVATE_KEY
     */
    public static String calculateFingerprintFromPrivateKey(String privateKeyBundle) {
        LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(privateKeyBundle);
        loaded.zero();
        return loaded.getFingerprint();
    }
}
