package com.capsara.sdk.internal.crypto;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Current and previous private key bundles, selected by keychain entry fingerprint. */
public final class PrivateKeyRing {

    private final LoadedPrivateKeyBundle currentKey;
    private final List<LoadedPrivateKeyBundle> previousKeys;

    /**
     * Creates a key ring from loaded bundles.
     *
     * @param currentKey   current private key bundle
     * @param previousKeys earlier private key bundles, in the order they were added; may be null
     */
    public PrivateKeyRing(LoadedPrivateKeyBundle currentKey, List<LoadedPrivateKeyBundle> previousKeys) {
        if (currentKey == null) {
            throw new SuiteException(Suite.INVALID_PRIVATE_KEY, "no current private key bundle");
        }
        this.currentKey = currentKey;
        this.previousKeys = previousKeys == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<>(previousKeys));
    }

    /**
     * Creates a key ring from private key bundle texts, loading every one of them.
     *
     * @param currentKey   current private key bundle text
     * @param previousKeys earlier private key bundle texts, may be null
     * @return the ring; the caller owns its bundles and overwrites them with {@link #zero()}
     * @throws SuiteException INVALID_PRIVATE_KEY if any of the texts is not a valid private key bundle
     */
    public static PrivateKeyRing load(String currentKey, List<String> previousKeys) {
        List<LoadedPrivateKeyBundle> loaded = new ArrayList<>();
        try {
            loaded.add(KeyBundles.loadPrivateBundle(currentKey));
            if (previousKeys != null) {
                for (String key : previousKeys) {
                    loaded.add(KeyBundles.loadPrivateBundle(key));
                }
            }
        } catch (RuntimeException e) {
            for (LoadedPrivateKeyBundle bundle : loaded) {
                bundle.zero();
            }
            throw e;
        }
        return new PrivateKeyRing(loaded.get(0), loaded.subList(1, loaded.size()));
    }

    public LoadedPrivateKeyBundle getCurrentKey() {
        return currentKey;
    }

    public List<LoadedPrivateKeyBundle> getPreviousKeys() {
        return previousKeys;
    }

    /**
     * Private key bundle matching a keychain entry fingerprint.
     *
     * @param fingerprint fingerprint on the caller's keychain entry
     * @return the current bundle if it has that fingerprint, else the first earlier bundle that has it, else
     *     null
     */
    public LoadedPrivateKeyBundle selectFor(String fingerprint) {
        if (currentKey.getFingerprint().equals(fingerprint)) {
            return currentKey;
        }
        for (LoadedPrivateKeyBundle key : previousKeys) {
            if (key.getFingerprint().equals(fingerprint)) {
                return key;
            }
        }
        return null;
    }

    /** Overwrite the seeds and scalars of every bundle in the ring. */
    public void zero() {
        currentKey.zero();
        for (LoadedPrivateKeyBundle key : previousKeys) {
            key.zero();
        }
    }
}
