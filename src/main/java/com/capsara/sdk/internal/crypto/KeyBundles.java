package com.capsara.sdk.internal.crypto;

import com.capsara.sdk.internal.json.StrictJson;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * CAPSARA-PQ1 key bundles: validation of a public bundle, the bundle fingerprint, the creator signing keys
 * a capsa carries, and the private bundle text.
 */
public final class KeyBundles {

    private static final Pq1Backend BACKEND = Pq1Backend.get();

    private static final List<String> PUBLIC_MEMBERS = List.of(
            "suite", "mlKem1024PublicKey", "ecdhP384PublicKey", "mlDsa87PublicKey", "ecdsaP384PublicKey");
    private static final List<String> SIGNING_MEMBERS = List.of(
            "mlDsa87PublicKey", "ecdsaP384PublicKey", "encryptionKeysHash");
    private static final List<String> PRIVATE_MEMBERS = List.of(
            "type", "suite", "mlKem1024Seed", "ecdhP384PrivateKey", "mlDsa87Seed", "ecdsaP384PrivateKey");

    private static final byte[] LABEL_BUNDLE_ENC = Bytes.utf8("CAPSARA-PQ1-BUNDLE-ENC");
    private static final byte[] LABEL_BUNDLE_SIG = Bytes.utf8("CAPSARA-PQ1-BUNDLE-SIG");
    private static final byte[] LABEL_BUNDLE = Bytes.utf8("CAPSARA-PQ1-BUNDLE");

    /** The P-384 group order. */
    private static final byte[] P384_N = Bytes.unhex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    /** The P-384 field prime. */
    private static final byte[] P384_P = Bytes.unhex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");

    private KeyBundles() {
    }

    private static SuiteException invalidPublic(String detail) {
        return new SuiteException(Suite.INVALID_PUBLIC_KEY, detail);
    }

    private static SuiteException invalidPrivate(String detail) {
        return new SuiteException(Suite.INVALID_PRIVATE_KEY, detail);
    }

    private static boolean hasExactlyMembers(Map<?, ?> value, List<String> names) {
        return value.size() == names.size() && value.keySet().containsAll(names);
    }

    /**
     * Whether a P-384 private scalar is in range.
     *
     * @param scalar the scalar, big-endian
     * @return true for 48 bytes that are not all zero and are less than the group order
     */
    public static boolean isValidP384Scalar(byte[] scalar) {
        if (scalar.length != Suite.P384_SCALAR) {
            return false;
        }
        boolean zero = true;
        for (byte value : scalar) {
            zero &= value == 0;
        }
        // SECURITY: the range is checked here, byte by byte, before the scalar reaches the library
        return !zero && Arrays.compareUnsigned(scalar, P384_N) < 0;
    }

    /**
     * Whether bytes are a valid P-384 public key in the one accepted encoding.
     *
     * @param point the encoded point
     * @return true for 97 bytes that start 0x04, hold two coordinates below the field prime, and are a
     *     point on the curve
     */
    public static boolean isValidP384Public(byte[] point) {
        // SECURITY: length, prefix and coordinate range are checked here first, so a compressed or hybrid
        // encoding, the point at infinity and a coordinate that is not reduced never reach the library
        if (point.length != Suite.P384_PUBLIC || point[0] != 0x04) {
            return false;
        }
        if (Arrays.compareUnsigned(point, 1, 49, P384_P, 0, 48) >= 0
                || Arrays.compareUnsigned(point, 49, 97, P384_P, 0, 48) >= 0) {
            return false;
        }
        return BACKEND.p384PublicIsValid(point);
    }

    /**
     * Validate a public key bundle given as a parsed JSON value.
     *
     * @param bundle the value; a valid bundle is an object with exactly its five string members
     * @return the four decoded keys
     * @throws SuiteException INVALID_PUBLIC_KEY
     */
    public static RawPublic validatePublicBundle(Object bundle) {
        if (!(bundle instanceof Map)) {
            throw invalidPublic("not an object");
        }
        Map<?, ?> members = (Map<?, ?>) bundle;
        if (!hasExactlyMembers(members, PUBLIC_MEMBERS)) {
            throw invalidPublic("members");
        }
        if (!Suite.SUITE.equals(members.get("suite"))) {
            throw invalidPublic("suite");
        }
        byte[] mlKem = Bytes.b64uStrict(members.get("mlKem1024PublicKey"), Suite.ML_KEM_PUBLIC);
        byte[] ecdh = Bytes.b64uStrict(members.get("ecdhP384PublicKey"), Suite.P384_PUBLIC);
        byte[] mlDsa = Bytes.b64uStrict(members.get("mlDsa87PublicKey"), Suite.ML_DSA_PUBLIC);
        final byte[] ecdsa = Bytes.b64uStrict(members.get("ecdsaP384PublicKey"), Suite.P384_PUBLIC);
        if (mlKem == null) {
            throw invalidPublic("mlKem1024PublicKey encoding or length");
        }
        if (ecdh == null) {
            throw invalidPublic("ecdhP384PublicKey encoding or length");
        }
        if (mlDsa == null) {
            throw invalidPublic("mlDsa87PublicKey encoding or length");
        }
        if (ecdsa == null) {
            throw invalidPublic("ecdsaP384PublicKey encoding or length");
        }
        if (!BACKEND.mlKemPublicIsValid(mlKem)) {
            throw invalidPublic("mlKem1024PublicKey fails the encapsulation key check");
        }
        if (!isValidP384Public(ecdh)) {
            throw invalidPublic("ecdhP384PublicKey is not a valid uncompressed point");
        }
        if (!isValidP384Public(ecdsa)) {
            throw invalidPublic("ecdsaP384PublicKey is not a valid uncompressed point");
        }
        if (Arrays.equals(ecdh, ecdsa)) {
            throw invalidPublic("the ECDH and ECDSA keys are the same point");
        }
        return new RawPublic(mlKem, ecdh, mlDsa, ecdsa);
    }

    /**
     * The JSON text of a key bundle read from a file or a string, without what may surround it.
     *
     * @param input the text as given
     * @return the text without one leading byte order mark and without spaces, tabs, line feeds and
     *     carriage returns at either end; nothing else is removed
     */
    public static String bundleTextOf(String input) {
        // Only the four JSON whitespace characters are trimmed, explicitly: String.trim and strip disagree
        // with other languages about what whitespace is
        int start = !input.isEmpty() && input.charAt(0) == '\uFEFF' ? 1 : 0;
        int end = input.length();
        while (start < end && isJsonWhitespace(input.charAt(start))) {
            start++;
        }
        while (end > start && isJsonWhitespace(input.charAt(end - 1))) {
            end--;
        }
        return input.substring(start, end);
    }

    private static boolean isJsonWhitespace(char unit) {
        return unit == ' ' || unit == '\t' || unit == '\n' || unit == '\r';
    }

    /**
     * Validate a public key bundle given as JSON text.
     *
     * @param text the bundle's JSON text
     * @return the four decoded keys
     * @throws SuiteException INVALID_PUBLIC_KEY, also for text that is not JSON or names a member twice
     */
    public static RawPublic validatePublicBundleText(String text) {
        Object parsed;
        try {
            parsed = JsonText.parse(bundleTextOf(text), path -> Suite.INVALID_PUBLIC_KEY);
        } catch (StrictJson.NotJsonException e) {
            throw invalidPublic("not JSON");
        }
        return validatePublicBundle(parsed);
    }

    /** The input of the hash of the two encryption keys, 1693 bytes. */
    public static byte[] encryptionKeysInput(byte[] mlKem, byte[] ecdh) {
        return Bytes.concat(Bytes.lp16(LABEL_BUNDLE_ENC), Bytes.lp16(mlKem), Bytes.lp16(ecdh));
    }

    /** The input of the hash of the two signing keys, 2717 bytes. */
    public static byte[] signingKeysInput(byte[] mlDsa, byte[] ecdsa) {
        return Bytes.concat(Bytes.lp16(LABEL_BUNDLE_SIG), Bytes.lp16(mlDsa), Bytes.lp16(ecdsa));
    }

    /** The hash of the two encryption keys, 32 bytes. */
    public static byte[] encryptionKeysHash(RawPublic keys) {
        return BACKEND.sha256(encryptionKeysInput(keys.getMlKem(), keys.getEcdh()));
    }

    /** The hash of the two signing keys, 32 bytes. */
    public static byte[] signingKeysHash(byte[] mlDsa, byte[] ecdsa) {
        return BACKEND.sha256(signingKeysInput(mlDsa, ecdsa));
    }

    /**
     * The input of the outer fingerprint hash, 88 bytes.
     *
     * @param encHash hash of the encryption keys, 32 raw bytes
     * @param sigHash hash of the signing keys, 32 raw bytes
     * @return the label and the two hashes, each behind its length prefix; the hashes are never hex text
     */
    public static byte[] fingerprintInput(byte[] encHash, byte[] sigHash) {
        if (encHash.length != Suite.FINGERPRINT || sigHash.length != Suite.FINGERPRINT) {
            throw new IllegalArgumentException("an inner hash must be 32 bytes");
        }
        return Bytes.concat(Bytes.lp16(LABEL_BUNDLE), Bytes.lp16(encHash), Bytes.lp16(sigHash));
    }

    /** The fingerprint of a whole bundle, 64 lowercase hex characters. */
    public static String fingerprintOf(RawPublic keys) {
        return Bytes.hex(BACKEND.sha256(fingerprintInput(
                encryptionKeysHash(keys), signingKeysHash(keys.getMlDsa(), keys.getEcdsa()))));
    }

    /**
     * Validate a public key bundle and compare its fingerprint with a stated one.
     *
     * @param bundle            the bundle as a parsed JSON value
     * @param statedFingerprint the fingerprint a record states for it, or null to skip the comparison
     * @return the decoded keys and the computed fingerprint
     * @throws SuiteException INVALID_PUBLIC_KEY first, then FINGERPRINT_MISMATCH
     */
    public static CheckedBundle checkPublicBundle(Object bundle, String statedFingerprint) {
        RawPublic keys = validatePublicBundle(bundle);
        String fingerprint = fingerprintOf(keys);
        if (statedFingerprint != null && !statedFingerprint.equals(fingerprint)) {
            throw new SuiteException(Suite.FINGERPRINT_MISMATCH, "stated fingerprint is not the computed one");
        }
        return new CheckedBundle(keys, fingerprint);
    }

    /** A validated public bundle with the fingerprint computed from it. */
    public static final class CheckedBundle {
        private final RawPublic keys;
        private final String fingerprint;

        CheckedBundle(RawPublic keys, String fingerprint) {
            this.keys = keys;
            this.fingerprint = fingerprint;
        }

        public RawPublic getKeys() {
            return keys;
        }

        public String getFingerprint() {
            return fingerprint;
        }
    }

    /** The decoded creator signing keys of a capsa, with the stated hash of the creator's encryption keys. */
    public static final class RawSigning {
        private final byte[] mlDsa;
        private final byte[] ecdsa;
        private final byte[] encHash;

        RawSigning(byte[] mlDsa, byte[] ecdsa, byte[] encHash) {
            this.mlDsa = mlDsa;
            this.ecdsa = ecdsa;
            this.encHash = encHash;
        }

        public byte[] getMlDsa() {
            return mlDsa;
        }

        public byte[] getEcdsa() {
            return ecdsa;
        }

        public byte[] getEncHash() {
            return encHash;
        }
    }

    /**
     * Validate the creator signing keys a capsa carries.
     *
     * @param value the member's parsed JSON value; valid only as an object with exactly its three string
     *              members, so a JSON null, a string and an object with a {@code suite} member all fail
     * @return the decoded keys and hash
     * @throws SuiteException INVALID_PUBLIC_KEY
     */
    public static RawSigning validateCreatorSigningKeys(Object value) {
        if (!(value instanceof Map)) {
            throw invalidPublic("creatorSigningKeys is not an object");
        }
        Map<?, ?> members = (Map<?, ?>) value;
        if (!hasExactlyMembers(members, SIGNING_MEMBERS)) {
            throw invalidPublic("creatorSigningKeys members");
        }
        for (String member : SIGNING_MEMBERS) {
            if (!(members.get(member) instanceof String)) {
                throw invalidPublic(member + " is not a string");
            }
        }
        byte[] mlDsa = Bytes.b64uStrict(members.get("mlDsa87PublicKey"), Suite.ML_DSA_PUBLIC);
        byte[] ecdsa = Bytes.b64uStrict(members.get("ecdsaP384PublicKey"), Suite.P384_PUBLIC);
        if (mlDsa == null) {
            throw invalidPublic("mlDsa87PublicKey encoding or length");
        }
        if (ecdsa == null) {
            throw invalidPublic("ecdsaP384PublicKey encoding or length");
        }
        if (!isValidP384Public(ecdsa)) {
            throw invalidPublic("ecdsaP384PublicKey is not a valid uncompressed point");
        }
        Object stated = members.get("encryptionKeysHash");
        if (!Suite.matches(Suite.HEX64, stated)) {
            throw invalidPublic("encryptionKeysHash format");
        }
        return new RawSigning(mlDsa, ecdsa, Bytes.unhex((String) stated));
    }

    /**
     * The creator fingerprint as a receiver computes it.
     *
     * @param keys validated creator signing keys
     * @return the bundle fingerprint, from the hash of the two signing keys and the stated hash of the
     *     encryption keys; the same value the whole bundle gives
     */
    public static String fingerprintOfSigning(RawSigning keys) {
        return Bytes.hex(BACKEND.sha256(fingerprintInput(
                keys.getEncHash(), signingKeysHash(keys.getMlDsa(), keys.getEcdsa()))));
    }

    private static RawPublic derivePublic(byte[] mlKemSeed, byte[] ecdhScalar, byte[] mlDsaSeed,
            byte[] ecdsaScalar) {
        return new RawPublic(
                BACKEND.mlKemPublicFromSeed(mlKemSeed),
                BACKEND.p384PublicFromScalar(ecdhScalar),
                BACKEND.mlDsaPublicFromSeed(mlDsaSeed),
                BACKEND.p384PublicFromScalar(ecdsaScalar));
    }

    private static void appendMember(StringBuilder text, String name, String value, boolean last) {
        // Every value written here is ASCII without quotes or backslashes, so it needs no escaping
        text.append("  \"").append(name).append("\": \"").append(value).append(last ? "\"\n" : "\",\n");
    }

    /**
     * Write a private key bundle as text.
     *
     * @return the JSON object with its members in their fixed order, two-space indentation, line feeds,
     *     one trailing newline and no byte order mark
     */
    static String privateBundleText(byte[] mlKemSeed, byte[] ecdhScalar, byte[] mlDsaSeed, byte[] ecdsaScalar,
            String fingerprint) {
        StringBuilder text = new StringBuilder("{\n");
        appendMember(text, "type", Suite.PRIVATE_BUNDLE_TYPE, false);
        appendMember(text, "suite", Suite.SUITE, false);
        appendMember(text, "fingerprint", fingerprint, false);
        appendMember(text, "mlKem1024Seed", Bytes.b64u(mlKemSeed), false);
        appendMember(text, "ecdhP384PrivateKey", Bytes.b64u(ecdhScalar), false);
        appendMember(text, "mlDsa87Seed", Bytes.b64u(mlDsaSeed), false);
        appendMember(text, "ecdsaP384PrivateKey", Bytes.b64u(ecdsaScalar), true);
        return text.append("}\n").toString();
    }

    /**
     * Load a private key bundle from its text.
     *
     * @param input the private key bundle text; one leading byte order mark and surrounding JSON
     *              whitespace are accepted
     * @return the loaded bundle, with the public keys and fingerprint its private values derive
     * @throws SuiteException INVALID_PRIVATE_KEY for anything that is not exactly a private key bundle,
     *                        a scalar out of range, equal scalars, or a stated fingerprint that is not the
     *                        one the keys derive
     */
    public static LoadedPrivateKeyBundle loadPrivateBundle(String input) {
        if (input == null) {
            throw invalidPrivate("not text");
        }
        Object value;
        try {
            value = JsonText.parse(bundleTextOf(input), path -> Suite.INVALID_PRIVATE_KEY);
        } catch (StrictJson.NotJsonException e) {
            throw invalidPrivate("not JSON");
        }
        if (!(value instanceof Map)) {
            throw invalidPrivate("not an object");
        }
        Map<?, ?> members = (Map<?, ?>) value;
        boolean hasFingerprint = members.containsKey("fingerprint");
        if (members.size() != PRIVATE_MEMBERS.size() + (hasFingerprint ? 1 : 0)
                || !members.keySet().containsAll(PRIVATE_MEMBERS)) {
            throw invalidPrivate("members");
        }
        if (!Suite.PRIVATE_BUNDLE_TYPE.equals(members.get("type"))) {
            throw invalidPrivate("type");
        }
        if (!Suite.SUITE.equals(members.get("suite"))) {
            throw invalidPrivate("suite");
        }
        byte[] mlKemSeed = Bytes.b64uStrict(members.get("mlKem1024Seed"), Suite.ML_KEM_SEED);
        byte[] ecdhScalar = Bytes.b64uStrict(members.get("ecdhP384PrivateKey"), Suite.P384_SCALAR);
        byte[] mlDsaSeed = Bytes.b64uStrict(members.get("mlDsa87Seed"), Suite.ML_DSA_SEED);
        byte[] ecdsaScalar = Bytes.b64uStrict(members.get("ecdsaP384PrivateKey"), Suite.P384_SCALAR);
        boolean loaded = false;
        try {
            if (mlKemSeed == null || ecdhScalar == null || mlDsaSeed == null || ecdsaScalar == null) {
                throw invalidPrivate("a seed or scalar has the wrong encoding or length");
            }
            if (!isValidP384Scalar(ecdhScalar) || !isValidP384Scalar(ecdsaScalar)) {
                throw invalidPrivate("a scalar is out of range");
            }
            if (Arrays.equals(ecdhScalar, ecdsaScalar)) {
                throw invalidPrivate("the two scalars are equal");
            }
            RawPublic publicKeys;
            try {
                publicKeys = derivePublic(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar);
            } catch (RuntimeException e) {
                throw invalidPrivate("the public keys cannot be derived");
            }
            String fingerprint = fingerprintOf(publicKeys);
            if (hasFingerprint) {
                Object stated = members.get("fingerprint");
                if (!Suite.matches(Suite.HEX64, stated)) {
                    throw invalidPrivate("fingerprint format");
                }
                if (!fingerprint.equals(stated)) {
                    throw invalidPrivate("fingerprint is not the one these keys derive");
                }
            }
            loaded = true;
            return new LoadedPrivateKeyBundle(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar, publicKeys,
                    fingerprint);
        } finally {
            if (!loaded) {
                Bytes.zero(mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar);
            }
        }
    }

    /**
     * Load a private key bundle from the bytes of its text, as a file holds it.
     *
     * @param input the bytes
     * @return the loaded bundle
     * @throws SuiteException INVALID_PRIVATE_KEY, also for bytes that are not valid UTF-8
     */
    public static LoadedPrivateKeyBundle loadPrivateBundle(byte[] input) {
        String text = input == null ? null : StrictJson.decodeUtf8(input);
        if (text == null) {
            throw invalidPrivate("not valid UTF-8");
        }
        return loadPrivateBundle(text);
    }

    /** A freshly generated bundle: the raw public keys, the private bundle text and the fingerprint. */
    public static final class Generated {
        private final RawPublic publicKeys;
        private final String privateKeyBundle;
        private final String fingerprint;

        Generated(RawPublic publicKeys, String privateKeyBundle, String fingerprint) {
            this.publicKeys = publicKeys;
            this.privateKeyBundle = privateKeyBundle;
            this.fingerprint = fingerprint;
        }

        public RawPublic getPublicKeys() {
            return publicKeys;
        }

        public String getPrivateKeyBundle() {
            return privateKeyBundle;
        }

        public String getFingerprint() {
            return fingerprint;
        }
    }

    /**
     * Generate a key bundle.
     *
     * @return two lattice seeds from the secure random source and two independent P-384 key pairs from the
     *     library's key generation; every key is made for this bundle and none is derived from another
     */
    public static Generated generate() {
        Pq1Backend.P384KeyPair ecdh = BACKEND.p384Generate();
        Pq1Backend.P384KeyPair ecdsa = BACKEND.p384Generate();
        // The two P-384 keys of a bundle must differ; two fresh scalars are equal only if the random source failed
        while (Arrays.equals(ecdsa.getScalar(), ecdh.getScalar())) {
            ecdsa = BACKEND.p384Generate();
        }
        byte[] mlKemSeed = BACKEND.randomBytes(Suite.ML_KEM_SEED);
        byte[] mlDsaSeed = BACKEND.randomBytes(Suite.ML_DSA_SEED);
        try {
            RawPublic publicKeys = new RawPublic(BACKEND.mlKemPublicFromSeed(mlKemSeed), ecdh.getPublicKey(),
                    BACKEND.mlDsaPublicFromSeed(mlDsaSeed), ecdsa.getPublicKey());
            String fingerprint = fingerprintOf(publicKeys);
            return new Generated(publicKeys,
                    privateBundleText(mlKemSeed, ecdh.getScalar(), mlDsaSeed, ecdsa.getScalar(), fingerprint),
                    fingerprint);
        } finally {
            Bytes.zero(mlKemSeed, ecdh.getScalar(), mlDsaSeed, ecdsa.getScalar());
        }
    }
}
