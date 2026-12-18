package com.capsara.sdk.internal.crypto;

import com.capsara.sdk.internal.json.StrictJson;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks of a capsa's form, on its parsed JSON: which version and suite it is, its signature set, and the
 * shape of the capsa and of every keychain entry. Nothing here touches a key or validates a curve point.
 */
public final class CapsaShape {

    /** The text fields in the order they are signed, each with its three capsa members. */
    private static final String[][] TEXT_FIELDS = {
        {"structured", "encryptedStructured", "structuredIV", "structuredAuthTag"},
        {"subject", "encryptedSubject", "subjectIV", "subjectAuthTag"},
        {"body", "encryptedBody", "bodyIV", "bodyAuthTag"},
    };

    private static final int MAX_KEYCHAIN_KEYS = 100;
    private static final int MAX_FILES = 500;
    private static final int MAX_PERMISSIONS = 16;
    private static final int MAX_ACTING_FOR = 100;
    private static final int MAX_RELATED_PACKAGES = 50;
    private static final int MAX_FILE_ID = 100;
    private static final int MAX_MIMETYPE = 255;
    private static final int MAX_ENCRYPTED_FILENAME = 2048;
    private static final int MAX_ENCRYPTED_SUBJECT = 65_536;
    private static final int MAX_ENCRYPTED_TEXT = 1_048_576;

    private CapsaShape() {
    }

    /**
     * The text fields of a capsa.
     *
     * @return one row per field, in the order the fields are signed: the field name, then the members that
     *     hold its ciphertext, its IV and its authentication tag
     */
    public static String[][] textFields() {
        String[][] copy = new String[TEXT_FIELDS.length][];
        for (int i = 0; i < copy.length; i++) {
            copy[i] = TEXT_FIELDS[i].clone();
        }
        return copy;
    }

    /** What a capsa's version and suite members say about it. */
    public enum Kind {
        /** Version 3.0.0 of this suite. */
        CURRENT,
        /** Older than version 3, or carrying a mark of the old shape. */
        OLD,
        /** A version or suite member that is not a string. */
        MALFORMED,
        /** Another version or another suite. */
        UNSUPPORTED
    }

    /**
     * Classify a capsa by its version and suite, by a fixed list of checks of which the first that applies
     * decides.
     *
     * @param capsa the capsa object
     * @return the kind; a receiver refuses OLD and UNSUPPORTED alike as an unsupported suite
     */
    public static Kind kindOf(Map<?, ?> capsa) {
        // A legacy signature member marks the old shape whatever version and suite say
        if (capsa.containsKey("signature")) {
            return Kind.OLD;
        }
        Object version = capsa.get("version");
        if (version == null) {
            return Kind.OLD;
        }
        if (!(version instanceof String)) {
            return Kind.MALFORMED;
        }
        Matcher parsed = Suite.VERSION.matcher((String) version);
        if (parsed.matches() && Integer.parseInt(parsed.group(1)) < 3) {
            return Kind.OLD;
        }
        // A newer or unreadable version is never told it is too old
        if (!Suite.CAPSA_VERSION.equals(version)) {
            return Kind.UNSUPPORTED;
        }
        Object suite = capsa.get("suite");
        if (suite == null) {
            return Kind.OLD;
        }
        if (!(suite instanceof String)) {
            return Kind.MALFORMED;
        }
        return Suite.SUITE.equals(suite) ? Kind.CURRENT : Kind.UNSUPPORTED;
    }

    /** The two decoded signatures of a capsa. */
    public static final class Signatures {
        private final byte[] mlDsa;
        private final byte[] ecdsa;

        Signatures(byte[] mlDsa, byte[] ecdsa) {
            this.mlDsa = mlDsa;
            this.ecdsa = ecdsa;
        }

        public byte[] getMlDsa() {
            return mlDsa;
        }

        public byte[] getEcdsa() {
            return ecdsa;
        }
    }

    private static String signatureText(List<?> elements, int index, String algorithm) {
        Object element = elements.get(index);
        if (!(element instanceof Map)) {
            throw new SuiteException(Suite.INVALID_SIGNATURE_SET, "element is not an object");
        }
        Map<?, ?> members = (Map<?, ?>) element;
        if (members.size() != 2 || !(members.get("algorithm") instanceof String)
                || !(members.get("signature") instanceof String)) {
            throw new SuiteException(Suite.INVALID_SIGNATURE_SET, "element members");
        }
        if (!algorithm.equals(members.get("algorithm"))) {
            throw new SuiteException(Suite.INVALID_SIGNATURE_SET, "element " + index + " algorithm");
        }
        return (String) members.get("signature");
    }

    /**
     * Check a capsa's signatures member: the set first, then the encodings.
     *
     * @param signatures the member's parsed JSON value
     * @return the two decoded signatures
     * @throws SuiteException INVALID_SIGNATURE_SET unless the value is an array of exactly two objects, each
     *                        with exactly a string algorithm and a string signature, ML-DSA-87 first and
     *                        ECDSA-P384-SHA384 second; then INVALID_SIGNATURE_ENCODING unless both
     *                        decode to their exact lengths
     */
    public static Signatures checkSignatureSet(Object signatures) {
        if (!(signatures instanceof List) || ((List<?>) signatures).size() != 2) {
            throw new SuiteException(Suite.INVALID_SIGNATURE_SET, "not an array of two");
        }
        List<?> elements = (List<?>) signatures;
        // Both elements are checked as a set before either encoding is looked at
        String mlDsaText = signatureText(elements, 0, Suite.ALG_ML_DSA);
        String ecdsaText = signatureText(elements, 1, Suite.ALG_ECDSA);
        byte[] mlDsa = Bytes.b64uStrict(mlDsaText, Suite.ML_DSA_SIGNATURE);
        // A 96-byte value is always read as raw r then s, never as DER
        byte[] ecdsa = Bytes.b64uStrict(ecdsaText, Suite.ECDSA_SIGNATURE);
        if (mlDsa == null || ecdsa == null) {
            throw new SuiteException(Suite.INVALID_SIGNATURE_ENCODING,
                    mlDsa == null ? Suite.ALG_ML_DSA : Suite.ALG_ECDSA);
        }
        return new Signatures(mlDsa, ecdsa);
    }

    /** The decoded key material of one keychain entry. */
    public static final class DecodedEntry {
        private final byte[] iv;
        private final byte[] encryptedKey;
        private final byte[] kemCiphertext;

        DecodedEntry(byte[] iv, byte[] encryptedKey, byte[] kemCiphertext) {
            this.iv = iv;
            this.encryptedKey = encryptedKey;
            this.kemCiphertext = kemCiphertext;
        }

        public byte[] getIv() {
            return iv;
        }

        /** The wrapped master key, or null when the entry has no key. */
        public byte[] getEncryptedKey() {
            return encryptedKey;
        }

        /** The key encapsulation ciphertext, or null when the entry has no key. */
        public byte[] getKemCiphertext() {
            return kemCiphertext;
        }

        public boolean hasKey() {
            return encryptedKey != null && kemCiphertext != null;
        }
    }

    private static boolean isPatternList(Object value, Pattern pattern, int cap) {
        if (!(value instanceof List) || ((List<?>) value).size() > cap) {
            return false;
        }
        for (Object item : (List<?>) value) {
            if (!Suite.matches(pattern, item)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Check a keychain in two passes, so that two faults always give the same code.
     *
     * @param keychain     the keychain's parsed JSON value
     * @param requireEntry whether an empty keychain is refused
     * @return the decoded key material of each entry, in array order
     * @throws SuiteException VALIDATION_ERROR for any fault of form in any entry; only then, entry by entry
     *                        in array order, INVALID_ENCRYPTED_KEY for a bad IV or wrapped key,
     *                        INVALID_KEM_CIPHERTEXT for a bad ciphertext, and INVALID_KEYCHAIN when one of
     *                        the two is empty and the other is not
     */
    public static List<DecodedEntry> checkKeychain(Object keychain, boolean requireEntry) {
        if (!(keychain instanceof Map)) {
            throw Suite.shapeError("keychain is not an object");
        }
        Object keys = ((Map<?, ?>) keychain).get("keys");
        if (!(keys instanceof List) || ((List<?>) keys).size() > MAX_KEYCHAIN_KEYS) {
            throw Suite.shapeError("keychain.keys is not an array of at most 100");
        }
        if (requireEntry && ((List<?>) keys).isEmpty()) {
            throw Suite.shapeError("keychain.keys is empty");
        }
        List<Map<?, ?>> entries = new ArrayList<>();
        Set<Object> parties = new HashSet<>();
        for (Object item : (List<?>) keys) {
            if (!(item instanceof Map)) {
                throw Suite.shapeError("a keychain entry is not an object");
            }
            Map<?, ?> entry = (Map<?, ?>) item;
            checkEntryForm(entry);
            if (!parties.add(entry.get("party"))) {
                throw Suite.shapeError("a party appears twice in the keychain", Suite.PARTY_TWICE_MESSAGE);
            }
            entries.add(entry);
        }
        // Key material is looked at only after every entry passed the checks of form
        List<DecodedEntry> decoded = new ArrayList<>();
        for (Map<?, ?> entry : entries) {
            decoded.add(decodeEntry(entry));
        }
        return decoded;
    }

    private static void checkEntryForm(Map<?, ?> entry) {
        if (!Suite.matches(Suite.PARTY_ID, entry.get("party"))) {
            throw Suite.shapeError("a keychain entry has a malformed party");
        }
        if (!Suite.matches(Suite.HEX64, entry.get("fingerprint"))) {
            throw Suite.shapeError("a keychain entry has a malformed fingerprint");
        }
        Object permissions = entry.get("permissions");
        Object actingFor = entry.get("actingFor");
        if (!isPatternList(permissions, Suite.PERMISSION, MAX_PERMISSIONS)) {
            throw Suite.shapeError("a keychain entry has malformed permissions");
        }
        if (actingFor != null && !isPatternList(actingFor, Suite.PARTY_ID, MAX_ACTING_FOR)) {
            throw Suite.shapeError("a keychain entry has a malformed actingFor");
        }
        if (Suite.hasDuplicate((List<?>) permissions)
                || (actingFor != null && Suite.hasDuplicate((List<?>) actingFor))) {
            throw Suite.shapeError("duplicate value in permissions or actingFor", Suite.DUPLICATE_VALUE_MESSAGE);
        }
        if (Bytes.b64uStrict(entry.get("salt"), Suite.SALT) == null) {
            throw Suite.shapeError("salt", Suite.SALT_MESSAGE);
        }
        for (String member : new String[] {"iv", "encryptedKey", "kemCiphertext"}) {
            if (!(entry.get(member) instanceof String)) {
                throw Suite.shapeError("a keychain entry has no " + member + " string");
            }
        }
    }

    private static DecodedEntry decodeEntry(Map<?, ?> entry) {
        byte[] iv = Bytes.b64uStrict(entry.get("iv"), Suite.IV);
        if (iv == null) {
            throw new SuiteException(Suite.INVALID_ENCRYPTED_KEY, "iv");
        }
        byte[] encryptedKey = null;
        if (!"".equals(entry.get("encryptedKey"))) {
            encryptedKey = Bytes.b64uStrict(entry.get("encryptedKey"), Suite.ENCRYPTED_KEY);
            if (encryptedKey == null) {
                throw new SuiteException(Suite.INVALID_ENCRYPTED_KEY, "encryptedKey");
            }
        }
        byte[] kemCiphertext = null;
        if (!"".equals(entry.get("kemCiphertext"))) {
            kemCiphertext = Bytes.b64uStrict(entry.get("kemCiphertext"), Suite.KEM_CIPHERTEXT);
            if (kemCiphertext == null) {
                throw new SuiteException(Suite.INVALID_KEM_CIPHERTEXT, "kemCiphertext");
            }
        }
        if ((encryptedKey == null) != (kemCiphertext == null)) {
            throw new SuiteException(Suite.INVALID_KEYCHAIN, "one of encryptedKey and kemCiphertext is empty");
        }
        return new DecodedEntry(iv, encryptedKey, kemCiphertext);
    }

    /**
     * Read a size.
     *
     * @param value a parsed JSON value
     * @return the size when the value is a number whose double value is a whole number from 1 to 2^53 - 1,
     *     however it was written ({@code 1000}, {@code 1000.0} and {@code 1e3} are one size); otherwise -1
     */
    public static long sizeOf(Object value) {
        if (!(value instanceof StrictJson.Num)) {
            return -1;
        }
        // SECURITY: a size is judged by the value a double parser reads, the one rule every language can apply
        double number = ((StrictJson.Num) value).value();
        boolean whole = !Double.isNaN(number) && !Double.isInfinite(number) && number == Math.rint(number);
        return whole && number >= 1 && number <= Bytes.MAX_SAFE_INTEGER ? (long) number : -1;
    }

    private static long checkFileShape(Object value) {
        if (!(value instanceof Map)) {
            throw Suite.shapeError("a file entry is not an object");
        }
        Map<?, ?> file = (Map<?, ?>) value;
        long size = sizeOf(file.get("size"));
        Object originalSize = file.get("originalSize");
        if (size < 0 || (originalSize != null && sizeOf(originalSize) < 0)) {
            throw Suite.shapeError("file size", Suite.SIZE_MESSAGE);
        }
        Object fileId = file.get("fileId");
        Object mimetype = file.get("mimetype");
        final Object transform = file.get("transform");
        Object algorithm = file.get("compressionAlgorithm");
        if (!Suite.matches(Suite.FILE_ID, fileId) || ((String) fileId).length() > MAX_FILE_ID) {
            throw Suite.shapeError("a file has a malformed fileId");
        }
        if (!Suite.matches(Suite.MIMETYPE, mimetype) || ((String) mimetype).length() > MAX_MIMETYPE) {
            throw Suite.shapeError("a file has a malformed mimetype");
        }
        if (algorithm != null && !"gzip".equals(algorithm)) {
            throw Suite.shapeError("a file has an unknown compressionAlgorithm");
        }
        if (transform != null && !Suite.matches(Suite.TRANSFORM, transform)) {
            throw Suite.shapeError("a file has a malformed transform");
        }
        // A compressed file has both compressionAlgorithm and originalSize; any other file has neither
        Object compressed = file.get("compressed");
        if (compressed != null && !(compressed instanceof Boolean)) {
            throw Suite.shapeError("a file has a compressed member that is not a boolean");
        }
        boolean isCompressed = Boolean.TRUE.equals(compressed);
        if (isCompressed && (algorithm == null || originalSize == null)) {
            throw Suite.shapeError("a compressed file has no compressionAlgorithm or originalSize");
        }
        if (!isCompressed && (algorithm != null || originalSize != null)) {
            throw Suite.shapeError("a file that is not compressed has compression members");
        }
        checkFileEncodings(file);
        return size;
    }

    private static void checkFileEncodings(Map<?, ?> file) {
        if (Bytes.b64uStrict(file.get("iv"), Suite.IV) == null) {
            throw Suite.shapeError("a file has a malformed iv");
        }
        if (Bytes.b64uStrict(file.get("filenameIV"), Suite.IV) == null) {
            throw Suite.shapeError("a file has a malformed filenameIV");
        }
        if (Bytes.b64uStrict(file.get("authTag"), Suite.TAG) == null) {
            throw Suite.shapeError("a file has a malformed authTag");
        }
        if (Bytes.b64uStrict(file.get("filenameAuthTag"), Suite.TAG) == null) {
            throw Suite.shapeError("a file has a malformed filenameAuthTag");
        }
        if (!Suite.matches(Suite.HEX64, file.get("hash"))) {
            throw Suite.shapeError("a file has a malformed hash");
        }
        Object encryptedFilename = file.get("encryptedFilename");
        if (!(encryptedFilename instanceof String)
                || ((String) encryptedFilename).length() > MAX_ENCRYPTED_FILENAME
                || Bytes.b64uStrictAny(encryptedFilename, 1) == null) {
            throw Suite.shapeError("a file has a malformed encryptedFilename");
        }
    }

    private static void checkTextField(Map<?, ?> capsa, String[] names) {
        int cap = "subject".equals(names[0]) ? MAX_ENCRYPTED_SUBJECT : MAX_ENCRYPTED_TEXT;
        for (int i = 1; i <= 3; i++) {
            Object member = capsa.get(names[i]);
            if (member != null && !(member instanceof String)) {
                throw Suite.shapeError(names[i] + " is not a string");
            }
        }
        String ciphertext = (String) capsa.get(names[1]);
        if (ciphertext != null && !ciphertext.isEmpty()
                && (ciphertext.length() > cap || Bytes.b64uStrictAny(ciphertext, 1) == null)) {
            throw Suite.shapeError(names[1] + " is malformed");
        }
        String iv = (String) capsa.get(names[2]);
        if (iv != null && !iv.isEmpty() && Bytes.b64uStrict(iv, Suite.IV) == null) {
            throw Suite.shapeError(names[2] + " is malformed");
        }
        String tag = (String) capsa.get(names[3]);
        if (tag != null && !tag.isEmpty() && Bytes.b64uStrict(tag, Suite.TAG) == null) {
            throw Suite.shapeError(names[3] + " is malformed");
        }
    }

    /**
     * Check the shape of a whole capsa and of every keychain entry it holds.
     *
     * @param capsa        the capsa object
     * @param requireEntry whether an empty keychain is refused
     * @param idMember     the member that holds the capsa ID: {@code id} in a response, {@code packageId}
     *                     in an upload body
     * @return the decoded key material of each keychain entry, in array order
     * @throws SuiteException VALIDATION_ERROR for any fault of form anywhere in the capsa, before the key
     *                        material codes of {@link #checkKeychain}
     */
    public static List<DecodedEntry> checkCapsaShape(Map<?, ?> capsa, boolean requireEntry, String idMember) {
        if (!Suite.matches(Suite.HEX64, capsa.get("keyCommitment"))) {
            throw Suite.shapeError("keyCommitment", Suite.KEY_COMMITMENT_MESSAGE);
        }
        if (!Suite.matches(Suite.CAPSA_ID, capsa.get(idMember))) {
            throw Suite.shapeError("the capsa ID is malformed");
        }
        Object creator = capsa.get("creator");
        if (creator != null && !Suite.matches(Suite.PARTY_ID, creator)) {
            throw Suite.shapeError("the creator party ID is malformed");
        }
        Object files = capsa.get("files");
        if (files != null) {
            if (!(files instanceof List) || ((List<?>) files).size() > MAX_FILES) {
                throw Suite.shapeError("files is not an array of at most 500");
            }
            long total = 0;
            for (Object file : (List<?>) files) {
                // Checked after each addition; two values of at most 2^53 - 1 cannot overflow a long
                total += checkFileShape(file);
                if (total > Bytes.MAX_SAFE_INTEGER) {
                    throw Suite.shapeError("total size", Suite.SIZE_MESSAGE);
                }
            }
        }
        // A text member is a string or is missing; a missing member and the empty string are both absent.
        // A field whose IV or tag is absent passes here and fails where the signed string is built.
        for (String[] names : TEXT_FIELDS) {
            checkTextField(capsa, names);
        }
        Object metadata = capsa.get("metadata");
        if (metadata instanceof Map) {
            Object related = ((Map<?, ?>) metadata).get("relatedPackages");
            if (related != null && !isPatternList(related, Suite.CAPSA_ID, MAX_RELATED_PACKAGES)) {
                throw Suite.shapeError("metadata.relatedPackages is malformed");
            }
        }
        return checkKeychain(capsa.get("keychain"), requireEntry);
    }
}
