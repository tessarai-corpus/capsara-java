package com.capsara.sdk.internal.crypto;

import java.util.Collection;
import java.util.HashSet;
import java.util.Map;
import java.util.regex.Pattern;

/** Constants, lengths, patterns, codes and messages of the CAPSARA-PQ1 suite. */
public final class Suite {

    /** The suite identifier. */
    public static final String SUITE = "CAPSARA-PQ1";
    /** The capsa format version. */
    public static final String CAPSA_VERSION = "3.0.0";
    /** Algorithm name of the first signature of a capsa. */
    public static final String ALG_ML_DSA = "ML-DSA-87";
    /** Algorithm name of the second signature of a capsa. */
    public static final String ALG_ECDSA = "ECDSA-P384-SHA384";
    /** The {@code type} of a private key bundle file. */
    public static final String PRIVATE_BUNDLE_TYPE = "capsara-private-key-bundle";

    public static final int ML_KEM_PUBLIC = 1568;
    public static final int ML_KEM_CIPHERTEXT = 1568;
    public static final int ML_KEM_SEED = 64;
    public static final int ML_DSA_PUBLIC = 2592;
    public static final int ML_DSA_SIGNATURE = 4627;
    public static final int ML_DSA_SEED = 32;
    public static final int P384_PUBLIC = 97;
    public static final int P384_SCALAR = 48;
    public static final int ECDSA_SIGNATURE = 96;
    public static final int KEM_CIPHERTEXT = 1665;
    public static final int MASTER_KEY = 32;
    public static final int ENCRYPTED_KEY = 48;
    public static final int IV = 12;
    public static final int TAG = 16;
    public static final int SALT = 16;
    public static final int FINGERPRINT = 32;

    // Every pattern is applied with matches(), so it covers the whole value: a trailing line break never passes
    public static final Pattern CAPSA_ID = Pattern.compile("capsa_[A-Za-z0-9_-]{22}");
    public static final Pattern PARTY_ID = Pattern.compile("[A-Za-z0-9_-]{1,100}");
    public static final Pattern HEX64 = Pattern.compile("[a-f0-9]{64}");
    public static final Pattern PERMISSION = Pattern.compile("[a-z_]{1,32}");
    public static final Pattern FILE_ID = Pattern.compile("file_[A-Za-z0-9_-]+\\.enc");
    public static final Pattern MIMETYPE = Pattern.compile(
            "[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}");
    public static final Pattern TRANSFORM = Pattern.compile("[\\x21-\\x7e]{1,2048}");
    /** A version of three numbers, each at most five digits with no leading zero, and an optional suffix. */
    public static final Pattern VERSION = Pattern.compile(
            "(0|[1-9][0-9]{0,4})\\.(0|[1-9][0-9]{0,4})\\.(0|[1-9][0-9]{0,4})(?:[-+][0-9A-Za-z.+-]{1,64})?");

    public static final String UNSUPPORTED_SUITE = "UNSUPPORTED_SUITE";
    public static final String INVALID_PUBLIC_KEY = "INVALID_PUBLIC_KEY";
    public static final String FINGERPRINT_MISMATCH = "FINGERPRINT_MISMATCH";
    public static final String INVALID_PRIVATE_KEY = "INVALID_PRIVATE_KEY";
    public static final String INVALID_SIGNATURE_SET = "INVALID_SIGNATURE_SET";
    public static final String INVALID_SIGNATURE_ENCODING = "INVALID_SIGNATURE_ENCODING";
    public static final String SIGNATURE_VERIFICATION_FAILED = "SIGNATURE_VERIFICATION_FAILED";
    public static final String SIGNATURE_KEY_MISSING = "SIGNATURE_KEY_MISSING";
    public static final String INVALID_KEM_CIPHERTEXT = "INVALID_KEM_CIPHERTEXT";
    public static final String INVALID_ENCRYPTED_KEY = "INVALID_ENCRYPTED_KEY";
    public static final String INVALID_KEYCHAIN = "INVALID_KEYCHAIN";
    public static final String KEY_DECRYPTION_FAILED = "KEY_DECRYPTION_FAILED";
    public static final String VALIDATION_ERROR = "VALIDATION_ERROR";
    public static final String NO_ENCRYPTED_KEY = "NO_ENCRYPTED_KEY";
    public static final String NOT_IN_KEYCHAIN = "NOT_IN_KEYCHAIN";
    public static final String PRIVATE_KEY_NOT_AVAILABLE = "PRIVATE_KEY_NOT_AVAILABLE";
    public static final String CONTENT_DECRYPTION_FAILED = "CONTENT_DECRYPTION_FAILED";
    public static final String FILE_HASH_MISMATCH = "FILE_HASH_MISMATCH";
    public static final String FILE_NOT_FOUND = "FILE_NOT_FOUND";
    public static final String DOWNLOAD_FAILED = "DOWNLOAD_FAILED";

    public static final String SALT_MESSAGE = "Invalid keychain entry: salt must be 16 bytes.";
    public static final String DUPLICATE_VALUE_MESSAGE =
            "Invalid keychain entry: permissions and actingFor must not contain duplicate values.";
    public static final String KEY_COMMITMENT_MESSAGE =
            "Invalid capsa: keyCommitment must be 64 lowercase hex characters.";
    public static final String PARTY_TWICE_MESSAGE = "Invalid keychain: a party appears more than once.";
    public static final String DUPLICATE_MEMBER_MESSAGE = "Invalid JSON: duplicate member name.";
    public static final String NOT_UNICODE_MESSAGE = "Invalid JSON: text is not well-formed Unicode.";
    public static final String VERSION_TYPE_MESSAGE = "Invalid capsa: version and suite must be strings.";
    public static final String SIZE_MESSAGE = "Invalid capsa: file sizes must be integers from 1 to "
            + "9007199254740991 and their total must not exceed 9007199254740991.";

    /** The one message a caller sees for each code, the same in every SDK. */
    private static final Map<String, String> MESSAGES = Map.ofEntries(
            Map.entry(UNSUPPORTED_SUITE, "This capsa uses a version or cryptographic suite that is not supported "
                    + "here. If you are using a Capsara SDK, upgrade to the latest version."),
            Map.entry(INVALID_PUBLIC_KEY, "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle."),
            Map.entry(FINGERPRINT_MISMATCH, "Public key fingerprint does not match the public key."),
            Map.entry(INVALID_PRIVATE_KEY,
                    "Invalid private key bundle: not a valid CAPSARA-PQ1 private key bundle."),
            Map.entry(INVALID_SIGNATURE_SET, "Signatures are invalid: exactly one ML-DSA-87 and one "
                    + "ECDSA-P384-SHA384 signature are required."),
            Map.entry(INVALID_SIGNATURE_ENCODING, "Signature encoding is invalid."),
            Map.entry(SIGNATURE_VERIFICATION_FAILED, "Signature verification failed."),
            Map.entry(SIGNATURE_KEY_MISSING,
                    "Capsa has no creator signing keys; its signatures cannot be verified."),
            Map.entry(INVALID_KEM_CIPHERTEXT, "Invalid KEM ciphertext: not a valid CAPSARA-PQ1 ciphertext."),
            Map.entry(INVALID_ENCRYPTED_KEY, "Invalid encrypted key: not a valid CAPSARA-PQ1 wrapped key."),
            Map.entry(INVALID_KEYCHAIN, "Invalid keychain entry: encryptedKey and kemCiphertext must both be "
                    + "present or both be empty."),
            Map.entry(KEY_DECRYPTION_FAILED, "Master key decryption failed."),
            Map.entry(VALIDATION_ERROR, "Invalid capsa."),
            Map.entry(NO_ENCRYPTED_KEY, "This party has no encrypted key in the keychain. It may be a delegated "
                    + "recipient without direct access."),
            Map.entry(NOT_IN_KEYCHAIN, "This party is not in the capsa keychain. Cannot decrypt."),
            Map.entry(PRIVATE_KEY_NOT_AVAILABLE, "None of the configured private key bundles matches the key "
                    + "this capsa was encrypted to. If this account rotated its key, add the earlier private "
                    + "key bundle with addPreviousPrivateKey()."),
            Map.entry(CONTENT_DECRYPTION_FAILED, "Failed to decrypt the content of this capsa."),
            Map.entry(FILE_HASH_MISMATCH, "File content does not match its signed hash."),
            Map.entry(FILE_NOT_FOUND, "The requested file is not in this capsa."),
            Map.entry(DOWNLOAD_FAILED, "The file could not be downloaded, decrypted or decompressed."));

    private Suite() {
    }

    /** The fixed message of a code. */
    public static String messageFor(String code) {
        return MESSAGES.getOrDefault(code, code);
    }

    /** Whether a value is a string that matches a pattern from its first character to its last. */
    public static boolean matches(Pattern pattern, Object value) {
        return value instanceof String && pattern.matcher((String) value).matches();
    }

    /** Whether a collection holds the same value twice. */
    public static boolean hasDuplicate(Collection<?> values) {
        return new HashSet<>(values).size() != values.size();
    }

    /**
     * A failure of the capsa's shape.
     *
     * @param detail what was wrong, for logs and tests
     * @return a VALIDATION_ERROR whose message names the detail
     */
    public static SuiteException shapeError(String detail) {
        return new SuiteException(VALIDATION_ERROR, detail, "Invalid capsa: " + detail + ".");
    }

    /** A failure of the capsa's shape that has a fixed message of its own. */
    public static SuiteException shapeError(String detail, String message) {
        return new SuiteException(VALIDATION_ERROR, detail, message);
    }
}
