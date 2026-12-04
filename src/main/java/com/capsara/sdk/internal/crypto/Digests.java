package com.capsara.sdk.internal.crypto;

import com.capsara.sdk.internal.json.StrictJson;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The digests a capsa's signatures cover and the canonical string that carries them. Each file, each text
 * field, the related packages and each keychain entry is reduced to one SHA-256 digest over a
 * length-prefixed encoding; the string holds only those digests, each under a label.
 */
public final class Digests {

    private static final Pq1Backend BACKEND = Pq1Backend.get();

    private Digests() {
    }

    /** A part of the canonical string cannot be built, or does not have its format. */
    public static final class CanonicalException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        CanonicalException(String what) {
            super(what);
        }
    }

    private static byte[] need(byte[] value, String what) {
        if (value == null) {
            throw new CanonicalException(what);
        }
        return value;
    }

    private static String text(Object value, String what) {
        if (!(value instanceof String)) {
            throw new CanonicalException(what);
        }
        return (String) value;
    }

    private static byte[] utf8(Object value, String what) {
        try {
            return Bytes.utf8(text(value, what));
        } catch (IllegalArgumentException e) {
            // A string that is not well-formed Unicode is never encoded for a digest
            throw new CanonicalException(what);
        }
    }

    private static byte[] optionalUtf8(Object value, String what) {
        return value == null ? new byte[0] : utf8(value, what);
    }

    private static byte[] list(Object value, String what) {
        if (!(value instanceof List)) {
            throw new CanonicalException(what);
        }
        List<String> items = new ArrayList<>();
        for (Object item : (List<?>) value) {
            items.add(text(item, what));
        }
        try {
            return Bytes.list(items);
        } catch (IllegalArgumentException e) {
            throw new CanonicalException(what);
        }
    }

    /**
     * The digest of one keychain entry.
     *
     * @param capsaId        the capsa ID
     * @param creatorPartyId the capsa's creator
     * @param entry          the entry's parsed JSON object
     * @return 64 lowercase hex characters committing to the suite, the capsa, the creator, the entry's
     *     party, fingerprint, salt and key encapsulation ciphertext (the empty byte string for an entry
     *     with no key), and its permissions and actingFor in an order-independent encoding
     * @throws CanonicalException if a member is missing or malformed
     */
    public static String entryDigest(String capsaId, String creatorPartyId, Map<?, ?> entry) {
        Object fingerprint = entry.get("fingerprint");
        if (!Suite.matches(Suite.HEX64, fingerprint)) {
            throw new CanonicalException("entry fingerprint");
        }
        byte[] salt = need(Bytes.b64uStrict(entry.get("salt"), Suite.SALT), "entry salt");
        byte[] kemCiphertext = "".equals(entry.get("kemCiphertext"))
                ? new byte[0]
                : need(Bytes.b64uStrict(entry.get("kemCiphertext"), Suite.KEM_CIPHERTEXT), "entry kemCiphertext");
        Object actingFor = entry.get("actingFor");
        return Bytes.hex(BACKEND.sha256(
                Bytes.lp16(Bytes.utf8(Suite.SUITE)),
                Bytes.lp16(utf8(capsaId, "capsa ID")),
                Bytes.lp16(utf8(creatorPartyId, "creator party ID")),
                Bytes.lp16(utf8(entry.get("party"), "entry party")),
                Bytes.lp16(Bytes.unhex((String) fingerprint)),
                Bytes.lp16(salt),
                Bytes.lp16(BACKEND.sha256(kemCiphertext)),
                list(entry.get("permissions"), "entry permissions"),
                // An absent actingFor and an empty one give the same digest
                actingFor == null ? Bytes.u16(0) : list(actingFor, "entry actingFor")));
    }

    private static long digestSize(Object value, String what) {
        // The eight-byte encoding is defined for 0 to 2^53 - 1; the stricter range of a real size is
        // checked with the capsa's shape
        if (value instanceof StrictJson.Num) {
            double number = ((StrictJson.Num) value).value();
            if (number == Math.rint(number) && number >= 0 && number <= Bytes.MAX_SAFE_INTEGER) {
                return (long) number;
            }
        }
        throw new CanonicalException(what);
    }

    /**
     * The digest of one file entry.
     *
     * @param value the file's parsed JSON object
     * @return 64 lowercase hex characters committing to everything about the file its creator decides;
     *     an absent optional member and its default give the same digest
     * @throws CanonicalException if a member is missing or malformed
     */
    public static String fileDigest(Object value) {
        if (!(value instanceof Map)) {
            throw new CanonicalException("file entry is not an object");
        }
        Map<?, ?> file = (Map<?, ?>) value;
        Object compressed = file.get("compressed");
        if (compressed != null && !(compressed instanceof Boolean)) {
            throw new CanonicalException("compressed");
        }
        Object hash = file.get("hash");
        if (!Suite.matches(Suite.HEX64, hash)) {
            throw new CanonicalException("file hash");
        }
        byte[] filename = need(Bytes.b64uStrictAny(file.get("encryptedFilename"), 1), "encryptedFilename");
        byte[] filenameTag = need(Bytes.b64uStrict(file.get("filenameAuthTag"), Suite.TAG), "filenameAuthTag");
        Object originalSize = file.get("originalSize");
        return Bytes.hex(BACKEND.sha256(
                Bytes.lp16(utf8(file.get("fileId"), "fileId")),
                Bytes.lp16(Bytes.unhex((String) hash)),
                Bytes.lp16(need(Bytes.b64uStrict(file.get("iv"), Suite.IV), "file iv")),
                Bytes.lp16(need(Bytes.b64uStrict(file.get("filenameIV"), Suite.IV), "filenameIV")),
                // The name and its tag are hashed together; the tag has a fixed length, so no prefix is needed
                Bytes.lp16(BACKEND.sha256(filename, filenameTag)),
                Bytes.lp16(need(Bytes.b64uStrict(file.get("authTag"), Suite.TAG), "authTag")),
                Bytes.u64(digestSize(file.get("size"), "size")),
                Bytes.lp16(utf8(file.get("mimetype"), "mimetype")),
                Bytes.u8(Boolean.TRUE.equals(compressed) ? 1 : 0),
                Bytes.lp16(optionalUtf8(file.get("compressionAlgorithm"), "compressionAlgorithm")),
                Bytes.u64(originalSize == null ? 0 : digestSize(originalSize, "originalSize")),
                Bytes.lp16(optionalUtf8(file.get("transform"), "transform"))));
    }

    /**
     * The digest of one encrypted text field.
     *
     * @param field      {@code structured}, {@code subject} or {@code body}
     * @param iv         the field's IV, in wire form
     * @param ciphertext the field's ciphertext, in wire form
     * @param tag        the field's authentication tag, in wire form
     * @return 64 lowercase hex characters over the field name, the IV and the hash of ciphertext and tag
     * @throws CanonicalException if a value is missing or malformed
     */
    public static String textDigest(String field, Object iv, Object ciphertext, Object tag) {
        byte[] data = need(Bytes.b64uStrictAny(ciphertext, 1), field + " ciphertext");
        byte[] tagBytes = need(Bytes.b64uStrict(tag, Suite.TAG), field + " tag");
        byte[] ivBytes = need(Bytes.b64uStrict(iv, Suite.IV), field + " IV");
        return Bytes.hex(BACKEND.sha256(
                Bytes.lp16(Bytes.utf8(field)), Bytes.lp16(ivBytes), Bytes.lp16(BACKEND.sha256(data, tagBytes))));
    }

    /**
     * The digest of a capsa's related packages.
     *
     * @param items the related capsa IDs, in the creator's order, which is kept
     * @return 64 lowercase hex characters
     * @throws CanonicalException if an item is not a string
     */
    public static String relatedDigest(List<?> items) {
        byte[][] parts = new byte[items.size() + 1][];
        parts[0] = Bytes.u16(items.size());
        for (int i = 0; i < items.size(); i++) {
            parts[i + 1] = Bytes.lp16(utf8(items.get(i), "relatedPackages item"));
        }
        return Bytes.hex(BACKEND.sha256(parts));
    }

    /** A text member that is present: a non-empty string. A missing member and the empty string are absent. */
    private static String present(Map<?, ?> capsa, String name) {
        Object value = capsa.get(name);
        if (value == null || "".equals(value)) {
            return null;
        }
        return text(value, name + " is not a string");
    }

    private static String textDigestOf(Map<?, ?> capsa, String[] names) {
        String ciphertext = present(capsa, names[1]);
        String iv = present(capsa, names[2]);
        String tag = present(capsa, names[3]);
        if (ciphertext == null) {
            if (iv != null || tag != null) {
                throw new CanonicalException(names[0] + ": an IV or a tag without the field");
            }
            return null;
        }
        if (iv == null || tag == null) {
            throw new CanonicalException(names[0] + ": present without its IV or its tag");
        }
        return textDigest(names[0], iv, ciphertext, tag);
    }

    private static void check(boolean ok, String what) {
        if (!ok) {
            throw new CanonicalException(what);
        }
    }

    /**
     * The canonical string of a capsa: the text both signatures are made over.
     *
     * @param capsa              the capsa object, in upload or response shape
     * @param capsaId            the capsa ID
     * @param creatorPartyId     the capsa's creator
     * @param creatorFingerprint fingerprint of the creator's key bundle
     * @param entryDigests       the digest of every keychain entry, in keychain order
     * @return the parts joined with {@code |}. The total size is the checked sum of the file sizes; a
     *     totalSize member of the capsa is never read.
     * @throws CanonicalException if a part cannot be built or does not have its format
     */
    public static String canonicalString(Map<?, ?> capsa, String capsaId, String creatorPartyId,
            String creatorFingerprint, List<String> entryDigests) {
        check(Suite.matches(Suite.CAPSA_ID, capsaId), "capsa ID");
        check(Suite.matches(Suite.PARTY_ID, creatorPartyId), "creator party ID");
        check(Suite.matches(Suite.HEX64, creatorFingerprint), "creator fingerprint");
        Object commitment = capsa.get("keyCommitment");
        check(Suite.matches(Suite.HEX64, commitment), "keyCommitment");
        Object files = capsa.get("files");
        check(files == null || files instanceof List, "files");
        long totalSize = 0;
        List<String> fileParts = new ArrayList<>();
        if (files != null) {
            for (Object file : (List<?>) files) {
                fileParts.add("file:" + fileDigest(file));
                totalSize += digestSize(((Map<?, ?>) file).get("size"), "file size");
                check(totalSize <= Bytes.MAX_SAFE_INTEGER, "total size");
            }
        }
        List<String> parts = new ArrayList<>();
        parts.add(capsaId);
        parts.add(Suite.CAPSA_VERSION);
        parts.add(Long.toString(totalSize));
        parts.add(Suite.SUITE);
        parts.add(creatorPartyId);
        parts.add(creatorFingerprint);
        parts.add("mk:" + commitment);
        parts.addAll(fileParts);
        for (String[] names : CapsaShape.textFields()) {
            String digest = textDigestOf(capsa, names);
            if (digest != null) {
                parts.add(names[0] + ":" + digest);
            }
        }
        Object metadata = capsa.get("metadata");
        if (metadata != null) {
            check(metadata instanceof Map, "metadata");
            Object related = ((Map<?, ?>) metadata).get("relatedPackages");
            if (related != null) {
                check(related instanceof List, "relatedPackages");
                // An absent list and an empty one both give no part
                if (!((List<?>) related).isEmpty()) {
                    parts.add("related:" + relatedDigest((List<?>) related));
                }
            }
        }
        check(!entryDigests.isEmpty(), "no keychain entry digests");
        for (String digest : entryDigests) {
            check(Suite.matches(Suite.HEX64, digest), "entry digest");
            parts.add("key:" + digest);
        }
        for (String part : parts) {
            check(part.indexOf('|') < 0, "a part contains the separator");
        }
        return String.join("|", parts);
    }

    /**
     * Whether two initialization vectors of a capsa are equal.
     *
     * @param capsa the capsa object
     * @return true if any two of the file IVs, the file name IVs, the three text IVs and the keychain entry
     *     IVs are the same value
     */
    public static boolean hasDuplicateIv(Map<?, ?> capsa) {
        List<Object> ivs = new ArrayList<>();
        Object files = capsa.get("files");
        if (files instanceof List) {
            for (Object file : (List<?>) files) {
                ivs.add(((Map<?, ?>) file).get("iv"));
                ivs.add(((Map<?, ?>) file).get("filenameIV"));
            }
        }
        ivs.add(capsa.get("structuredIV"));
        ivs.add(capsa.get("subjectIV"));
        ivs.add(capsa.get("bodyIV"));
        Object keychain = capsa.get("keychain");
        if (keychain instanceof Map && ((Map<?, ?>) keychain).get("keys") instanceof List) {
            for (Object entry : (List<?>) ((Map<?, ?>) keychain).get("keys")) {
                ivs.add(((Map<?, ?>) entry).get("iv"));
            }
        }
        Set<Object> seen = new HashSet<>();
        for (Object iv : ivs) {
            if (iv instanceof String && !((String) iv).isEmpty() && !seen.add(iv)) {
                return true;
            }
        }
        return false;
    }
}
