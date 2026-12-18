package com.capsara.sdk.internal.decryptor;

import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.access.DecryptedCapsaFields;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.crypto.AesGcmProvider;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.CapsaShape;
import com.capsara.sdk.internal.crypto.CompressionProvider;
import com.capsara.sdk.internal.crypto.Digests;
import com.capsara.sdk.internal.crypto.HashProvider;
import com.capsara.sdk.internal.crypto.JsonText;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyWrap;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.PrivateKeyRing;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.crypto.SignatureProvider;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.internal.utils.CapsaIds;
import com.capsara.sdk.internal.utils.RawCapsaShape;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaVerification;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.ExpectedCreatorKey;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/**
 * Verifies and decrypts a received capsa, and a downloaded file of one, in a fixed order of checks. The
 * order is what makes each failure produce exactly one code; nothing is released when a check fails.
 *
 * <p>A capsa is handled as its parsed JSON (see {@link StrictJson}), never as a bound model, so that a
 * member of the wrong type, an extra member and the way a number was written are all seen.
 */
public final class CapsaDecryptor {

    /** Default of the receiver's own limit on a decompressed file: 1 GiB. */
    public static final long DEFAULT_MAX_DECOMPRESSED_SIZE = 1_073_741_824L;

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();
    private static final int MAX_DIGESTS = 100;

    /** Message of the INVALID_RESPONSE for capsa text that is not JSON; the same text in every SDK. */
    public static final String CAPSA_TEXT_NOT_JSON_MESSAGE = "The capsa text is not one well-formed JSON value.";

    /** Message of the VALIDATION_ERROR for an expected creator fingerprint that is not one. */
    public static final String INVALID_EXPECTED_CREATOR_KEY_MESSAGE = "Invalid expected creator key: expected a "
            + "fingerprint of 64 lowercase hex characters or a public key bundle.";

    private CapsaDecryptor() {
    }

    /** A capsa that is what its creator signed for the requested ID. */
    private static final class Verified {
        private final Map<?, ?> capsa;
        private final String capsaId;
        private final String creatorKeyFingerprint;
        private final List<?> keys;
        private final List<CapsaShape.DecodedEntry> entries;

        Verified(Map<?, ?> capsa, String capsaId, String creatorKeyFingerprint, List<?> keys,
                List<CapsaShape.DecodedEntry> entries) {
            this.capsa = capsa;
            this.capsaId = capsaId;
            this.creatorKeyFingerprint = creatorKeyFingerprint;
            this.keys = keys;
            this.entries = entries;
        }
    }

    /** The decrypted text of a capsa. */
    private static final class Content {
        private String subject;
        private String body;
        private Object structured;
    }

    private static SuiteException fail(String code, String detail) {
        return new SuiteException(code, detail);
    }

    private static SuiteException notSigned(String detail) {
        return fail(Suite.SIGNATURE_VERIFICATION_FAILED, detail);
    }

    private static CapsaraCapsaException capsaError(SuiteException error, Object received, String requestedId) {
        String capsaId = requestedId;
        if (capsaId == null && received instanceof Map && ((Map<?, ?>) received).get("id") instanceof String) {
            capsaId = (String) ((Map<?, ?>) received).get("id");
        }
        return SdkAccess.errors().capsaFromSuite(error, capsaId == null ? "" : capsaId, null);
    }

    /**
     * Parse a capsa response from its bytes.
     *
     * @param body    the response body
     * @param capsaId the capsa that was requested
     * @return the parsed capsa
     * @throws CapsaraCapsaException with the code of the object that holds the fault, for bytes that are not
     *                               valid UTF-8, a member name that appears twice or an unpaired surrogate;
     *                               INVALID_RESPONSE for a body that is not one complete JSON value
     */
    public static Object parseCapsaBody(byte[] body, String capsaId) {
        try {
            return JsonText.parse(body, JsonText::capsaFaultCode);
        } catch (SuiteException e) {
            throw SdkAccess.errors().capsaFromSuite(e, capsaId, null);
        } catch (StrictJson.NotJsonException e) {
            throw CapsaraCapsaException.invalidResponse(capsaId);
        }
    }

    /**
     * Parse a capsa from its JSON text.
     *
     * @param text    the text
     * @param capsaId the capsa that was requested
     * @return the parsed capsa
     * @throws CapsaraCapsaException as {@link #parseCapsaBody}; a string that is not well-formed Unicode is
     *                               refused before it is parsed
     */
    public static Object parseCapsaText(String text, String capsaId) {
        try {
            return JsonText.parse(text, JsonText::capsaFaultCode);
        } catch (SuiteException e) {
            throw SdkAccess.errors().capsaFromSuite(e, capsaId, null);
        } catch (StrictJson.NotJsonException e) {
            throw CapsaraCapsaException.invalidResponse(capsaId);
        }
    }

    /**
     * Bind a parsed capsa to its model.
     *
     * @param received the parsed capsa
     * @param capsaId  the capsa that was requested
     * @return the model
     * @throws CapsaraCapsaException INVALID_RESPONSE if the value is not an object the model can hold
     */
    public static Capsa toCapsa(Object received, String capsaId) {
        if (!(received instanceof Map)) {
            throw CapsaraCapsaException.invalidResponse(capsaId);
        }
        try {
            return JsonMapper.forCapsaModels().treeToValue(StrictJson.toJsonNode(received), Capsa.class);
        } catch (Exception e) {
            throw CapsaraCapsaException.invalidResponse(capsaId);
        }
    }

    /**
     * Refuse a capsa of another version or suite with the code verification gives it, without verifying
     * anything else.
     *
     * @param received the parsed capsa
     * @param capsaId  the capsa that was requested
     * @throws CapsaraCapsaException UNSUPPORTED_SUITE, or VALIDATION_ERROR for a version or suite that is
     *                               not text
     */
    public static void checkFormat(Object received, String capsaId) {
        if (!(received instanceof Map)) {
            return;
        }
        CapsaShape.Kind kind = CapsaShape.kindOf((Map<?, ?>) received);
        if (kind == CapsaShape.Kind.CURRENT) {
            return;
        }
        SuiteException error = kind == CapsaShape.Kind.MALFORMED
                ? new SuiteException(Suite.VALIDATION_ERROR, "version or suite is not a string",
                        Suite.VERSION_TYPE_MESSAGE)
                : fail(Suite.UNSUPPORTED_SUITE, kind.name());
        throw SdkAccess.errors().capsaFromSuite(error, capsaId, null);
    }

    /** Every check up to and including the signatures. No key material is touched here. */
    private static Verified verify(Object received, String requestedId, boolean localKeychain) {
        // The response is the capsa that was asked for
        if (!(received instanceof Map) || requestedId == null
                || !requestedId.equals(((Map<?, ?>) received).get("id"))) {
            throw notSigned("the capsa is not the one requested");
        }
        Map<?, ?> capsa = (Map<?, ?>) received;
        // Version and suite: an old shape and another suite are both unsupported to a receiver
        CapsaShape.Kind kind = CapsaShape.kindOf(capsa);
        if (kind == CapsaShape.Kind.MALFORMED) {
            throw new SuiteException(Suite.VALIDATION_ERROR, "version or suite is not a string",
                    Suite.VERSION_TYPE_MESSAGE);
        }
        if (kind != CapsaShape.Kind.CURRENT) {
            throw fail(Suite.UNSUPPORTED_SUITE, kind.name());
        }
        // SECURITY: creator keys are never read from a whole creator bundle, with or without the signing
        // keys beside it
        if (capsa.containsKey("creatorKeyBundle")) {
            throw fail(Suite.INVALID_PUBLIC_KEY, "the capsa carries creatorKeyBundle");
        }
        // SECURITY: only a member that does not exist is "missing". A null or any other value that is not
        // the object is present and invalid, so a server cannot turn malformed keys into absent keys.
        if (!capsa.containsKey("creatorSigningKeys")) {
            throw fail(Suite.SIGNATURE_KEY_MISSING, "no creatorSigningKeys");
        }
        KeyBundles.RawSigning creatorKeys = KeyBundles.validateCreatorSigningKeys(capsa.get("creatorSigningKeys"));
        // The creator fingerprint, from the two signing keys and the stated hash of the encryption keys.
        // It is compared with the creator's own entry below and it is part of the signed string, so a
        // wrong signing key or a wrong hash fails one of the two.
        String creatorKeyFingerprint = KeyBundles.fingerprintOfSigning(creatorKeys);
        final CapsaShape.Signatures signatures = CapsaShape.checkSignatureSet(capsa.get("signatures"));
        final List<CapsaShape.DecodedEntry> entries = CapsaShape.checkCapsaShape(capsa, false, "id");
        Map<?, ?> keychain = (Map<?, ?>) capsa.get("keychain");
        List<?> keys = (List<?>) keychain.get("keys");
        Object creator = capsa.get("creator");
        for (Object key : keys) {
            Map<?, ?> entry = (Map<?, ?>) key;
            if (entry.get("party").equals(creator) && !creatorKeyFingerprint.equals(entry.get("fingerprint"))) {
                throw fail(Suite.FINGERPRINT_MISMATCH,
                        "the creator entry does not carry the fingerprint computed from creatorSigningKeys");
            }
        }
        if (!(creator instanceof String)) {
            throw notSigned("creator");
        }
        String canonical;
        try {
            List<String> computed = new ArrayList<>();
            for (Object key : keys) {
                computed.add(Digests.entryDigest(requestedId, (String) creator, (Map<?, ?>) key));
            }
            List<String> digests = localKeychain
                    ? localDigests(keychain, computed)
                    : fetchedDigests(keychain.get("digests"), computed);
            canonical = Digests.canonicalString(capsa, requestedId, (String) creator, creatorKeyFingerprint,
                    digests);
        } catch (Digests.CanonicalException e) {
            throw notSigned("a signed part cannot be built: " + e.getMessage());
        }
        // SECURITY: both signatures, always both; verification is never skipped
        if (!SignatureProvider.verify(canonical, creatorKeys.getMlDsa(), creatorKeys.getEcdsa(),
                signatures.getMlDsa(), signatures.getEcdsa())) {
            throw notSigned("the signatures do not verify");
        }
        return new Verified(capsa, requestedId, creatorKeyFingerprint, keys, entries);
    }

    /** A local capsa holds its complete keychain: the digests are those of its entries, and it states none. */
    private static List<String> localDigests(Map<?, ?> keychain, List<String> computed) {
        if (keychain.containsKey("digests")) {
            throw notSigned("a local capsa states keychain.digests");
        }
        return computed;
    }

    /**
     * The digest list of a capsa from the server. SECURITY: it must be present; the digests are never
     * computed from the returned entries instead, or the server could choose which check runs by leaving
     * the member out.
     */
    private static List<String> fetchedDigests(Object listed, List<String> computed) {
        if (!(listed instanceof List) || ((List<?>) listed).isEmpty() || ((List<?>) listed).size() > MAX_DIGESTS) {
            throw notSigned("digests list");
        }
        List<String> digests = new ArrayList<>();
        for (Object digest : (List<?>) listed) {
            if (!Suite.matches(Suite.HEX64, digest)) {
                throw notSigned("digest format");
            }
            digests.add((String) digest);
        }
        if (Suite.hasDuplicate(digests)) {
            throw notSigned("a digest is listed twice");
        }
        if (!new HashSet<>(digests).containsAll(computed)) {
            throw notSigned("an entry digest is not in keychain.digests");
        }
        return digests;
    }

    /** The caller's entry: by party first, then by actingFor; the only entry when no caller is known. */
    private static int findCallerEntry(List<?> keys, String partyId) {
        if (partyId != null && !partyId.isEmpty()) {
            for (int i = 0; i < keys.size(); i++) {
                if (partyId.equals(((Map<?, ?>) keys.get(i)).get("party"))) {
                    return i;
                }
            }
            for (int i = 0; i < keys.size(); i++) {
                Object actingFor = ((Map<?, ?>) keys.get(i)).get("actingFor");
                if (actingFor instanceof List && ((List<?>) actingFor).contains(partyId)) {
                    return i;
                }
            }
            throw fail(Suite.NOT_IN_KEYCHAIN, "no entry for the caller");
        }
        if (keys.isEmpty()) {
            throw fail(Suite.NOT_IN_KEYCHAIN, "the keychain has no entries");
        }
        if (keys.size() != 1) {
            throw fail(Suite.PRIVATE_KEY_NOT_AVAILABLE, "several entries and no caller party ID");
        }
        return 0;
    }

    /**
     * Unwrap the master key of one keychain entry.
     *
     * @param capsaId       the capsa ID
     * @param party         the entry's party; the wrap is bound to it, never to the caller's ID
     * @param fingerprint   the entry's fingerprint
     * @param kemCiphertext the entry's decoded key encapsulation ciphertext
     * @param iv            the entry's decoded IV
     * @param encryptedKey  the entry's decoded wrapped key
     * @param bundle        the private key bundle the entry was wrapped to
     * @return the 32-byte master key
     * @throws SuiteException INVALID_KEM_CIPHERTEXT for a ciphertext whose ephemeral point is not valid,
     *                        KEY_DECRYPTION_FAILED when the wrapped key does not open
     */
    public static byte[] unwrapEntry(String capsaId, String party, String fingerprint, byte[] kemCiphertext,
            byte[] iv, byte[] encryptedKey, LoadedPrivateKeyBundle bundle) {
        byte[] sharedSecret = KeyWrap.decapsulate(bundle, kemCiphertext);
        byte[] wrapKey = null;
        try {
            byte[] binding = KeyWrap.wrapBinding(capsaId, party, fingerprint);
            wrapKey = KeyWrap.deriveWrapKey(sharedSecret, binding);
            byte[] masterKey = KeyWrap.unwrapMasterKey(wrapKey, iv, binding, encryptedKey);
            if (masterKey == null) {
                throw fail(Suite.KEY_DECRYPTION_FAILED, "the wrapped key does not open");
            }
            return masterKey;
        } finally {
            Bytes.zero(sharedSecret, wrapKey);
        }
    }

    private static byte[] decryptField(byte[] masterKey, Object data, Object iv, Object tag) {
        byte[] dataBytes = Bytes.b64uStrictAny(data, 1);
        byte[] ivBytes = Bytes.b64uStrict(iv, Suite.IV);
        byte[] tagBytes = Bytes.b64uStrict(tag, Suite.TAG);
        if (dataBytes == null || ivBytes == null || tagBytes == null) {
            throw fail(Suite.CONTENT_DECRYPTION_FAILED, "a field is malformed");
        }
        try {
            return AesGcmProvider.decrypt(dataBytes, masterKey, ivBytes, tagBytes);
        } catch (RuntimeException e) {
            throw fail(Suite.CONTENT_DECRYPTION_FAILED, "a field does not open under the master key");
        }
    }

    /** Decrypted text is UTF-8; bytes that are not are refused, never repaired with a replacement character. */
    private static String strictText(byte[] plain) {
        String text = StrictJson.decodeUtf8(plain);
        if (text == null) {
            throw fail(Suite.CONTENT_DECRYPTION_FAILED, "decrypted text is not valid UTF-8");
        }
        return text;
    }

    /**
     * Decrypts every text field that is present and every file name before anything is returned, so that a
     * capsa with one bad tag yields nothing.
     */
    private static Content decryptContent(Map<?, ?> capsa, byte[] masterKey) {
        Content content = new Content();
        String structuredText = null;
        for (String[] names : CapsaShape.textFields()) {
            Object data = capsa.get(names[1]);
            // A missing member and the empty string are both absent
            if (data == null || "".equals(data)) {
                continue;
            }
            String text = strictText(decryptField(masterKey, data, capsa.get(names[2]), capsa.get(names[3])));
            if ("subject".equals(names[0])) {
                content.subject = text;
            } else if ("body".equals(names[0])) {
                content.body = text;
            } else {
                structuredText = text;
            }
        }
        Object files = capsa.get("files");
        if (files instanceof List) {
            for (Object item : (List<?>) files) {
                Map<?, ?> file = (Map<?, ?>) item;
                strictText(decryptField(masterKey, file.get("encryptedFilename"), file.get("filenameIV"),
                        file.get("filenameAuthTag")));
            }
        }
        if (structuredText != null) {
            // The text is exactly one well-formed JSON value, no deeper than the SDK's limit, with no
            // member named twice and no unpaired surrogate
            StrictJson.Parsed strict;
            try {
                strict = StrictJson.parse(structuredText);
            } catch (StrictJson.NotJsonException e) {
                throw fail(Suite.CONTENT_DECRYPTION_FAILED, "structured data is not JSON");
            }
            if (strict.faultPath() != null) {
                throw fail(Suite.CONTENT_DECRYPTION_FAILED, "structured data has a repeated member or a bad character");
            }
            // Structured data is a JSON object; any other JSON value is a malformed capsa, in every SDK alike
            if (!(strict.value() instanceof Map)) {
                throw fail(Suite.CONTENT_DECRYPTION_FAILED, "structured data is not a JSON object");
            }
            Object parsed;
            try {
                parsed = OBJECT_MAPPER.readValue(structuredText, Object.class);
            } catch (Exception e) {
                throw fail(Suite.CONTENT_DECRYPTION_FAILED, "structured data is not JSON");
            }
            content.structured = parsed;
        }
        return content;
    }

    /** The checks after the signatures: the caller's entry, its key, the unwrap, the commitment, the content. */
    private static DecryptedCapsa open(Verified verified, PrivateKeyRing keys, String partyId) {
        int index = findCallerEntry(verified.keys, partyId);
        Map<?, ?> entry = (Map<?, ?>) verified.keys.get(index);
        CapsaShape.DecodedEntry decoded = verified.entries.get(index);
        if (!decoded.hasKey()) {
            throw fail(Suite.NO_ENCRYPTED_KEY, "the entry has no key");
        }
        // Everything from here uses the entry that was found, not the caller's ID
        String fingerprint = (String) entry.get("fingerprint");
        LoadedPrivateKeyBundle bundle = keys.selectFor(fingerprint);
        if (bundle == null) {
            throw fail(Suite.PRIVATE_KEY_NOT_AVAILABLE, "no configured bundle has the entry fingerprint")
                    .withFingerprint(fingerprint);
        }
        byte[] masterKey = unwrapEntry(verified.capsaId, (String) entry.get("party"), fingerprint,
                decoded.getKemCiphertext(), decoded.getIv(), decoded.getEncryptedKey(), bundle);
        try {
            // SECURITY: every recipient holds the committed master key or fails
            if (!KeyWrap.keyCommitmentMatches(masterKey, verified.capsaId,
                    (String) verified.capsa.get("keyCommitment"))) {
                throw fail(Suite.KEY_DECRYPTION_FAILED, "the master key is not the committed one");
            }
            Content content = decryptContent(verified.capsa, masterKey);
            return assemble(verified, masterKey, content);
        } catch (RuntimeException e) {
            // Nothing is released on failure, the master key included
            SecureMemory.clear(masterKey);
            throw e;
        }
    }

    private static DecryptedCapsa assemble(Verified verified, byte[] masterKey, Content content) {
        Capsa capsa = toCapsa(verified.capsa, verified.capsaId);
        long totalSize = 0;
        Object files = verified.capsa.get("files");
        if (files instanceof List) {
            for (Object file : (List<?>) files) {
                totalSize += CapsaShape.sizeOf(((Map<?, ?>) file).get("size"));
            }
        }
        DecryptedCapsaFields fields = new DecryptedCapsaFields();
        fields.id = capsa.getId();
        fields.creator = capsa.getCreator();
        fields.creatorKeyFingerprint = verified.creatorKeyFingerprint;
        fields.createdAt = capsa.getCreatedAt();
        fields.updatedAt = capsa.getUpdatedAt();
        fields.status = capsa.getStatus();
        fields.version = capsa.getVersion();
        fields.suite = capsa.getSuite();
        fields.subject = content.subject;
        fields.body = content.body;
        fields.structured = content.structured;
        fields.files = capsa.getFiles();
        fields.accessControl = capsa.getAccessControl();
        fields.keychain = capsa.getKeychain();
        fields.signatures = capsa.getSignatures();
        fields.metadata = capsa.getMetadata();
        // The signed total: the sum of the file sizes. The capsa's totalSize member is not signed.
        fields.totalSize = totalSize;
        fields.encryptedCapsa = capsa;
        fields.masterKey = masterKey;
        DecryptedCapsa decrypted = SdkAccess.results().decryptedCapsa(fields);
        return decrypted;
    }

    /**
     * Verify a capsa without decrypting it.
     *
     * @param received      the parsed capsa
     * @param requestedId   the capsa ID the caller asked for
     * @param localKeychain true only for a capsa the caller states is local and holds its complete keychain
     * @return the fingerprint of the creator key bundle both signatures were verified against
     * @throws CapsaraCapsaException with the code of the first check that fails
     */
    public static String verifyCreatorSignature(Object received, String requestedId, boolean localKeychain) {
        try {
            return verify(received, requestedId, localKeychain).creatorKeyFingerprint;
        } catch (SuiteException e) {
            throw capsaError(e, received, requestedId);
        }
    }

    /**
     * Verify a capsa a caller holds as its JSON text, without decrypting it.
     *
     * @param capsaJson the capsa as the server returned it
     * @param capsaId   the ID the capsa is expected to have
     * @param expected  the creator key the capsa must have been signed with, or null
     * @return what the verification established
     * @throws CapsaraException      VALIDATION_ERROR for a capsa ID or an expected fingerprint that is not one
     * @throws CapsaraCapsaException with the code of the first check that fails; INVALID_RESPONSE for text
     *                               that is not JSON
     */
    public static CapsaVerification verifyCapsaJson(String capsaJson, String capsaId, ExpectedCreatorKey expected) {
        String expectedFingerprint = expectedFingerprint(capsaId, expected);
        Object parsed;
        try {
            if (capsaJson == null) {
                throw notJsonText(capsaId);
            }
            parsed = JsonText.parse(capsaJson, JsonText::capsaFaultCode);
        } catch (SuiteException e) {
            throw SdkAccess.errors().capsaFromSuite(e, capsaId, null);
        } catch (StrictJson.NotJsonException e) {
            throw notJsonText(capsaId);
        }
        return verifyParsed(parsed, capsaId, expectedFingerprint);
    }

    private static CapsaraCapsaException notJsonText(String capsaId) {
        Map<String, Object> details = new HashMap<>();
        details.put("capsaId", capsaId);
        return new CapsaraCapsaException(CAPSA_TEXT_NOT_JSON_MESSAGE, "INVALID_RESPONSE", 0, details, null);
    }

    /** The two arguments of a verification, checked before the capsa is read. */
    private static String expectedFingerprint(String capsaId, ExpectedCreatorKey expected) {
        CapsaraException badId = CapsaIds.capsaIdProblem(capsaId);
        if (badId != null) {
            throw badId;
        }
        if (expected == null) {
            return null;
        }
        if (expected.getPublicKeyBundle() != null) {
            try {
                return KeyBundles.fingerprintOf(KeyBundles.validatePublicBundle(expected.getPublicKeyBundle().toMap()));
            } catch (SuiteException e) {
                throw SdkAccess.errors().capsaFromSuite(e, capsaId, null);
            }
        }
        if (!Suite.matches(Suite.HEX64, expected.getFingerprint())) {
            throw CapsaraException.validationError(INVALID_EXPECTED_CREATOR_KEY_MESSAGE, null);
        }
        return expected.getFingerprint();
    }

    private static CapsaVerification verifyParsed(Object received, String capsaId, String expectedFingerprint) {
        try {
            Verified verified = verify(received, capsaId, false);
            if (expectedFingerprint != null && !expectedFingerprint.equals(verified.creatorKeyFingerprint)) {
                throw fail(Suite.FINGERPRINT_MISMATCH, "the creator key is not the expected one")
                        .withDetail("reason", "CREATOR_KEY_NOT_EXPECTED")
                        .withDetail("expected", expectedFingerprint)
                        .withDetail("actual", verified.creatorKeyFingerprint);
            }
            return SdkAccess.results().capsaVerification(capsaId, (String) verified.capsa.get("suite"),
                    (String) verified.capsa.get("creator"), verified.creatorKeyFingerprint);
        } catch (SuiteException e) {
            throw SdkAccess.errors().capsaFromSuite(e, capsaId, null);
        }
    }

    /**
     * Verify, then decrypt, a capsa with private key bundles that were validated when they were configured.
     *
     * @param received      the parsed capsa, in response shape
     * @param keys          the caller's current and earlier private key bundles
     * @param requestedId   the capsa ID the caller asked for; a capsa with any other ID is refused
     * @param partyId       the caller's party ID, used to find its keychain entry; may be null
     * @param localKeychain true only for a capsa the caller states is local and holds its complete
     *                      keychain, such as one just built; its entry digests are then computed from its
     *                      entries. Never true for a capsa from the server, which must carry its digests.
     * @return the decrypted capsa
     * @throws CapsaraCapsaException with the code of the first check that fails
     */
    public static DecryptedCapsa decrypt(Object received, PrivateKeyRing keys, String requestedId, String partyId,
            boolean localKeychain) {
        try {
            Verified verified = verify(received, requestedId, localKeychain);
            // The members no signature covers must also be what the server writes
            RawCapsaShape.checkMembers(received, requestedId);
            return open(verified, keys, partyId);
        } catch (SuiteException e) {
            throw capsaError(e, received, requestedId);
        }
    }

    /**
     * Verify, then decrypt, a capsa with private key bundles given as text in the same call.
     *
     * @param received            the parsed capsa, in response shape
     * @param privateKeyBundle    the caller's private key bundle text
     * @param previousPrivateKeys earlier private key bundle texts, tried after the current one; may be null
     * @param requestedId         the capsa ID the caller asked for
     * @param partyId             the caller's party ID; may be null
     * @param localKeychain       true only for a local capsa that holds its complete keychain
     * @return the decrypted capsa
     * @throws CapsaraCapsaException with the code of the first check that fails. The bundles are validated
     *                               after both signatures verify and before the caller's entry is looked
     *                               up, so a signature failure is reported before a bad private key bundle.
     */
    public static DecryptedCapsa decrypt(Object received, String privateKeyBundle, List<String> previousPrivateKeys,
            String requestedId, String partyId, boolean localKeychain) {
        PrivateKeyRing keys = null;
        try {
            Verified verified = verify(received, requestedId, localKeychain);
            RawCapsaShape.checkMembers(received, requestedId);
            keys = PrivateKeyRing.load(privateKeyBundle, previousPrivateKeys);
            return open(verified, keys, partyId);
        } catch (SuiteException e) {
            throw capsaError(e, received, requestedId);
        } finally {
            // The bundles loaded here are this call's own copies
            if (keys != null) {
                keys.zero();
            }
        }
    }

    /**
     * Check and decrypt the complete downloaded bytes of one file.
     *
     * @param masterKey           the capsa's master key
     * @param file                the file's metadata, taken from the verified capsa and never from the
     *                            download response
     * @param blob                the downloaded bytes
     * @param capsaId             the capsa the file belongs to
     * @param maxDecompressedSize the receiver's own limit on a decompressed file, in bytes
     * @return the file's content
     * @throws CapsaraCapsaException FILE_HASH_MISMATCH if the bytes are not the signed ones, checked before
     *                               a byte is decrypted; DOWNLOAD_FAILED if they do not decrypt, or a
     *                               compressed file does not decompress to exactly its signed original
     *                               size, or that size is above the receiver's limit
     */
    public static byte[] decryptFileBlob(byte[] masterKey, CachedFileMetadata file, byte[] blob, String capsaId,
            long maxDecompressedSize) {
        try {
            // SECURITY: the whole blob is matched against its signed size and hash before any of it is
            // decrypted. The tag only proves the blob was made by a keychain member; the hash ties it to
            // the creator.
            if (blob.length != file.getSize()) {
                throw fail(Suite.FILE_HASH_MISMATCH, "the blob does not have the signed size");
            }
            if (!HashProvider.computeHash(blob).equals(file.getHash())) {
                throw fail(Suite.FILE_HASH_MISMATCH, "the blob is not the signed one");
            }
            byte[] iv = Bytes.b64uStrict(file.getIv(), Suite.IV);
            byte[] tag = Bytes.b64uStrict(file.getAuthTag(), Suite.TAG);
            if (iv == null || tag == null) {
                throw fail(Suite.DOWNLOAD_FAILED, "the file IV or tag is malformed");
            }
            byte[] plain;
            try {
                plain = AesGcmProvider.decrypt(blob, masterKey, iv, tag);
            } catch (RuntimeException e) {
                throw fail(Suite.DOWNLOAD_FAILED, "the file does not open under the master key");
            }
            if (!file.isCompressed()) {
                return plain;
            }
            Long originalSize = file.getOriginalSize();
            if (originalSize == null || originalSize < 1) {
                throw fail(Suite.DOWNLOAD_FAILED, "a compressed file has no signed originalSize");
            }
            // The receiver's own maximum is checked against the signed size before anything is decompressed
            if (originalSize > maxDecompressedSize) {
                throw fail(Suite.DOWNLOAD_FAILED, "the signed originalSize is above maxDecompressedSize");
            }
            byte[] content;
            try {
                // Decompression stops as soon as the output would pass the signed size
                content = CompressionProvider.decompress(plain, originalSize);
            } catch (RuntimeException e) {
                throw fail(Suite.DOWNLOAD_FAILED, "decompression failed or passed the signed originalSize");
            }
            if (content.length != originalSize) {
                throw fail(Suite.DOWNLOAD_FAILED, "the decompressed output is shorter than the signed originalSize");
            }
            return content;
        } catch (SuiteException e) {
            throw SdkAccess.errors().capsaFromSuite(e, capsaId, file.getFileId());
        }
    }

    /**
     * Decrypt a file name with the master key.
     *
     * @param encryptedFilename encrypted file name (base64url)
     * @param masterKey         decrypted master key
     * @param iv                initialization vector (base64url)
     * @param authTag           authentication tag (base64url)
     * @return the file name
     * @throws IllegalStateException if the name does not open or is not valid UTF-8
     */
    public static String decryptFilename(String encryptedFilename, byte[] masterKey, String iv, String authTag) {
        byte[] data = Bytes.b64uStrictAny(encryptedFilename, 1);
        byte[] ivBytes = Bytes.b64uStrict(iv, Suite.IV);
        byte[] tagBytes = Bytes.b64uStrict(authTag, Suite.TAG);
        if (data == null || ivBytes == null || tagBytes == null) {
            throw new IllegalStateException("Failed to decrypt filename: malformed encrypted name, IV or tag");
        }
        byte[] plain;
        try {
            plain = AesGcmProvider.decrypt(data, masterKey, ivBytes, tagBytes);
        } catch (RuntimeException e) {
            throw new IllegalStateException(
                    "Failed to decrypt filename: authentication failed or corrupted ciphertext", e);
        }
        String name = StrictJson.decodeUtf8(plain);
        if (name == null) {
            throw new IllegalStateException("Failed to decrypt filename: the name is not valid UTF-8");
        }
        return name;
    }
}
