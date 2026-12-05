package com.capsara.sdk.pq1;

import static com.capsara.sdk.pq1.Pq1VectorSupport.absent;
import static com.capsara.sdk.pq1.Pq1VectorSupport.bytes;
import static com.capsara.sdk.pq1.Pq1VectorSupport.integer;
import static com.capsara.sdk.pq1.Pq1VectorSupport.list;
import static com.capsara.sdk.pq1.Pq1VectorSupport.obj;
import static com.capsara.sdk.pq1.Pq1VectorSupport.readBlob;
import static com.capsara.sdk.pq1.Pq1VectorSupport.runFile;
import static com.capsara.sdk.pq1.Pq1VectorSupport.str;
import static com.capsara.sdk.pq1.Pq1VectorSupport.strings;

import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.CapsaShape;
import com.capsara.sdk.internal.crypto.Digests;
import com.capsara.sdk.internal.crypto.HashProvider;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.KeyWrap;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.Pq1Backend;
import com.capsara.sdk.internal.crypto.RawPublic;
import com.capsara.sdk.internal.crypto.SignatureProvider;
import com.capsara.sdk.internal.json.StrictJson;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The CAPSARA-PQ1 vectors that exercise single SDK functions: fingerprints, private bundles, the
 * combiner, key wrapping, the key commitment, the three digests, the canonical string, signature
 * verification and decapsulation. Each test runs every vector of its file against the real SDK code and
 * fails once with the full list of mismatches.
 *
 * <p>Where the SDK exposes only the final value of a computation and not an intermediate value a vector
 * also lists, only the final value is compared, and a comment says so. {@code encoding.json} is not run
 * here: it describes primitive-level encodings that the SDK adds nothing to.
 */
class Pq1PrimitiveVectorTest {

    private static final Pq1Backend BACKEND = Pq1Backend.get();

    @Test
    void fingerprintVectors() {
        runFile("fingerprint.json", "fingerprint", (v, vid, f) -> {
            String fingerprint = str(v, "fingerprint");
            Map<String, Object> bundle = obj(v.get("publicKeyBundle"));
            KeyBundles.CheckedBundle checked = KeyBundles.checkPublicBundle(bundle, fingerprint);
            RawPublic keys = checked.getKeys();
            f.same(vid, "fingerprint of the bundle", checked.getFingerprint(), fingerprint);
            f.same(vid, "fingerprintOf", KeyBundles.fingerprintOf(keys), fingerprint);
            f.same(vid, "public bundle of the validated keys", KeyGenerator.publicBundleOf(keys).toMap(), bundle);

            byte[] encInput = KeyBundles.encryptionKeysInput(keys.getMlKem(), keys.getEcdh());
            f.same(vid, "encryptionKeysInputLength", (long) encInput.length, integer(v, "encryptionKeysInputLength"));
            byte[] encHash = KeyBundles.encryptionKeysHash(keys);
            f.same(vid, "encryptionKeysHash", Bytes.hex(encHash), str(v, "encryptionKeysHash"));
            byte[] sigInput = KeyBundles.signingKeysInput(keys.getMlDsa(), keys.getEcdsa());
            f.same(vid, "signingKeysInputLength", (long) sigInput.length, integer(v, "signingKeysInputLength"));
            byte[] sigHash = KeyBundles.signingKeysHash(keys.getMlDsa(), keys.getEcdsa());
            f.same(vid, "signingKeysHash", Bytes.hex(sigHash), str(v, "signingKeysHash"));
            f.same(vid, "fingerprintInputHex", Bytes.hex(KeyBundles.fingerprintInput(encHash, sigHash)),
                    str(v, "fingerprintInputHex"));

            // The second way: from creatorSigningKeys, as a receiver computes it.
            Map<String, Object> creatorMembers = obj(v.get("creatorSigningKeys"));
            KeyBundles.RawSigning creator = KeyBundles.validateCreatorSigningKeys(creatorMembers);
            f.same(vid, "fingerprint from creatorSigningKeys", KeyBundles.fingerprintOfSigning(creator),
                    fingerprint);
            f.sameBytes(vid, "creator ML-DSA key", creator.getMlDsa(), keys.getMlDsa());
            f.sameBytes(vid, "creator ECDSA key", creator.getEcdsa(), keys.getEcdsa());
            f.sameBytes(vid, "creator encryptionKeysHash", creator.getEncHash(), encHash);
        });
    }

    @Test
    void privateBundleVectors() {
        runFile("private-bundle.json", "private-bundle", (v, vid, f) -> {
            LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(str(v, "privateKeyBundle"));
            Map<String, Object> bundle = obj(v.get("publicKeyBundle"));
            f.same(vid, "derived public bundle", KeyGenerator.publicBundleOf(loaded.getPublicKeys()).toMap(),
                    bundle);
            f.same(vid, "fingerprint", loaded.getFingerprint(), str(v, "fingerprint"));
            RawPublic checked = KeyBundles.checkPublicBundle(bundle, loaded.getFingerprint()).getKeys();
            RawPublic derived = loaded.getPublicKeys();
            f.sameBytes(vid, "validated ML-KEM key", checked.getMlKem(), derived.getMlKem());
            f.sameBytes(vid, "validated ECDH key", checked.getEcdh(), derived.getEcdh());
            f.sameBytes(vid, "validated ML-DSA key", checked.getMlDsa(), derived.getMlDsa());
            f.sameBytes(vid, "validated ECDSA key", checked.getEcdsa(), derived.getEcdsa());
        });
    }

    @Test
    void combinerVectors() {
        // The combiner's input string is not exposed by the SDK; only the combined secret is compared.
        runFile("combiner.json", "combiner", (v, vid, f) -> {
            byte[] secret = KeyWrap.combine(bytes(v, "ssPqHex"), bytes(v, "ssTHex"), bytes(v, "ctTHex"),
                    bytes(v, "ekTHex"));
            f.sameBytes(vid, "sharedSecretHex", secret, bytes(v, "sharedSecretHex"));
        });
    }

    @Test
    void wrapVectors() {
        runFile("wrap.json", "wrap", (v, vid, f) -> {
            byte[] sharedSecret = bytes(v, "sharedSecretHex");
            byte[] binding = KeyWrap.wrapBinding(str(v, "capsaId"), str(v, "partyId"), str(v, "fingerprint"));
            f.sameBytes(vid, "bindingHex", binding, bytes(v, "bindingHex"));
            // saltHex is the fixed HKDF salt, a private constant of the SDK: it is covered through
            // wrapKeyHex, which depends on it.
            byte[] wrapKey = KeyWrap.deriveWrapKey(sharedSecret, binding);
            f.sameBytes(vid, "wrapKeyHex", wrapKey, bytes(v, "wrapKeyHex"));
            byte[] iv = bytes(v, "ivHex");
            byte[] masterKey = bytes(v, "masterKeyHex");
            byte[] encryptedKey = bytes(v, "encryptedKeyHex");
            f.sameBytes(vid, "encryptedKeyHex (wrap)", KeyWrap.wrapMasterKey(wrapKey, iv, binding, masterKey),
                    encryptedKey);
            f.sameBytes(vid, "masterKeyHex (unwrap)", KeyWrap.unwrapMasterKey(wrapKey, iv, binding, encryptedKey),
                    masterKey);
            f.same(vid, "iv (wire)", Bytes.b64u(iv), str(v, "iv"));
            f.same(vid, "encryptedKey (wire)", Bytes.b64u(encryptedKey), str(v, "encryptedKey"));
        });
    }

    @Test
    void keyCommitmentVectors() {
        // The salt, info, key and data intermediates are not exposed by the SDK; the commitment depends on
        // all of them.
        runFile("key-commitment.json", "key-commitment", (v, vid, f) -> {
            byte[] masterKey = bytes(v, "masterKeyHex");
            String capsaId = str(v, "capsaId");
            String commitment = KeyWrap.keyCommitmentOf(masterKey, capsaId);
            f.same(vid, "keyCommitment", commitment, str(v, "keyCommitment"));
            f.isTrue(vid, "keyCommitmentMatches refuses the commitment",
                    KeyWrap.keyCommitmentMatches(masterKey, capsaId, commitment));
        });
    }

    // ---- entry-digest.json, file-digest.json, text-digest.json ----

    @Test
    void entryDigestVectors() {
        // The members are used as given, with no capsa validation: some entries would be refused in a real
        // capsa. The digest input is not exposed by the SDK, so it is only checked to hash to the digest.
        runFile("entry-digest.json", "entry-digest", (v, vid, f) -> {
            Map<String, Object> entry = obj(v.get("entry"));
            String kem = str(entry, "kemCiphertext");
            byte[] kemBytes = kem.isEmpty() ? new byte[0] : Bytes.b64uStrict(kem, 1665);
            f.sameBytes(vid, "kemCiphertextSha256Hex", BACKEND.sha256(kemBytes), bytes(v, "kemCiphertextSha256Hex"));
            String digest = Digests.entryDigest(str(v, "capsaId"), str(v, "creatorPartyId"), entry);
            f.same(vid, "entryDigest", digest, str(v, "entryDigest"));
            f.same(vid, "digest is the hash of digestInputHex", Bytes.hex(BACKEND.sha256(bytes(v, "digestInputHex"))),
                    digest);
        });
    }

    @Test
    void fileDigestVectors() {
        // filenameSha256Hex and the digest input are not exposed by the SDK; the digest depends on both.
        runFile("file-digest.json", "file-digest", (v, vid, f) -> {
            Map<String, Object> file = obj(v.get("file"));
            String digest = Digests.fileDigest(file);
            f.same(vid, "fileDigest", digest, str(v, "fileDigest"));
            f.same(vid, "digest is the hash of digestInputHex", Bytes.hex(BACKEND.sha256(bytes(v, "digestInputHex"))),
                    digest);
            // The vectors that carry the stored bytes: hash is their SHA-256 and size their length.
            if (v.get("blob") instanceof String) {
                byte[] blob = readBlob((String) v.get("blob"));
                String blobHash = HashProvider.computeHash(blob);
                f.same(vid, "blobSha256Hex", blobHash, str(v, "blobSha256Hex"));
                f.same(vid, "file.hash vs the blob", str(file, "hash"), blobHash);
                f.same(vid, "file.size vs the blob length", integer(file, "size"), (long) blob.length);
            }
        });
    }

    @Test
    void textDigestVectors() {
        runFile("text-digest.json", "text-digest", (v, vid, f) -> {
            String field = str(v, "field");
            if ("related".equals(field)) {
                String digest = Digests.relatedDigest(list(v.get("relatedPackages")));
                f.same(vid, "relatedDigest", digest, str(v, "relatedDigest"));
                f.same(vid, "part", "related:" + digest, str(v, "part"));
                f.same(vid, "digest is the hash of relatedInputHex",
                        Bytes.hex(BACKEND.sha256(bytes(v, "relatedInputHex"))), digest);
                return;
            }
            String[] names = textFieldNames(field);
            // The vector carries the field's own wire members, so it is read like a capsa.
            String digest = Digests.textDigest(field, v.get(names[2]), v.get(names[1]), v.get(names[3]));
            f.same(vid, "textDigest", digest, str(v, "textDigest"));
            f.same(vid, "part", field + ":" + digest, str(v, "part"));
            f.same(vid, "digest is the hash of digestInputHex", Bytes.hex(BACKEND.sha256(bytes(v, "digestInputHex"))),
                    digest);
        });
    }

    private static String[] textFieldNames(String field) {
        for (String[] row : CapsaShape.textFields()) {
            if (row[0].equals(field)) {
                return row;
            }
        }
        throw new AssertionError("not a known text field: " + field);
    }

    // ---- canonical-string.json, signatures.json ----

    @Test
    void canonicalStringVectors() {
        runFile("canonical-string.json", "canonical-string", (v, vid, f) -> {
            Map<String, Object> capsa = obj(v.get("capsa"));
            String capsaId = str(capsa, "packageId");
            String creator = str(v, "creatorPartyId");
            KeyBundles.CheckedBundle creatorKeys = KeyBundles.checkPublicBundle(v.get("creatorKeyBundle"),
                    str(v, "creatorFingerprint"));
            String creatorFingerprint = creatorKeys.getFingerprint();

            // Entry digests, in keychain order.
            List<String> entryDigests = new ArrayList<>();
            for (Object entry : list(obj(capsa.get("keychain")).get("keys"))) {
                entryDigests.add(Digests.entryDigest(capsaId, creator, obj(entry)));
            }
            f.same(vid, "entryDigests", entryDigests, strings(v.get("entryDigests")));

            // File digests, in file order.
            List<String> fileDigests = new ArrayList<>();
            if (!absent(capsa.get("files"))) {
                for (Object file : list(capsa.get("files"))) {
                    fileDigests.add(Digests.fileDigest(file));
                }
            }
            f.same(vid, "fileDigests", fileDigests, strings(v.get("fileDigests")));

            // Text digests, present fields only.
            Map<String, Object> wantText = obj(v.get("textDigests"));
            int present = 0;
            for (String[] names : CapsaShape.textFields()) {
                String got = null;
                if (capsa.get(names[1]) != null) {
                    got = Digests.textDigest(names[0], capsa.get(names[2]), capsa.get(names[1]),
                            capsa.get(names[3]));
                    present++;
                }
                f.same(vid, "textDigests." + names[0], got, Pq1VectorSupport.strOrNull(wantText.get(names[0])));
            }
            f.same(vid, "number of textDigests", wantText.size(), present);

            // The related digest: an absent or empty array gives none.
            String related = null;
            Object metadata = capsa.get("metadata");
            if (metadata instanceof Map && ((Map<?, ?>) metadata).get("relatedPackages") instanceof List) {
                List<?> packages = (List<?>) ((Map<?, ?>) metadata).get("relatedPackages");
                if (!packages.isEmpty()) {
                    related = Digests.relatedDigest(packages);
                }
            }
            f.same(vid, "relatedDigest", related, Pq1VectorSupport.strOrNull(v.get("relatedDigest")));

            // The string and its parts.
            String canonical = Digests.canonicalString(capsa, capsaId, creator, creatorFingerprint, entryDigests);
            f.same(vid, "canonicalString", canonical, str(v, "canonicalString"));
            f.same(vid, "parts joined", String.join("|", strings(v.get("parts"))), canonical);
            f.same(vid, "canonicalStringSha256Hex", Bytes.hex(BACKEND.sha256(Bytes.utf8(canonical))),
                    str(v, "canonicalStringSha256Hex"));

            // Both signatures over the string verify against the creator's bundle.
            CapsaShape.Signatures signatures = CapsaShape.checkSignatureSet(capsa.get("signatures"));
            f.isTrue(vid, "both signatures over the canonical string verify", SignatureProvider.verify(canonical,
                    creatorKeys.getKeys().getMlDsa(), creatorKeys.getKeys().getEcdsa(), signatures.getMlDsa(),
                    signatures.getEcdsa()));
        });
    }

    @Test
    void signatureVectors() {
        runFile("signatures.json", "signature", (v, vid, f) -> {
            byte[] message = bytes(v, "messageHex");
            f.sameBytes(vid, "messageHex vs UTF8(messageUtf8)", Bytes.utf8(str(v, "messageUtf8")), message);
            byte[] mlDsaKey = bytes(v, "mlDsa87PublicKeyHex");
            byte[] ecdsaKey = bytes(v, "ecdsaP384PublicKeyHex");
            byte[] mlDsaSignature = bytes(v, "mlDsa87SignatureHex");
            byte[] ecdsaSignature = bytes(v, "ecdsaP384SignatureHex");
            Map<String, Object> expected = obj(v.get("expected"));
            f.same(vid, "ML-DSA-87 verdict", BACKEND.mlDsaVerify(mlDsaKey, message, mlDsaSignature),
                    expected.get("mlDsa87"));
            f.same(vid, "ECDSA verdict", BACKEND.ecdsaP384Verify(ecdsaKey, message, ecdsaSignature),
                    expected.get("ecdsaP384"));
            f.same(vid, "verify (both)", SignatureProvider.verify(str(v, "messageUtf8"), mlDsaKey, ecdsaKey,
                    mlDsaSignature, ecdsaSignature), expected.get("valid"));
        });
    }

    // ---- kem-decaps.json, kem-draft-b3.json ----

    /**
     * A private bundle text holding the vector's ML-KEM seed and ECDH scalar. The two signing members come
     * from a freshly generated bundle: decapsulation never reads them. The fingerprint member is left out
     * so the loader derives it.
     */
    private static String kemBundleText(byte[] seed, byte[] scalar) {
        String generated = KeyGenerator.generateKeyBundle().getPrivateKeyBundle();
        Map<String, Object> members = new LinkedHashMap<>(obj(StrictJson.parse(generated).value()));
        members.put("mlKem1024Seed", Bytes.b64u(seed));
        members.put("ecdhP384PrivateKey", Bytes.b64u(scalar));
        members.remove("fingerprint");
        return Pq1VectorSupport.toJson(members);
    }

    @Test
    void kemDecapsVectors() {
        // The SDK exposes only the combined shared secret, not the two halves; those are not compared.
        runFile("kem-decaps.json", "kem-decaps", (v, vid, f) -> {
            LoadedPrivateKeyBundle bundle = KeyBundles.loadPrivateBundle(kemBundleText(
                    bytes(v, "mlKem1024SeedHex"), bytes(v, "ecdhP384PrivateKeyHex")));
            RawPublic derived = bundle.getPublicKeys();
            f.sameBytes(vid, "derived ML-KEM public key", derived.getMlKem(), bytes(v, "mlKem1024PublicKeyHex"));
            f.sameBytes(vid, "derived ECDH public key", derived.getEcdh(), bytes(v, "ecdhP384PublicKeyHex"));
            f.sameBytes(vid, "sharedSecretHex", KeyWrap.decapsulate(bundle, bytes(v, "kemCiphertextHex")),
                    bytes(v, "sharedSecretHex"));
        });
    }

    @Test
    void kemDraftB3Vectors() {
        // Run as decapsulation vectors, from the expanded seed and scalar onward. The encapsulation key is
        // the ML-KEM public key followed by the ECDH point.
        runFile("kem-draft-b3.json", "kem-draft-b3", (v, vid, f) -> {
            LoadedPrivateKeyBundle bundle = KeyBundles.loadPrivateBundle(kemBundleText(
                    bytes(v, "mlKem1024SeedHex"), bytes(v, "ecdhP384PrivateKeyHex")));
            RawPublic derived = bundle.getPublicKeys();
            f.sameBytes(vid, "derived encapsulation key", Bytes.concat(derived.getMlKem(), derived.getEcdh()),
                    bytes(v, "encapsulationKeyHex"));
            f.sameBytes(vid, "sharedSecretHex", KeyWrap.decapsulate(bundle, bytes(v, "kemCiphertextHex")),
                    bytes(v, "sharedSecretHex"));
        });
    }
}
