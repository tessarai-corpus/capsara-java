package com.capsara.sdk.pq1;

import static com.capsara.sdk.pq1.Pq1VectorSupport.absent;
import static com.capsara.sdk.pq1.Pq1VectorSupport.bytes;
import static com.capsara.sdk.pq1.Pq1VectorSupport.list;
import static com.capsara.sdk.pq1.Pq1VectorSupport.obj;
import static com.capsara.sdk.pq1.Pq1VectorSupport.readBlob;
import static com.capsara.sdk.pq1.Pq1VectorSupport.runFile;
import static com.capsara.sdk.pq1.Pq1VectorSupport.str;
import static com.capsara.sdk.pq1.Pq1VectorSupport.strOrNull;

import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.Digests;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyWrap;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.models.CapsaVerification;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.EncryptedFile;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * The receiver and the upload body checked against {@code capsa.json}: every response is verified and
 * decrypted by the real receiver, every file blob is opened, and the key material the vector lists for
 * each party is recomputed through the SDK's own steps.
 */
class Pq1CapsaVectorTest {

    @Test
    void capsaVectors() {
        runFile("capsa.json", "capsa", (v, vid, f) -> {
            List<Object> parties = list(v.get("parties"));
            String requestedId = str(v, "requestedId");
            Map<String, Object> inputs = obj(v.get("inputs"));
            Map<String, Object> expected = obj(v.get("expected"));
            Map<String, Object> upload = obj(v.get("upload"));
            f.same(vid, "requestedId vs upload.packageId", requestedId, str(upload, "packageId"));

            Map<String, Object> creator = null;
            for (Object party : parties) {
                if ("creator".equals(obj(party).get("role"))) {
                    creator = obj(party);
                }
            }
            if (creator == null) {
                f.add(vid + ": no creator party");
                return;
            }
            String creatorId = str(creator, "partyId");
            String creatorFingerprint = str(creator, "fingerprint");
            byte[] masterKey = bytes(inputs, "masterKeyHex");

            // The key commitment and the canonical string, from the upload body.
            String commitment = KeyWrap.keyCommitmentOf(masterKey, requestedId);
            f.same(vid, "expected.keyCommitment", commitment, str(expected, "keyCommitment"));
            f.same(vid, "upload.keyCommitment", commitment, str(upload, "keyCommitment"));
            List<String> uploadDigests = new ArrayList<>();
            for (Object entry : list(obj(upload.get("keychain")).get("keys"))) {
                uploadDigests.add(Digests.entryDigest(requestedId, creatorId, obj(entry)));
            }
            f.same(vid, "expected.canonicalString",
                    Digests.canonicalString(upload, requestedId, creatorId, creatorFingerprint, uploadDigests),
                    str(expected, "canonicalString"));

            List<Object> responses = list(v.get("responses"));
            List<Object> perParty = list(expected.get("perParty"));
            f.same(vid, "responses vs perParty", responses.size(), perParty.size());
            for (Object response : responses) {
                checkResponse(v, vid, f, obj(response), parties, perParty, expected, masterKey, creatorFingerprint);
            }
        });
    }

    private static String creatorIdOf(List<Object> parties) {
        for (Object party : parties) {
            if ("creator".equals(obj(party).get("role"))) {
                return str(obj(party), "partyId");
            }
        }
        throw new AssertionError("no creator party");
    }

    private static Map<String, Object> byPartyId(List<Object> items, String partyId) {
        for (Object item : items) {
            if (partyId.equals(obj(item).get("partyId"))) {
                return obj(item);
            }
        }
        throw new AssertionError("no entry for " + partyId);
    }

    private static void checkResponse(Map<String, Object> v, String vid, Pq1VectorSupport.Failures f,
            Map<String, Object> response, List<Object> parties, List<Object> perParty,
            Map<String, Object> expected, byte[] masterKey, String creatorFingerprint) {
        String requestedId = str(v, "requestedId");
        String partyId = str(response, "partyId");
        String pvid = vid + "/" + partyId;
        Map<String, Object> capsa = obj(response.get("capsa"));
        String privateText = str(byPartyId(parties, partyId), "privateKeyBundle");
        Map<String, Object> want = byPartyId(perParty, partyId);

        // The real receiver.
        try (DecryptedCapsa decrypted = CapsaDecryptor.decrypt(capsa, privateText, null, requestedId, partyId,
                false)) {
            f.same(pvid, "creatorKeyFingerprint", decrypted.getCreatorKeyFingerprint(),
                    str(expected, "creatorKeyFingerprint"));
            f.same(pvid, "creatorKeyFingerprint vs the creator party", decrypted.getCreatorKeyFingerprint(),
                    creatorFingerprint);
            CapsaVerification verification = decrypted.getVerification();
            f.isTrue(pvid, "verification is given", verification != null);
            if (verification != null) {
                f.isTrue(pvid, "verification.verified", verification.isVerified());
                f.same(pvid, "verification.capsaId", verification.getCapsaId(), requestedId);
                f.same(pvid, "verification.suite", verification.getSuite(), "CAPSARA-PQ1");
                f.same(pvid, "verification.creator", verification.getCreator(),
                        creatorIdOf(parties));
                f.same(pvid, "verification.creatorKeyFingerprint", verification.getCreatorKeyFingerprint(),
                        creatorFingerprint);
                f.same(pvid, "verification.algorithms", verification.getAlgorithms(),
                        Arrays.asList("ML-DSA-87", "ECDSA-P384-SHA384"));
            }
            byte[] key = SdkAccess.results().masterKey(decrypted).clone();
            f.sameBytes(pvid, "masterKeyHex", key, bytes(want, "masterKeyHex"));
            f.sameBytes(pvid, "inputs.masterKeyHex", key, masterKey);

            // The shared secret and the wrap key, through the SDK's own steps for the party's entry.
            Map<String, Object> entry = null;
            for (Object candidate : list(obj(capsa.get("keychain")).get("keys"))) {
                if (partyId.equals(obj(candidate).get("party"))) {
                    entry = obj(candidate);
                }
            }
            if (entry == null) {
                f.add(pvid + ": the party has no entry of its own");
            } else {
                LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(privateText);
                byte[] kem = Bytes.b64uStrict(entry.get("kemCiphertext"), Suite.KEM_CIPHERTEXT);
                byte[] shared = KeyWrap.decapsulate(loaded, kem);
                f.sameBytes(pvid, "sharedSecretHex", shared, bytes(want, "sharedSecretHex"));
                byte[] binding = KeyWrap.wrapBinding(requestedId, partyId, str(entry, "fingerprint"));
                f.sameBytes(pvid, "wrapKeyHex", KeyWrap.deriveWrapKey(shared, binding), bytes(want, "wrapKeyHex"));
            }

            // The content.
            f.same(pvid, "subject", decrypted.getSubject(), strOrNull(expected.get("subject")));
            f.same(pvid, "body", decrypted.getBody(), strOrNull(expected.get("body")));
            Object wantStructured = expected.get("structured");
            if (absent(wantStructured)) {
                f.same(pvid, "structured", decrypted.getStructured(), null);
            } else {
                f.isTrue(pvid, "structured: got " + decrypted.getStructured() + ", want " + wantStructured,
                        decrypted.getStructured() != null
                                && Pq1VectorSupport.sameJson(wantStructured, decrypted.getStructured()));
            }

            // Every file: the name, then the blob from the vector's directory.
            List<Object> wantFiles = list(expected.get("files"));
            EncryptedFile[] files = decrypted.getFiles();
            f.same(pvid, "number of files", files == null ? 0 : files.length, wantFiles.size());
            for (int i = 0; files != null && i < files.length && i < wantFiles.size(); i++) {
                EncryptedFile file = files[i];
                Map<String, Object> wantFile = obj(wantFiles.get(i));
                f.same(pvid, "filename", CapsaDecryptor.decryptFilename(file.getEncryptedFilename(), key,
                        file.getFilenameIV(), file.getFilenameAuthTag()), str(wantFile, "filename"));
                byte[] blob = readBlob(vid + "/" + file.getFileId());
                byte[] content = CapsaDecryptor.decryptFileBlob(key, CachedFileMetadata.from(file), blob,
                        requestedId, CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE);
                f.sameBytes(pvid, "content of " + file.getFileId(), content, bytes(wantFile, "contentHex"));
            }
        }
    }
}
