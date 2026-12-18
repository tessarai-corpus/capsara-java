package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.Digests;
import com.capsara.sdk.internal.json.StrictJson;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests of the digests and the canonical string, built on a capsa of two files, a subject, a body, one related
 * package and three keychain entries whose every value is a synthetic byte pattern.
 */
class DigestsTest {

    private static final String CAPSA_ID = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
    private static final String CREATOR = "party_CCCCCCCCCCCCCCCCCCCCC";
    private static final String DELEGATED = "party_DDDDDDDDDDDDDDDDDDDDD";
    private static final String DELEGATE = "party_EEEEEEEEEEEEEEEEEEEEE";
    private static final String COMMITMENT = "9584d49e51b66d5218fd824da7b8c2ed863c2109f6147f38af4c01effe48f7e1";
    private static final String CREATOR_FINGERPRINT =
            "e1826559056295c6a16b12cf09cc82cb0a10581b777ae84c99b31235cee9593b";

    private static final String ENTRY_0 = "a649bb5cb94e5aa62127bc2e556b51ab2651354a35491ce28dd4c776bbfc875a";
    private static final String ENTRY_1 = "029ac5f850d8c66d6deb834ec64d4b46e8d114983a32f1b15b500f2b9edd7e5c";
    private static final String ENTRY_2 = "40bf7d5655f354da8356e7f5475c610cf07a1bb058fbc64a6ea658490ae5c950";
    private static final String FILE_0 = "591d28cf687619150d8f2f7c03ef8d1140d5dfe118149e2b829c3bfd5abeb8bb";
    private static final String FILE_1 = "c4a147a019433589bfad055c0e8ecc59dd2286ba65052c2dbc3ce7b7253abcd6";
    private static final String SUBJECT = "62f1b3d0ee1ccbbceb44fb0b699b36f0a0f338d271a21f50df4f67c2df80affa";
    private static final String BODY = "eef765c5adf1499f0076d1d8a0a181ffb41e2c9dd7d733276ed943477c083224";
    private static final String RELATED = "f0b7892cd2cba40c460caa2ae6845c216746da4a605e92d078f35ff137b6e027";
    private static final String RELATED_ID = "capsa_RRRRRRRRRRRRRRRRRRRRRR";

    private static final String CANONICAL = CAPSA_ID + "|3.0.0|1234|CAPSARA-PQ1|" + CREATOR + "|"
            + CREATOR_FINGERPRINT + "|mk:" + COMMITMENT + "|file:" + FILE_0 + "|file:" + FILE_1 + "|subject:"
            + SUBJECT + "|body:" + BODY + "|related:" + RELATED + "|key:" + ENTRY_0 + "|key:" + ENTRY_1 + "|key:"
            + ENTRY_2;

    private static String filled(int value, int length) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return Bytes.b64u(bytes);
    }

    private static Object number(String token) {
        return StrictJson.parse(token).value();
    }

    private static Map<String, Object> entry0() {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("party", CREATOR);
        entry.put("fingerprint", CREATOR_FINGERPRINT);
        entry.put("salt", filled(0x51, 16));
        entry.put("kemCiphertext", filled(0x01, 1665));
        entry.put("permissions", new ArrayList<>());
        return entry;
    }

    private static Map<String, Object> entry1() {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("party", DELEGATED);
        entry.put("fingerprint", "79b81f3bbc3f0542c6c51a5ccbbb9f3686cdc7dcf8ca074aa4fa6fa4f2a06954");
        entry.put("salt", filled(0x52, 16));
        entry.put("kemCiphertext", "");
        entry.put("permissions", new ArrayList<>());
        return entry;
    }

    private static Map<String, Object> entry2() {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("party", DELEGATE);
        entry.put("fingerprint", "27963e8df1622cffcd451ab45f7d6fbb23c8144ba40a5d3843f5d41dc9fe357a");
        entry.put("salt", filled(0x53, 16));
        entry.put("kemCiphertext", filled(0x02, 1665));
        entry.put("permissions", new ArrayList<>(Arrays.asList("delegate")));
        entry.put("actingFor", new ArrayList<>(Arrays.asList(DELEGATED)));
        return entry;
    }

    private static Map<String, Object> file0() {
        Map<String, Object> file = new LinkedHashMap<>();
        file.put("fileId", "file_AAAAAAAAAAAAAAAA.enc");
        file.put("hash", "67b86fc21abca05eb6d9fcb458aa9114722a199d9960883f201c31150f82e21b");
        file.put("iv", filled(0xf1, 12));
        file.put("filenameIV", filled(0xe1, 12));
        file.put("encryptedFilename", filled(0xc1, 20));
        file.put("filenameAuthTag", filled(0xd1, 16));
        file.put("authTag", filled(0xb1, 16));
        file.put("size", number("1000"));
        file.put("mimetype", "application/pdf");
        file.put("compressed", Boolean.TRUE);
        file.put("compressionAlgorithm", "gzip");
        file.put("originalSize", number("4096"));
        return file;
    }

    private static Map<String, Object> file1() {
        Map<String, Object> file = new LinkedHashMap<>();
        file.put("fileId", "file_BBBBBBBBBBBBBBBB.enc");
        file.put("hash", "4ea1f23d7ee95ace44ef870f412d4f694a6c42c81ba109e21183c638a1543060");
        file.put("iv", filled(0xf2, 12));
        file.put("filenameIV", filled(0xe2, 12));
        file.put("encryptedFilename", filled(0xc2, 9));
        file.put("filenameAuthTag", filled(0xd2, 16));
        file.put("authTag", filled(0xb2, 16));
        file.put("size", number("234"));
        file.put("mimetype", "text/plain");
        return file;
    }

    private static Map<String, Object> capsa() {
        Map<String, Object> capsa = new LinkedHashMap<>();
        capsa.put("id", CAPSA_ID);
        capsa.put("keyCommitment", COMMITMENT);
        capsa.put("files", new ArrayList<>(Arrays.asList(file0(), file1())));
        capsa.put("encryptedSubject", filled(0x71, 11));
        capsa.put("subjectIV", filled(0xa5, 12));
        capsa.put("subjectAuthTag", filled(0x81, 16));
        capsa.put("encryptedBody", filled(0x72, 40));
        capsa.put("bodyIV", filled(0xa6, 12));
        capsa.put("bodyAuthTag", filled(0x82, 16));
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("relatedPackages", new ArrayList<>(Arrays.asList(RELATED_ID)));
        capsa.put("metadata", metadata);
        return capsa;
    }

    private static List<String> entryDigests() {
        return Arrays.asList(ENTRY_0, ENTRY_1, ENTRY_2);
    }

    private static String canonical(Map<String, Object> capsa) {
        return Digests.canonicalString(capsa, CAPSA_ID, CREATOR, CREATOR_FINGERPRINT, entryDigests());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> arr(Object value) {
        return (List<Object>) value;
    }

    private static String sha256Hex(String text) throws Exception {
        return Bytes.hex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }

    // ---- the worked example ----

    @Test
    void entryDigest_matchesTheWorkedExample() {
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, entry0())).isEqualTo(ENTRY_0);
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, entry1())).isEqualTo(ENTRY_1);
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, entry2())).isEqualTo(ENTRY_2);
    }

    @Test
    void fileDigest_matchesTheWorkedExample() {
        assertThat(Digests.fileDigest(file0())).isEqualTo(FILE_0);
        assertThat(Digests.fileDigest(file1())).isEqualTo(FILE_1);
    }

    @Test
    void textDigest_matchesTheWorkedExample() {
        assertThat(Digests.textDigest("subject", filled(0xa5, 12), filled(0x71, 11), filled(0x81, 16)))
                .isEqualTo(SUBJECT);
        assertThat(Digests.textDigest("body", filled(0xa6, 12), filled(0x72, 40), filled(0x82, 16)))
                .isEqualTo(BODY);
    }

    @Test
    void relatedDigest_matchesTheWorkedExample() {
        assertThat(Digests.relatedDigest(Arrays.asList(RELATED_ID))).isEqualTo(RELATED);
    }

    @Test
    void canonicalString_matchesTheWorkedExample() throws Exception {
        String canonical = canonical(capsa());
        assertThat(canonical).isEqualTo(CANONICAL);
        assertThat(canonical.getBytes(StandardCharsets.UTF_8)).hasSize(775);
        assertThat(sha256Hex(canonical)).isEqualTo("d0ef1ba6684309a4eb651f8d4dd1b8abaa2c385ca18d9936869056e52cd42467");
    }

    @Test
    void canonicalString_hasTheFifteenPartsInOrder() {
        String[] parts = canonical(capsa()).split("\\|", -1);
        assertThat(parts).hasSize(15);
        assertThat(parts[0]).isEqualTo(CAPSA_ID);
        assertThat(parts[1]).isEqualTo("3.0.0");
        assertThat(parts[2]).isEqualTo("1234");
        assertThat(parts[3]).isEqualTo("CAPSARA-PQ1");
        assertThat(parts[4]).isEqualTo(CREATOR);
        assertThat(parts[5]).isEqualTo(CREATOR_FINGERPRINT);
        assertThat(parts[6]).isEqualTo("mk:" + COMMITMENT);
        assertThat(parts[7]).startsWith("file:");
        assertThat(parts[9]).startsWith("subject:");
        assertThat(parts[10]).startsWith("body:");
        assertThat(parts[11]).startsWith("related:");
        assertThat(parts[12]).startsWith("key:");
    }

    // ---- entry digests ----

    @Test
    void entryDigest_dependsOnEveryMember() {
        Map<String, Object> base = entry2();
        String digest = Digests.entryDigest(CAPSA_ID, CREATOR, base);
        assertThat(Digests.entryDigest("capsa_BBBBBBBBBBBBBBBBBBBBBB", CREATOR, base)).isNotEqualTo(digest);
        assertThat(Digests.entryDigest(CAPSA_ID, "party_other", base)).isNotEqualTo(digest);
        String[][] changes = {
            {"party", "party_other"},
            {"fingerprint", "0".repeat(64)},
            {"salt", filled(0x54, 16)},
            {"kemCiphertext", filled(0x03, 1665)},
        };
        for (String[] change : changes) {
            Map<String, Object> entry = entry2();
            entry.put(change[0], change[1]);
            assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, entry)).as(change[0]).isNotEqualTo(digest);
        }
        Map<String, Object> permissions = entry2();
        permissions.put("permissions", new ArrayList<>(Arrays.asList("read")));
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, permissions)).isNotEqualTo(digest);
        Map<String, Object> actingFor = entry2();
        actingFor.put("actingFor", new ArrayList<>(Arrays.asList("party_other")));
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, actingFor)).isNotEqualTo(digest);
    }

    @Test
    void entryDigest_doesNotDependOnTheOrderOfPermissionsOrActingFor() {
        Map<String, Object> forward = entry2();
        forward.put("permissions", new ArrayList<>(Arrays.asList("read", "delegate")));
        forward.put("actingFor", new ArrayList<>(Arrays.asList("party_a", "party_b")));
        Map<String, Object> backward = entry2();
        backward.put("permissions", new ArrayList<>(Arrays.asList("delegate", "read")));
        backward.put("actingFor", new ArrayList<>(Arrays.asList("party_b", "party_a")));
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, forward))
                .isEqualTo(Digests.entryDigest(CAPSA_ID, CREATOR, backward));
    }

    @Test
    void entryDigest_givesTheSameDigestForAnAbsentAndAnEmptyActingFor() {
        Map<String, Object> absent = entry0();
        Map<String, Object> empty = entry0();
        empty.put("actingFor", new ArrayList<>());
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, empty))
                .isEqualTo(Digests.entryDigest(CAPSA_ID, CREATOR, absent)).isEqualTo(ENTRY_0);
    }

    @Test
    void entryDigest_doesNotReadTheMembersItDoesNotCommitTo() {
        Map<String, Object> entry = entry0();
        entry.put("iv", "anything");
        entry.put("encryptedKey", "anything");
        assertThat(Digests.entryDigest(CAPSA_ID, CREATOR, entry)).isEqualTo(ENTRY_0);
    }

    @Test
    void entryDigest_refusesAMissingOrMalformedMember() {
        for (String member : new String[] {"party", "fingerprint", "salt", "kemCiphertext", "permissions"}) {
            Map<String, Object> entry = entry0();
            entry.remove(member);
            assertThatThrownBy(() -> Digests.entryDigest(CAPSA_ID, CREATOR, entry))
                    .as(member).isInstanceOf(Digests.CanonicalException.class);
        }
        Map<String, Object> upperFingerprint = entry0();
        upperFingerprint.put("fingerprint", CREATOR_FINGERPRINT.toUpperCase());
        assertThatThrownBy(() -> Digests.entryDigest(CAPSA_ID, CREATOR, upperFingerprint))
                .isInstanceOf(Digests.CanonicalException.class);
        Map<String, Object> shortSalt = entry0();
        shortSalt.put("salt", filled(0x51, 15));
        assertThatThrownBy(() -> Digests.entryDigest(CAPSA_ID, CREATOR, shortSalt))
                .isInstanceOf(Digests.CanonicalException.class);
        Map<String, Object> shortKem = entry0();
        shortKem.put("kemCiphertext", filled(0x01, 1664));
        assertThatThrownBy(() -> Digests.entryDigest(CAPSA_ID, CREATOR, shortKem))
                .isInstanceOf(Digests.CanonicalException.class);
        Map<String, Object> notAList = entry0();
        notAList.put("permissions", "read");
        assertThatThrownBy(() -> Digests.entryDigest(CAPSA_ID, CREATOR, notAList))
                .isInstanceOf(Digests.CanonicalException.class);
        Map<String, Object> notStrings = entry0();
        notStrings.put("permissions", new ArrayList<>(Arrays.asList(7)));
        assertThatThrownBy(() -> Digests.entryDigest(CAPSA_ID, CREATOR, notStrings))
                .isInstanceOf(Digests.CanonicalException.class);
        Map<String, Object> loneSurrogate = entry0();
        loneSurrogate.put("party", "party_\ud800");
        assertThatThrownBy(() -> Digests.entryDigest(CAPSA_ID, CREATOR, loneSurrogate))
                .isInstanceOf(Digests.CanonicalException.class);
    }

    // ---- file digests ----

    @Test
    void fileDigest_dependsOnEveryMemberTheCreatorDecides() {
        String digest = Digests.fileDigest(file0());
        String[][] changes = {
            {"fileId", "file_CCCCCCCCCCCCCCCC.enc"},
            {"hash", "0".repeat(64)},
            {"iv", filled(0xf3, 12)},
            {"filenameIV", filled(0xe3, 12)},
            {"encryptedFilename", filled(0xc3, 20)},
            {"filenameAuthTag", filled(0xd3, 16)},
            {"authTag", filled(0xb3, 16)},
            {"mimetype", "application/zip"},
            {"compressionAlgorithm", "gzip2"},
        };
        for (String[] change : changes) {
            Map<String, Object> file = file0();
            file.put(change[0], change[1]);
            assertThat(Digests.fileDigest(file)).as(change[0]).isNotEqualTo(digest);
        }
        Map<String, Object> size = file0();
        size.put("size", number("1001"));
        assertThat(Digests.fileDigest(size)).isNotEqualTo(digest);
        Map<String, Object> originalSize = file0();
        originalSize.put("originalSize", number("4097"));
        assertThat(Digests.fileDigest(originalSize)).isNotEqualTo(digest);
        Map<String, Object> uncompressed = file0();
        uncompressed.put("compressed", Boolean.FALSE);
        assertThat(Digests.fileDigest(uncompressed)).isNotEqualTo(digest);
        Map<String, Object> transform = file0();
        transform.put("transform", "scale");
        assertThat(Digests.fileDigest(transform)).isNotEqualTo(digest);
    }

    @Test
    void fileDigest_givesTheSameDigestForAnAbsentMemberAndItsDefault() {
        String absent = Digests.fileDigest(file1());
        assertThat(absent).isEqualTo(FILE_1);

        Map<String, Object> compressedFalse = file1();
        compressedFalse.put("compressed", Boolean.FALSE);
        assertThat(Digests.fileDigest(compressedFalse)).isEqualTo(absent);

        Map<String, Object> emptyAlgorithm = file1();
        emptyAlgorithm.put("compressionAlgorithm", "");
        assertThat(Digests.fileDigest(emptyAlgorithm)).isEqualTo(absent);

        Map<String, Object> zeroOriginalSize = file1();
        zeroOriginalSize.put("originalSize", number("0"));
        assertThat(Digests.fileDigest(zeroOriginalSize)).isEqualTo(absent);

        Map<String, Object> emptyTransform = file1();
        emptyTransform.put("transform", "");
        assertThat(Digests.fileDigest(emptyTransform)).isEqualTo(absent);
    }

    @Test
    void fileDigest_readsASizeByItsValueHoweverItIsWritten() {
        String digest = Digests.fileDigest(file0());
        for (String token : new String[] {"1000.0", "1e3", "10e2"}) {
            Map<String, Object> file = file0();
            file.put("size", number(token));
            assertThat(Digests.fileDigest(file)).as(token).isEqualTo(digest);
        }
    }

    @Test
    void fileDigest_refusesAFileThatCannotBeBuilt() {
        assertThatThrownBy(() -> Digests.fileDigest("text")).isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.fileDigest(null)).isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.fileDigest(new ArrayList<>())).isInstanceOf(Digests.CanonicalException.class);
        for (String member : new String[] {"fileId", "hash", "iv", "filenameIV", "encryptedFilename",
            "filenameAuthTag", "authTag", "size", "mimetype"}) {
            Map<String, Object> file = file0();
            file.remove(member);
            assertThatThrownBy(() -> Digests.fileDigest(file)).as(member)
                    .isInstanceOf(Digests.CanonicalException.class);
        }
        Object[][] bad = {
            {"hash", "ABCDEF" + "0".repeat(58)}, {"size", number("1000.5")}, {"size", number("-1")},
            {"size", number("9007199254740992")}, {"size", "1000"}, {"compressed", "true"},
            {"originalSize", number("1.5")}, {"originalSize", "4096"}, {"iv", filled(0xf1, 11)},
            {"encryptedFilename", ""}, {"filenameAuthTag", filled(0xd1, 15)}, {"mimetype", 7},
            {"compressionAlgorithm", 7}, {"transform", 7},
        };
        for (Object[] change : bad) {
            Map<String, Object> file = file0();
            file.put((String) change[0], change[1]);
            assertThatThrownBy(() -> Digests.fileDigest(file)).as((String) change[0])
                    .isInstanceOf(Digests.CanonicalException.class);
        }
    }

    // ---- text and related digests ----

    @Test
    void textDigest_dependsOnTheFieldNameTheIvAndTheCiphertextAndTag() {
        String digest = Digests.textDigest("subject", filled(0xa5, 12), filled(0x71, 11), filled(0x81, 16));
        assertThat(Digests.textDigest("body", filled(0xa5, 12), filled(0x71, 11), filled(0x81, 16)))
                .isNotEqualTo(digest);
        assertThat(Digests.textDigest("subject", filled(0xa6, 12), filled(0x71, 11), filled(0x81, 16)))
                .isNotEqualTo(digest);
        assertThat(Digests.textDigest("subject", filled(0xa5, 12), filled(0x72, 11), filled(0x81, 16)))
                .isNotEqualTo(digest);
        assertThat(Digests.textDigest("subject", filled(0xa5, 12), filled(0x71, 11), filled(0x82, 16)))
                .isNotEqualTo(digest);
    }

    @Test
    void textDigest_refusesAValueThatIsMissingOrOfTheWrongSize() {
        assertThatThrownBy(() -> Digests.textDigest("subject", filled(0xa5, 11), filled(0x71, 11), filled(0x81, 16)))
                .isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.textDigest("subject", filled(0xa5, 12), filled(0x71, 11), filled(0x81, 15)))
                .isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.textDigest("subject", filled(0xa5, 12), "", filled(0x81, 16)))
                .isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.textDigest("subject", null, filled(0x71, 11), filled(0x81, 16)))
                .isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.textDigest("subject", filled(0xa5, 12), filled(0x71, 11), 7))
                .isInstanceOf(Digests.CanonicalException.class);
    }

    @Test
    void relatedDigest_keepsTheOrderOfTheItems() {
        String first = Digests.relatedDigest(Arrays.asList("capsa_AAAAAAAAAAAAAAAAAAAAAA", RELATED_ID));
        String second = Digests.relatedDigest(Arrays.asList(RELATED_ID, "capsa_AAAAAAAAAAAAAAAAAAAAAA"));
        assertThat(first).isNotEqualTo(second);
        assertThat(first).matches("[a-f0-9]{64}");
    }

    @Test
    void relatedDigest_refusesAnItemThatIsNotAString() {
        assertThatThrownBy(() -> Digests.relatedDigest(Arrays.asList(7)))
                .isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.relatedDigest(Arrays.asList("capsa_\ud800")))
                .isInstanceOf(Digests.CanonicalException.class);
    }

    // ---- the canonical string ----

    @Test
    void canonicalString_ignoresTheTotalSizeMemberAndSumsTheFileSizes() {
        Map<String, Object> capsa = capsa();
        capsa.put("totalSize", number("99999"));
        assertThat(canonical(capsa)).isEqualTo(CANONICAL);
        Map<String, Object> bigger = capsa();
        file(bigger, 1).put("size", number("235"));
        assertThat(canonical(bigger)).contains("|1235|").isNotEqualTo(CANONICAL);
    }

    private static Map<String, Object> file(Map<String, Object> capsa, int index) {
        return obj(arr(capsa.get("files")).get(index));
    }

    @Test
    void canonicalString_givesTheSameStringForAbsentAndDefaultMembers() {
        Map<String, Object> defaults = capsa();
        obj(defaults.get("metadata")).put("relatedPackages", new ArrayList<>());
        Map<String, Object> noRelated = capsa();
        obj(noRelated.get("metadata")).remove("relatedPackages");
        Map<String, Object> noMetadata = capsa();
        noMetadata.remove("metadata");
        assertThat(canonical(defaults)).isEqualTo(canonical(noRelated)).isEqualTo(canonical(noMetadata));
        assertThat(canonical(noMetadata)).doesNotContain("related:");

        Map<String, Object> emptyText = capsa();
        for (String member : new String[] {"encryptedSubject", "subjectIV", "subjectAuthTag"}) {
            emptyText.put(member, "");
        }
        Map<String, Object> missingText = capsa();
        for (String member : new String[] {"encryptedSubject", "subjectIV", "subjectAuthTag"}) {
            missingText.remove(member);
        }
        assertThat(canonical(emptyText)).isEqualTo(canonical(missingText)).doesNotContain("subject:");
    }

    @Test
    void canonicalString_leavesOutFilePartsForACapsaWithoutFiles() {
        Map<String, Object> capsa = capsa();
        capsa.remove("files");
        String canonical = canonical(capsa);
        assertThat(canonical).doesNotContain("file:").contains("|0|CAPSARA-PQ1|");
        Map<String, Object> empty = capsa();
        empty.put("files", new ArrayList<>());
        assertThat(canonical(empty)).isEqualTo(canonical);
    }

    @Test
    void canonicalString_putsTheStructuredPartBeforeTheSubjectAndTheBody() {
        Map<String, Object> capsa = capsa();
        capsa.put("encryptedStructured", filled(0x73, 30));
        capsa.put("structuredIV", filled(0xa7, 12));
        capsa.put("structuredAuthTag", filled(0x83, 16));
        String structured = Digests.textDigest("structured", filled(0xa7, 12), filled(0x73, 30), filled(0x83, 16));
        String canonical = canonical(capsa);
        assertThat(canonical).contains("|file:" + FILE_1 + "|structured:" + structured + "|subject:" + SUBJECT
                + "|body:" + BODY + "|related:");
    }

    @Test
    void canonicalString_cannotBeBuiltWhenATextFieldIsHalfPresent() {
        Map<String, Object> noIv = capsa();
        noIv.remove("subjectIV");
        assertCannotBuild(noIv);
        Map<String, Object> emptyIv = capsa();
        emptyIv.put("bodyIV", "");
        assertCannotBuild(emptyIv);
        Map<String, Object> noTag = capsa();
        noTag.remove("subjectAuthTag");
        assertCannotBuild(noTag);
        Map<String, Object> noCiphertext = capsa();
        noCiphertext.remove("encryptedSubject");
        assertCannotBuild(noCiphertext);
        Map<String, Object> ivOnly = capsa();
        ivOnly.put("structuredIV", filled(0xa7, 12));
        assertCannotBuild(ivOnly);
        Map<String, Object> tagOnly = capsa();
        tagOnly.put("structuredAuthTag", filled(0x83, 16));
        assertCannotBuild(tagOnly);
    }

    @Test
    void canonicalString_cannotBeBuiltWhenAPartIsMissingOrMalformed() {
        Map<String, Object> badCommitment = capsa();
        badCommitment.put("keyCommitment", COMMITMENT.toUpperCase());
        assertCannotBuild(badCommitment);
        Map<String, Object> noCommitment = capsa();
        noCommitment.remove("keyCommitment");
        assertCannotBuild(noCommitment);
        Map<String, Object> filesNotList = capsa();
        filesNotList.put("files", "text");
        assertCannotBuild(filesNotList);
        Map<String, Object> metadataNotObject = capsa();
        metadataNotObject.put("metadata", "text");
        assertCannotBuild(metadataNotObject);
        Map<String, Object> relatedNotList = capsa();
        obj(relatedNotList.get("metadata")).put("relatedPackages", "capsa_x");
        assertCannotBuild(relatedNotList);
        Map<String, Object> textNotString = capsa();
        textNotString.put("encryptedBody", 7);
        assertCannotBuild(textNotString);
        Map<String, Object> fileBroken = capsa();
        file(fileBroken, 0).remove("hash");
        assertCannotBuild(fileBroken);
    }

    @Test
    void canonicalString_refusesAMalformedIdentityOrEntryDigest() {
        Map<String, Object> capsa = capsa();
        assertThatThrownBy(() -> Digests.canonicalString(capsa, "capsa_short", CREATOR, CREATOR_FINGERPRINT,
                entryDigests())).isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.canonicalString(capsa, CAPSA_ID, "bad party", CREATOR_FINGERPRINT,
                entryDigests())).isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.canonicalString(capsa, CAPSA_ID, CREATOR, "ABC", entryDigests()))
                .isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.canonicalString(capsa, CAPSA_ID, CREATOR, CREATOR_FINGERPRINT,
                new ArrayList<>())).isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.canonicalString(capsa, CAPSA_ID, CREATOR, CREATOR_FINGERPRINT,
                Arrays.asList(ENTRY_0, "nothex"))).isInstanceOf(Digests.CanonicalException.class);
        assertThatThrownBy(() -> Digests.canonicalString(capsa, CAPSA_ID, CREATOR, CREATOR_FINGERPRINT,
                Arrays.asList(ENTRY_0.toUpperCase()))).isInstanceOf(Digests.CanonicalException.class);
    }

    @Test
    void canonicalString_cannotBeBuiltWhenTheFileSizesPassTheLimit() {
        Map<String, Object> capsa = capsa();
        file(capsa, 0).put("size", number("9007199254740991"));
        file(capsa, 1).put("size", number("1"));
        assertCannotBuild(capsa);
        file(capsa, 0).put("size", number("9007199254740990"));
        assertThat(canonical(capsa)).contains("|9007199254740991|");
    }

    private static void assertCannotBuild(Map<String, Object> capsa) {
        assertThatThrownBy(() -> canonical(capsa)).isInstanceOf(Digests.CanonicalException.class);
    }

    // ---- duplicate IVs ----

    @Test
    void hasDuplicateIv_isFalseWhenEveryIvIsDifferent() {
        Map<String, Object> capsa = capsa();
        capsa.put("keychain", keychainOf(filled(0x61, 12), filled(0x62, 12)));
        assertThat(Digests.hasDuplicateIv(capsa)).isFalse();
    }

    @Test
    void hasDuplicateIv_findsTwoEqualIvsAnywhereInTheCapsa() {
        String same = filled(0x61, 12);
        Map<String, Object> fileAndName = capsa();
        file(fileAndName, 0).put("filenameIV", file(fileAndName, 0).get("iv"));
        assertThat(Digests.hasDuplicateIv(fileAndName)).isTrue();

        Map<String, Object> twoFiles = capsa();
        file(twoFiles, 1).put("iv", file(twoFiles, 0).get("iv"));
        assertThat(Digests.hasDuplicateIv(twoFiles)).isTrue();

        Map<String, Object> subjectAndBody = capsa();
        subjectAndBody.put("bodyIV", subjectAndBody.get("subjectIV"));
        assertThat(Digests.hasDuplicateIv(subjectAndBody)).isTrue();

        Map<String, Object> structuredAndBody = capsa();
        structuredAndBody.put("structuredIV", structuredAndBody.get("bodyIV"));
        assertThat(Digests.hasDuplicateIv(structuredAndBody)).isTrue();

        Map<String, Object> entryAndFile = capsa();
        entryAndFile.put("keychain", keychainOf(same, filled(0x62, 12)));
        file(entryAndFile, 0).put("iv", same);
        assertThat(Digests.hasDuplicateIv(entryAndFile)).isTrue();

        Map<String, Object> twoEntries = capsa();
        twoEntries.put("keychain", keychainOf(same, same));
        assertThat(Digests.hasDuplicateIv(twoEntries)).isTrue();

        Map<String, Object> entryAndText = capsa();
        entryAndText.put("keychain", keychainOf(filled(0x62, 12), (String) entryAndText.get("subjectIV")));
        assertThat(Digests.hasDuplicateIv(entryAndText)).isTrue();
    }

    @Test
    void hasDuplicateIv_doesNotCountEmptyOrMissingIvs() {
        Map<String, Object> capsa = capsa();
        capsa.put("subjectIV", "");
        capsa.put("bodyIV", "");
        capsa.remove("structuredIV");
        capsa.put("keychain", keychainOf("", ""));
        assertThat(Digests.hasDuplicateIv(capsa)).isFalse();
    }

    @Test
    void hasDuplicateIv_acceptsACapsaWithoutFilesOrKeychain() {
        Map<String, Object> capsa = capsa();
        capsa.remove("files");
        assertThat(Digests.hasDuplicateIv(capsa)).isFalse();
        Map<String, Object> keysNotList = capsa();
        keysNotList.put("keychain", new LinkedHashMap<>());
        assertThat(Digests.hasDuplicateIv(keysNotList)).isFalse();
    }

    private static Map<String, Object> keychainOf(String... ivs) {
        List<Object> keys = new ArrayList<>();
        for (String iv : ivs) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("iv", iv);
            keys.add(entry);
        }
        Map<String, Object> keychain = new LinkedHashMap<>();
        keychain.put("keys", keys);
        return keychain;
    }
}
