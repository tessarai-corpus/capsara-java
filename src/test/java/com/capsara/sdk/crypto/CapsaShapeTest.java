package com.capsara.sdk.crypto;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.CapsaShape;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Tests of the form checks of a capsa: version and suite, signature set, keychain and shape. */
class CapsaShapeTest {

    private static final String BASE_JSON = baseJson();

    private static String baseJson() {
        String creatorId = TestHelpers.generatePartyId();
        String recipientId = TestHelpers.generatePartyId();
        GeneratedKeyBundle creator = KeyGenerator.generateKeyBundle();
        GeneratedKeyBundle recipient = KeyGenerator.generateKeyBundle();
        CapsaBuilder builder = BuilderVectorHooks.newBuilder(creatorId, creator.getPrivateKeyBundle(), null);
        builder.addRecipient(recipientId);
        builder.withExpiration(OffsetDateTime.now().plusDays(7));
        builder.withSubject("Subject");
        builder.withBody("Body");
        builder.withStructured("claim", "C-100");
        builder.addFile("first file content".getBytes(), "first.txt", "text/plain");
        builder.addFile(new byte[] {1, 2, 3, 4}, "second.bin", "application/octet-stream");
        CapsaMetadata builderMetadata = builder.getMetadata();
        builderMetadata.setRelatedPackages(new String[] {TestHelpers.generateCapsaId()});
        builder.withMetadata(builderMetadata);
        BuiltCapsa built = BuilderVectorHooks.build(builder, new PartyKey[] {
            TestHelpers.createMockPartyKey(creatorId, creator),
            TestHelpers.createMockPartyKey(recipientId, recipient),
        });
        return StrictJson.toJsonNode(TestHelpers.localTree(built, creatorId, creator)).toString();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> arr(Object value) {
        return (List<Object>) value;
    }

    private static Map<String, Object> capsa() {
        return obj(StrictJson.parse(BASE_JSON).value());
    }

    private static Map<String, Object> keychain(Map<String, Object> capsa) {
        return obj(capsa.get("keychain"));
    }

    private static Map<String, Object> entry(Map<String, Object> capsa, int index) {
        return obj(arr(keychain(capsa).get("keys")).get(index));
    }

    private static Map<String, Object> file(Map<String, Object> capsa, int index) {
        return obj(arr(capsa.get("files")).get(index));
    }

    private static Object number(String token) {
        return StrictJson.parse(token).value();
    }

    private static void assertSuite(ThrowingCallable call, String code) {
        assertThatThrownBy(call).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getCode()).isEqualTo(code));
    }

    private static void assertSuite(ThrowingCallable call, String code, String message) {
        assertThatThrownBy(call).isInstanceOfSatisfying(SuiteException.class, error -> {
            assertThat(error.getCode()).isEqualTo(code);
            assertThat(error.getMessage()).isEqualTo(message);
        });
    }

    private static void assertShapeFault(Map<String, Object> capsa) {
        assertSuite(() -> CapsaShape.checkCapsaShape(capsa, true, "id"), Suite.VALIDATION_ERROR);
    }

    private static Map<String, Object> versioned(Object version, Object suite) {
        Map<String, Object> capsa = new LinkedHashMap<>();
        if (version != null) {
            capsa.put("version", version);
        }
        if (suite != null) {
            capsa.put("suite", suite);
        }
        return capsa;
    }

    /** Remove everything that makes a file compressed, so a test can add exactly one compression member. */
    private static void plain(Map<String, Object> file) {
        file.remove("compressed");
        file.remove("compressionAlgorithm");
        file.remove("originalSize");
    }

    // ---- version and suite ----

    @Test
    void kindOf_isCurrentForVersionThreeOfThisSuite() {
        assertThat(CapsaShape.kindOf(versioned("3.0.0", "CAPSARA-PQ1"))).isEqualTo(CapsaShape.Kind.CURRENT);
        assertThat(CapsaShape.kindOf(capsa())).isEqualTo(CapsaShape.Kind.CURRENT);
    }

    @Test
    void kindOf_treatsALegacySignatureMemberAsTheOldShapeWhateverTheValue() {
        for (Object value : new Object[] {new LinkedHashMap<>(), StrictJson.NULL, "x", 7}) {
            Map<String, Object> capsa = versioned("3.0.0", "CAPSARA-PQ1");
            capsa.put("signature", value);
            assertThat(CapsaShape.kindOf(capsa)).isEqualTo(CapsaShape.Kind.OLD);
        }
    }

    @Test
    void kindOf_checksTheLegacySignatureBeforeEveryLaterCheck() {
        Map<String, Object> notStrings = versioned(3, "CAPSARA-PQ1");
        notStrings.put("signature", new LinkedHashMap<>());
        assertThat(CapsaShape.kindOf(notStrings)).isEqualTo(CapsaShape.Kind.OLD);
        Map<String, Object> unsupported = versioned("4.0.0", "OTHER");
        unsupported.put("signature", new LinkedHashMap<>());
        assertThat(CapsaShape.kindOf(unsupported)).isEqualTo(CapsaShape.Kind.OLD);
    }

    @Test
    void kindOf_treatsAMissingVersionAsTheOldShape() {
        assertThat(CapsaShape.kindOf(versioned(null, "CAPSARA-PQ1"))).isEqualTo(CapsaShape.Kind.OLD);
        assertThat(CapsaShape.kindOf(new LinkedHashMap<>())).isEqualTo(CapsaShape.Kind.OLD);
    }

    @Test
    void kindOf_isMalformedForAVersionThatIsNotAString() {
        for (Object version : new Object[] {3, StrictJson.NULL, new ArrayList<>(), Boolean.TRUE,
            new LinkedHashMap<>()}) {
            assertThat(CapsaShape.kindOf(versioned(version, "CAPSARA-PQ1"))).isEqualTo(CapsaShape.Kind.MALFORMED);
        }
    }

    @Test
    void kindOf_treatsAnEarlierMajorVersionAsTheOldShape() {
        for (String version : new String[] {"2.0.1", "1.0.0", "0.9.0", "2.99999.99999", "2.0.1-beta",
            "2.0.0+build.5"}) {
            assertThat(CapsaShape.kindOf(versioned(version, "CAPSARA-PQ1"))).as(version)
                    .isEqualTo(CapsaShape.Kind.OLD);
        }
    }

    @Test
    void kindOf_treatsAnEarlierVersionAsOldEvenWithoutOrWithAnotherSuite() {
        assertThat(CapsaShape.kindOf(versioned("2.0.1", null))).isEqualTo(CapsaShape.Kind.OLD);
        assertThat(CapsaShape.kindOf(versioned("2.0.1", "OTHER"))).isEqualTo(CapsaShape.Kind.OLD);
        assertThat(CapsaShape.kindOf(versioned("2.0.1", 7))).isEqualTo(CapsaShape.Kind.OLD);
    }

    @Test
    void kindOf_isUnsupportedForAnyOtherVersion() {
        for (String version : new String[] {"3.1.0", "4.0.0", "banana", "3.0.1", "3.0", "", "3.0.0 ", "03.0.0",
            "100000.0.0", "2.0.0-", "3.0.0-beta", "v3.0.0"}) {
            assertThat(CapsaShape.kindOf(versioned(version, "CAPSARA-PQ1"))).as(version)
                    .isEqualTo(CapsaShape.Kind.UNSUPPORTED);
        }
    }

    @Test
    void kindOf_looksAtTheVersionBeforeTheSuite() {
        assertThat(CapsaShape.kindOf(versioned("3.1.0", null))).isEqualTo(CapsaShape.Kind.UNSUPPORTED);
        assertThat(CapsaShape.kindOf(versioned("banana", 7))).isEqualTo(CapsaShape.Kind.UNSUPPORTED);
    }

    @Test
    void kindOf_treatsVersionThreeWithoutASuiteAsTheOldShape() {
        assertThat(CapsaShape.kindOf(versioned("3.0.0", null))).isEqualTo(CapsaShape.Kind.OLD);
    }

    @Test
    void kindOf_isMalformedForASuiteThatIsNotAString() {
        for (Object suite : new Object[] {1, StrictJson.NULL, new ArrayList<>(), Boolean.FALSE}) {
            assertThat(CapsaShape.kindOf(versioned("3.0.0", suite))).isEqualTo(CapsaShape.Kind.MALFORMED);
        }
    }

    @Test
    void kindOf_isUnsupportedForAnotherSuite() {
        for (String suite : new String[] {"CAPSARA-PQ2", "capsara-pq1", "RSA-4096", ""}) {
            assertThat(CapsaShape.kindOf(versioned("3.0.0", suite))).as(suite)
                    .isEqualTo(CapsaShape.Kind.UNSUPPORTED);
        }
    }

    // ---- signature set ----

    @Test
    void checkSignatureSet_acceptsTheTwoSignaturesOfABuiltCapsa() {
        CapsaShape.Signatures signatures = CapsaShape.checkSignatureSet(capsa().get("signatures"));
        assertThat(signatures.getMlDsa()).hasSize(Suite.ML_DSA_SIGNATURE);
        assertThat(signatures.getEcdsa()).hasSize(Suite.ECDSA_SIGNATURE);
    }

    @Test
    void checkSignatureSet_refusesAValueThatIsNotAnArrayOfTwo() {
        for (Object value : new Object[] {null, StrictJson.NULL, "text", 7, new LinkedHashMap<>(),
            new ArrayList<>()}) {
            assertSuite(() -> CapsaShape.checkSignatureSet(value), Suite.INVALID_SIGNATURE_SET);
        }
        List<Object> signatures = arr(capsa().get("signatures"));
        assertSuite(() -> CapsaShape.checkSignatureSet(signatures.subList(0, 1)), Suite.INVALID_SIGNATURE_SET);
        List<Object> three = new ArrayList<>(signatures);
        three.add(signatures.get(0));
        assertSuite(() -> CapsaShape.checkSignatureSet(three), Suite.INVALID_SIGNATURE_SET);
    }

    @Test
    void checkSignatureSet_refusesAnElementThatIsNotExactlyAStringAlgorithmAndAStringSignature() {
        for (int index = 0; index < 2; index++) {
            List<Object> notObject = arr(capsa().get("signatures"));
            notObject.set(index, "text");
            assertSuite(() -> CapsaShape.checkSignatureSet(notObject), Suite.INVALID_SIGNATURE_SET);

            List<Object> extra = arr(capsa().get("signatures"));
            obj(extra.get(index)).put("extra", "x");
            assertSuite(() -> CapsaShape.checkSignatureSet(extra), Suite.INVALID_SIGNATURE_SET);

            List<Object> missing = arr(capsa().get("signatures"));
            obj(missing.get(index)).remove("signature");
            assertSuite(() -> CapsaShape.checkSignatureSet(missing), Suite.INVALID_SIGNATURE_SET);

            List<Object> numberSignature = arr(capsa().get("signatures"));
            obj(numberSignature.get(index)).put("signature", number("7"));
            assertSuite(() -> CapsaShape.checkSignatureSet(numberSignature), Suite.INVALID_SIGNATURE_SET);

            List<Object> nullAlgorithm = arr(capsa().get("signatures"));
            obj(nullAlgorithm.get(index)).put("algorithm", StrictJson.NULL);
            assertSuite(() -> CapsaShape.checkSignatureSet(nullAlgorithm), Suite.INVALID_SIGNATURE_SET);
        }
    }

    @Test
    void checkSignatureSet_refusesTheWrongAlgorithmOrTheWrongOrder() {
        List<Object> swapped = arr(capsa().get("signatures"));
        Object first = swapped.get(0);
        swapped.set(0, swapped.get(1));
        swapped.set(1, first);
        assertSuite(() -> CapsaShape.checkSignatureSet(swapped), Suite.INVALID_SIGNATURE_SET);

        for (String algorithm : new String[] {"ml-dsa-87", "RS256", "", "ML-DSA-87 "}) {
            List<Object> renamed = arr(capsa().get("signatures"));
            obj(renamed.get(0)).put("algorithm", algorithm);
            assertSuite(() -> CapsaShape.checkSignatureSet(renamed), Suite.INVALID_SIGNATURE_SET);
        }

        List<Object> twice = arr(capsa().get("signatures"));
        obj(twice.get(0)).put("algorithm", "ECDSA-P384-SHA384");
        assertSuite(() -> CapsaShape.checkSignatureSet(twice), Suite.INVALID_SIGNATURE_SET);
    }

    @Test
    void checkSignatureSet_checksTheWholeSetBeforeAnyEncoding() {
        List<Object> signatures = arr(capsa().get("signatures"));
        obj(signatures.get(0)).put("signature", "not base64url!");
        obj(signatures.get(1)).put("algorithm", "wrong");
        assertSuite(() -> CapsaShape.checkSignatureSet(signatures), Suite.INVALID_SIGNATURE_SET);
    }

    @Test
    void checkSignatureSet_refusesASignatureThatIsNotCanonicalOfItsExactLength() {
        String mlDsa = (String) obj(arr(capsa().get("signatures")).get(0)).get("signature");
        String ecdsa = (String) obj(arr(capsa().get("signatures")).get(1)).get("signature");
        String[] badMlDsa = {mlDsa.substring(0, mlDsa.length() - 4), mlDsa + "AAAA", mlDsa + "=", "", " " + mlDsa,
            mlDsa.substring(0, 10) + "+" + mlDsa.substring(11), mlDsa.substring(0, 5) + "\n" + mlDsa.substring(6)};
        for (String bad : badMlDsa) {
            List<Object> signatures = arr(capsa().get("signatures"));
            obj(signatures.get(0)).put("signature", bad);
            assertSuite(() -> CapsaShape.checkSignatureSet(signatures), Suite.INVALID_SIGNATURE_ENCODING);
        }
        String[] badEcdsa = {ecdsa.substring(0, ecdsa.length() - 4), ecdsa + "AAAA", ecdsa + "=", "",
            ecdsa.substring(0, 10) + "/" + ecdsa.substring(11)};
        for (String bad : badEcdsa) {
            List<Object> signatures = arr(capsa().get("signatures"));
            obj(signatures.get(1)).put("signature", bad);
            assertSuite(() -> CapsaShape.checkSignatureSet(signatures), Suite.INVALID_SIGNATURE_ENCODING);
        }
    }

    @Test
    void checkSignatureSet_readsAnEcdsaSignatureOf96BytesAsRawNotDer() {
        // A DER signature is about 102 to 104 bytes; at 70 bytes it is refused, as is any other length
        List<Object> signatures = arr(capsa().get("signatures"));
        obj(signatures.get(1)).put("signature", Bytes.b64u(new byte[70]));
        assertSuite(() -> CapsaShape.checkSignatureSet(signatures), Suite.INVALID_SIGNATURE_ENCODING);
    }

    @Test
    void checkSignatureSet_namesTheFirstBadEncodingInTheDetail() {
        List<Object> both = arr(capsa().get("signatures"));
        obj(both.get(0)).put("signature", "AAAA");
        obj(both.get(1)).put("signature", "AAAA");
        assertThatThrownBy(() -> CapsaShape.checkSignatureSet(both)).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getDetail()).isEqualTo("ML-DSA-87"));
        List<Object> onlyEcdsa = arr(capsa().get("signatures"));
        obj(onlyEcdsa.get(1)).put("signature", "AAAA");
        assertThatThrownBy(() -> CapsaShape.checkSignatureSet(onlyEcdsa)).isInstanceOfSatisfying(
                SuiteException.class, error -> assertThat(error.getDetail()).isEqualTo("ECDSA-P384-SHA384"));
    }

    // ---- keychain ----

    @Test
    void checkKeychain_decodesEveryEntryInOrder() {
        List<CapsaShape.DecodedEntry> entries = CapsaShape.checkKeychain(capsa().get("keychain"), true);
        assertThat(entries).hasSize(2);
        for (CapsaShape.DecodedEntry decoded : entries) {
            assertThat(decoded.getIv()).hasSize(Suite.IV);
            assertThat(decoded.getEncryptedKey()).hasSize(Suite.ENCRYPTED_KEY);
            assertThat(decoded.getKemCiphertext()).hasSize(Suite.KEM_CIPHERTEXT);
            assertThat(decoded.hasKey()).isTrue();
        }
    }

    @Test
    void checkKeychain_decodesAnEntryWithNoKeyAsNull() {
        Map<String, Object> capsa = capsa();
        entry(capsa, 1).put("encryptedKey", "");
        entry(capsa, 1).put("kemCiphertext", "");
        List<CapsaShape.DecodedEntry> entries = CapsaShape.checkKeychain(capsa.get("keychain"), true);
        assertThat(entries.get(1).hasKey()).isFalse();
        assertThat(entries.get(1).getEncryptedKey()).isNull();
        assertThat(entries.get(1).getKemCiphertext()).isNull();
        assertThat(entries.get(1).getIv()).hasSize(Suite.IV);
    }

    @Test
    void checkKeychain_refusesAKeychainThatIsNotAnObjectWithAKeysArray() {
        for (Object value : new Object[] {null, StrictJson.NULL, "text", new ArrayList<>()}) {
            assertSuite(() -> CapsaShape.checkKeychain(value, false), Suite.VALIDATION_ERROR);
        }
        Map<String, Object> keychain = keychain(capsa());
        keychain.put("keys", "text");
        assertSuite(() -> CapsaShape.checkKeychain(keychain, false), Suite.VALIDATION_ERROR);
        keychain.remove("keys");
        assertSuite(() -> CapsaShape.checkKeychain(keychain, false), Suite.VALIDATION_ERROR);
    }

    @Test
    void checkKeychain_refusesAnEmptyKeychainOnlyWhenAnEntryIsRequired() {
        Map<String, Object> keychain = keychain(capsa());
        keychain.put("keys", new ArrayList<>());
        assertSuite(() -> CapsaShape.checkKeychain(keychain, true), Suite.VALIDATION_ERROR);
        assertThat(CapsaShape.checkKeychain(keychain, false)).isEmpty();
    }

    @Test
    void checkKeychain_refusesMoreThanOneHundredEntries() {
        Map<String, Object> capsa = capsa();
        List<Object> keys = arr(keychain(capsa).get("keys"));
        List<Object> many = new ArrayList<>();
        for (int i = 0; i < 101; i++) {
            Map<String, Object> copy = new LinkedHashMap<>(obj(keys.get(0)));
            copy.put("party", "party_" + i);
            many.add(copy);
        }
        keychain(capsa).put("keys", many);
        assertSuite(() -> CapsaShape.checkKeychain(keychain(capsa), true), Suite.VALIDATION_ERROR);
        assertThat(CapsaShape.checkKeychain(trimmed(capsa, 100), true)).hasSize(100);
    }

    private static Map<String, Object> trimmed(Map<String, Object> capsa, int count) {
        Map<String, Object> copy = new LinkedHashMap<>(keychain(capsa));
        copy.put("keys", new ArrayList<>(arr(keychain(capsa).get("keys")).subList(0, count)));
        return copy;
    }

    @Test
    void checkKeychain_refusesAnEntryThatIsNotAnObject() {
        Map<String, Object> keychain = keychain(capsa());
        arr(keychain.get("keys")).set(0, "text");
        assertSuite(() -> CapsaShape.checkKeychain(keychain, true), Suite.VALIDATION_ERROR);
    }

    @Test
    void checkKeychain_refusesAMalformedPartyOrFingerprint() {
        String[] parties = {"", "has space", "a".repeat(101), "caf\u00e9", "party\n"};
        for (String party : parties) {
            Map<String, Object> capsa = capsa();
            entry(capsa, 0).put("party", party);
            assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR);
        }
        Map<String, Object> hundred = capsa();
        entry(hundred, 0).put("party", "a".repeat(100));
        assertThat(CapsaShape.checkKeychain(hundred.get("keychain"), true)).hasSize(2);

        String fingerprint = (String) entry(capsa(), 0).get("fingerprint");
        for (Object bad : new Object[] {fingerprint.toUpperCase(), fingerprint.substring(1), fingerprint + "0",
            fingerprint + "\n", "", 7, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            entry(capsa, 0).put("fingerprint", bad);
            assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR);
        }
    }

    @Test
    void checkKeychain_refusesMalformedPermissions() {
        List<Object> seventeen = new ArrayList<>();
        for (int i = 0; i < 17; i++) {
            seventeen.add(String.valueOf((char) ('a' + i)));
        }
        for (Object bad : new Object[] {"read", StrictJson.NULL, Arrays.asList("READ"), Arrays.asList("read x"),
            Arrays.asList(7), Arrays.asList("a".repeat(33)), Arrays.asList(""), seventeen}) {
            Map<String, Object> capsa = capsa();
            entry(capsa, 0).put("permissions", bad);
            assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR);
        }
        Map<String, Object> missing = capsa();
        entry(missing, 0).remove("permissions");
        assertSuite(() -> CapsaShape.checkKeychain(missing.get("keychain"), true), Suite.VALIDATION_ERROR);
    }

    @Test
    void checkKeychain_acceptsSixteenPermissionsAndAnEmptyList() {
        List<Object> sixteen = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            sixteen.add(String.valueOf((char) ('a' + i)));
        }
        Map<String, Object> capsa = capsa();
        entry(capsa, 0).put("permissions", sixteen);
        entry(capsa, 1).put("permissions", new ArrayList<>());
        assertThat(CapsaShape.checkKeychain(capsa.get("keychain"), true)).hasSize(2);
    }

    @Test
    void checkKeychain_refusesMalformedActingFor() {
        List<Object> tooMany = new ArrayList<>();
        for (int i = 0; i < 101; i++) {
            tooMany.add("party_" + i);
        }
        for (Object bad : new Object[] {"party_x", StrictJson.NULL, Arrays.asList("bad party"), Arrays.asList(7),
            tooMany}) {
            Map<String, Object> capsa = capsa();
            entry(capsa, 0).put("actingFor", bad);
            assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR);
        }
        Map<String, Object> absent = capsa();
        entry(absent, 0).remove("actingFor");
        assertThat(CapsaShape.checkKeychain(absent.get("keychain"), true)).hasSize(2);
        Map<String, Object> present = capsa();
        entry(present, 0).put("actingFor", Arrays.asList("party_x"));
        assertThat(CapsaShape.checkKeychain(present.get("keychain"), true)).hasSize(2);
    }

    @Test
    void checkKeychain_refusesADuplicateInPermissionsOrActingForWithTheDuplicateMessage() {
        Map<String, Object> permissions = capsa();
        entry(permissions, 0).put("permissions", Arrays.asList("read", "read"));
        assertSuite(() -> CapsaShape.checkKeychain(permissions.get("keychain"), true), Suite.VALIDATION_ERROR,
                Suite.DUPLICATE_VALUE_MESSAGE);
        Map<String, Object> actingFor = capsa();
        entry(actingFor, 0).put("actingFor", Arrays.asList("party_x", "party_x"));
        assertSuite(() -> CapsaShape.checkKeychain(actingFor.get("keychain"), true), Suite.VALIDATION_ERROR,
                Suite.DUPLICATE_VALUE_MESSAGE);
    }

    @Test
    void checkKeychain_refusesASaltThatIsNotSixteenBytesOfCanonicalBase64url() {
        String salt = (String) entry(capsa(), 0).get("salt");
        for (Object bad : new Object[] {salt.substring(0, 20), salt + "AA", salt + "=", "", 7, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            entry(capsa, 0).put("salt", bad);
            assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR,
                    Suite.SALT_MESSAGE);
        }
        Map<String, Object> missing = capsa();
        entry(missing, 0).remove("salt");
        assertSuite(() -> CapsaShape.checkKeychain(missing.get("keychain"), true), Suite.VALIDATION_ERROR,
                Suite.SALT_MESSAGE);
    }

    @Test
    void checkKeychain_refusesAnIvOrKeyMemberThatIsNotAString() {
        for (String member : new String[] {"iv", "encryptedKey", "kemCiphertext"}) {
            for (Object bad : new Object[] {7, StrictJson.NULL, new ArrayList<>()}) {
                Map<String, Object> capsa = capsa();
                entry(capsa, 0).put(member, bad);
                assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR);
            }
            Map<String, Object> missing = capsa();
            entry(missing, 0).remove(member);
            assertSuite(() -> CapsaShape.checkKeychain(missing.get("keychain"), true), Suite.VALIDATION_ERROR);
        }
    }

    @Test
    void checkKeychain_refusesAPartyThatAppearsTwiceWithTheFixedMessage() {
        Map<String, Object> capsa = capsa();
        entry(capsa, 1).put("party", entry(capsa, 0).get("party"));
        assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR,
                Suite.PARTY_TWICE_MESSAGE);
    }

    @Test
    void checkKeychain_reportsKeyMaterialFaultsInArrayOrder() {
        Map<String, Object> kemFirst = capsa();
        entry(kemFirst, 0).put("kemCiphertext", "AAAA");
        entry(kemFirst, 1).put("iv", "AAAA");
        assertSuite(() -> CapsaShape.checkKeychain(kemFirst.get("keychain"), true), Suite.INVALID_KEM_CIPHERTEXT);

        Map<String, Object> ivFirst = capsa();
        entry(ivFirst, 0).put("iv", "AAAA");
        entry(ivFirst, 1).put("kemCiphertext", "AAAA");
        assertSuite(() -> CapsaShape.checkKeychain(ivFirst.get("keychain"), true), Suite.INVALID_ENCRYPTED_KEY);
    }

    @Test
    void checkKeychain_reportsAFormFaultInALaterEntryBeforeAKeyMaterialFaultInAnEarlierOne() {
        Map<String, Object> capsa = capsa();
        entry(capsa, 0).put("iv", "AAAA");
        entry(capsa, 1).put("fingerprint", "not a fingerprint");
        assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.VALIDATION_ERROR);

        Map<String, Object> kem = capsa();
        entry(kem, 0).put("kemCiphertext", "AAAA");
        entry(kem, 1).put("salt", "AAAA");
        assertSuite(() -> CapsaShape.checkKeychain(kem.get("keychain"), true), Suite.VALIDATION_ERROR,
                Suite.SALT_MESSAGE);

        Map<String, Object> twice = capsa();
        entry(twice, 0).put("encryptedKey", "AAAA");
        entry(twice, 1).put("party", entry(twice, 0).get("party"));
        assertSuite(() -> CapsaShape.checkKeychain(twice.get("keychain"), true), Suite.VALIDATION_ERROR,
                Suite.PARTY_TWICE_MESSAGE);
    }

    @Test
    void checkKeychain_checksTheIvBeforeTheKeyAndTheKeyBeforeTheCiphertextInOneEntry() {
        Map<String, Object> all = capsa();
        entry(all, 0).put("iv", "AAAA");
        entry(all, 0).put("encryptedKey", "AAAA");
        entry(all, 0).put("kemCiphertext", "AAAA");
        assertSuite(() -> CapsaShape.checkKeychain(all.get("keychain"), true), Suite.INVALID_ENCRYPTED_KEY);

        Map<String, Object> keyAndCiphertext = capsa();
        entry(keyAndCiphertext, 0).put("encryptedKey", "AAAA");
        entry(keyAndCiphertext, 0).put("kemCiphertext", "AAAA");
        assertSuite(() -> CapsaShape.checkKeychain(keyAndCiphertext.get("keychain"), true),
                Suite.INVALID_ENCRYPTED_KEY);
    }

    @Test
    void checkKeychain_refusesAKeyOrCiphertextOfTheWrongLengthOrEncoding() {
        String key = (String) entry(capsa(), 0).get("encryptedKey");
        String ciphertext = (String) entry(capsa(), 0).get("kemCiphertext");
        for (String bad : new String[] {key.substring(0, 60), key + "AAAA", key + "=", key.substring(0, 10) + "+"
                + key.substring(11)}) {
            Map<String, Object> capsa = capsa();
            entry(capsa, 0).put("encryptedKey", bad);
            assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true), Suite.INVALID_ENCRYPTED_KEY);
        }
        for (String bad : new String[] {ciphertext.substring(0, ciphertext.length() - 4), ciphertext + "AAAA"}) {
            Map<String, Object> capsa = capsa();
            entry(capsa, 0).put("kemCiphertext", bad);
            assertSuite(() -> CapsaShape.checkKeychain(capsa.get("keychain"), true),
                    Suite.INVALID_KEM_CIPHERTEXT);
        }
        Map<String, Object> badIv = capsa();
        entry(badIv, 0).put("iv", "AAAAAAAAAAAAAAAAAA");
        assertSuite(() -> CapsaShape.checkKeychain(badIv.get("keychain"), true), Suite.INVALID_ENCRYPTED_KEY);
    }

    @Test
    void checkKeychain_refusesAnEntryWithOnlyOneOfTheTwoKeyMembersEmpty() {
        Map<String, Object> keyOnly = capsa();
        entry(keyOnly, 0).put("kemCiphertext", "");
        assertSuite(() -> CapsaShape.checkKeychain(keyOnly.get("keychain"), true), Suite.INVALID_KEYCHAIN);
        Map<String, Object> ciphertextOnly = capsa();
        entry(ciphertextOnly, 0).put("encryptedKey", "");
        assertSuite(() -> CapsaShape.checkKeychain(ciphertextOnly.get("keychain"), true), Suite.INVALID_KEYCHAIN);
    }

    // ---- sizes ----

    @Test
    void sizeOf_readsAWholeNumberHoweverItIsWritten() {
        for (String token : new String[] {"1000", "1000.0", "1e3", "1E3", "10e2", "1000.00", "1.0e3", "0.1e4"}) {
            assertThat(CapsaShape.sizeOf(number(token))).as(token).isEqualTo(1000L);
        }
        assertThat(CapsaShape.sizeOf(number("1"))).isEqualTo(1L);
        assertThat(CapsaShape.sizeOf(number("9007199254740991"))).isEqualTo(9_007_199_254_740_991L);
    }

    @Test
    void sizeOf_refusesAnythingThatIsNotAWholeNumberFromOneToTwoToTheFiftyThreeMinusOne() {
        for (String token : new String[] {"1000.5", "0", "0.0", "-1", "-1000", "1e-3", "0.5", "9007199254740992",
            "9007199254740993", "1e16", "-0"}) {
            assertThat(CapsaShape.sizeOf(number(token))).as(token).isEqualTo(-1L);
        }
    }

    @Test
    void sizeOf_refusesAValueThatIsNotANumber() {
        for (Object value : new Object[] {"1000", Boolean.TRUE, StrictJson.NULL, null, new ArrayList<>(),
            new LinkedHashMap<>()}) {
            assertThat(CapsaShape.sizeOf(value)).isEqualTo(-1L);
        }
    }

    // ---- the capsa as a whole ----

    @Test
    void checkCapsaShape_acceptsABuiltCapsa() {
        assertThat(CapsaShape.checkCapsaShape(capsa(), true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_readsTheCapsaIdFromTheMemberItIsGiven() {
        Map<String, Object> upload = capsa();
        upload.put("packageId", upload.remove("id"));
        assertThat(CapsaShape.checkCapsaShape(upload, true, "packageId")).hasSize(2);
        assertSuite(() -> CapsaShape.checkCapsaShape(upload, true, "id"), Suite.VALIDATION_ERROR);
    }

    @Test
    void checkCapsaShape_refusesAKeyCommitmentThatIsNotSixtyFourLowercaseHexCharacters() {
        String commitment = (String) capsa().get("keyCommitment");
        for (Object bad : new Object[] {commitment.toUpperCase(), commitment.substring(1), commitment + "0",
            commitment + "\n", "", 7, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            capsa.put("keyCommitment", bad);
            assertSuite(() -> CapsaShape.checkCapsaShape(capsa, true, "id"), Suite.VALIDATION_ERROR,
                    Suite.KEY_COMMITMENT_MESSAGE);
        }
        Map<String, Object> missing = capsa();
        missing.remove("keyCommitment");
        assertSuite(() -> CapsaShape.checkCapsaShape(missing, true, "id"), Suite.VALIDATION_ERROR,
                Suite.KEY_COMMITMENT_MESSAGE);
    }

    @Test
    void checkCapsaShape_refusesAMalformedCapsaIdOrCreator() {
        for (Object bad : new Object[] {"capsa_short", "capsa_" + "A".repeat(23), "package_" + "A".repeat(22),
            "capsa_AAAAAAAAAAAAAAAAAAAAA\n", 7, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            capsa.put("id", bad);
            assertShapeFault(capsa);
        }
        Map<String, Object> noId = capsa();
        noId.remove("id");
        assertShapeFault(noId);
        for (Object bad : new Object[] {"", "bad party", 7, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            capsa.put("creator", bad);
            assertShapeFault(capsa);
        }
        Map<String, Object> noCreator = capsa();
        noCreator.remove("creator");
        assertThat(CapsaShape.checkCapsaShape(noCreator, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_acceptsACapsaWithoutFilesAndRefusesFilesThatAreNotAnArray() {
        Map<String, Object> none = capsa();
        none.remove("files");
        assertThat(CapsaShape.checkCapsaShape(none, true, "id")).hasSize(2);
        for (Object bad : new Object[] {"text", StrictJson.NULL, new LinkedHashMap<>()}) {
            Map<String, Object> capsa = capsa();
            capsa.put("files", bad);
            assertShapeFault(capsa);
        }
    }

    @Test
    void checkCapsaShape_refusesMoreThanFiveHundredFiles() {
        Map<String, Object> capsa = capsa();
        List<Object> files = new ArrayList<>();
        for (int i = 0; i < 501; i++) {
            files.add(new LinkedHashMap<>(file(capsa, 1)));
        }
        capsa.put("files", files);
        assertShapeFault(capsa);
        capsa.put("files", new ArrayList<>(files.subList(0, 500)));
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_refusesAFileThatIsNotAnObject() {
        Map<String, Object> capsa = capsa();
        arr(capsa.get("files")).set(0, "text");
        assertShapeFault(capsa);
    }

    @Test
    void checkCapsaShape_judgesASizeByItsValue() {
        for (String token : new String[] {"1000", "1000.0", "1e3"}) {
            Map<String, Object> capsa = capsa();
            file(capsa, 1).put("size", number(token));
            assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).as(token).hasSize(2);
        }
        for (String token : new String[] {"1000.5", "0", "-1", "9007199254740992"}) {
            Map<String, Object> capsa = capsa();
            file(capsa, 1).put("size", number(token));
            assertSuite(() -> CapsaShape.checkCapsaShape(capsa, true, "id"), Suite.VALIDATION_ERROR,
                    Suite.SIZE_MESSAGE);
        }
    }

    @Test
    void checkCapsaShape_refusesASizeThatIsNotANumberOrIsMissing() {
        for (Object bad : new Object[] {"1000", Boolean.TRUE, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            file(capsa, 1).put("size", bad);
            assertSuite(() -> CapsaShape.checkCapsaShape(capsa, true, "id"), Suite.VALIDATION_ERROR,
                    Suite.SIZE_MESSAGE);
        }
        Map<String, Object> missing = capsa();
        file(missing, 1).remove("size");
        assertSuite(() -> CapsaShape.checkCapsaShape(missing, true, "id"), Suite.VALIDATION_ERROR,
                Suite.SIZE_MESSAGE);
    }

    @Test
    void checkCapsaShape_refusesAnOriginalSizeThatIsNotAValidSize() {
        for (Object bad : new Object[] {number("0"), number("1.5"), "4096", StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            Map<String, Object> first = file(capsa, 0);
            first.put("compressed", Boolean.TRUE);
            first.put("compressionAlgorithm", "gzip");
            first.put("originalSize", bad);
            assertSuite(() -> CapsaShape.checkCapsaShape(capsa, true, "id"), Suite.VALIDATION_ERROR,
                    Suite.SIZE_MESSAGE);
        }
    }

    @Test
    void checkCapsaShape_refusesATotalAboveTwoToTheFiftyThreeMinusOne() {
        Map<String, Object> capsa = capsa();
        file(capsa, 0).put("size", number("9007199254740991"));
        file(capsa, 1).put("size", number("1"));
        assertSuite(() -> CapsaShape.checkCapsaShape(capsa, true, "id"), Suite.VALIDATION_ERROR,
                Suite.SIZE_MESSAGE);

        Map<String, Object> two = capsa();
        file(two, 0).put("size", number("9007199254740991"));
        file(two, 1).put("size", number("9007199254740991"));
        assertSuite(() -> CapsaShape.checkCapsaShape(two, true, "id"), Suite.VALIDATION_ERROR, Suite.SIZE_MESSAGE);

        Map<String, Object> exact = capsa();
        file(exact, 0).put("size", number("9007199254740990"));
        file(exact, 1).put("size", number("1"));
        assertThat(CapsaShape.checkCapsaShape(exact, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_acceptsACompressedFileWithBothCompressionMembers() {
        Map<String, Object> capsa = capsa();
        Map<String, Object> first = file(capsa, 0);
        first.put("compressed", Boolean.TRUE);
        first.put("compressionAlgorithm", "gzip");
        first.put("originalSize", number("4096"));
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_acceptsAFileThatIsNotCompressedWithNoCompressionMembers() {
        Map<String, Object> capsa = capsa();
        plain(file(capsa, 0));
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
        file(capsa, 0).put("compressed", Boolean.FALSE);
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_refusesEveryOtherCombinationOfCompressionMembers() {
        Map<String, Object> noAlgorithm = capsa();
        plain(file(noAlgorithm, 0));
        file(noAlgorithm, 0).put("compressed", Boolean.TRUE);
        file(noAlgorithm, 0).put("originalSize", number("4096"));
        assertShapeFault(noAlgorithm);

        Map<String, Object> noOriginalSize = capsa();
        plain(file(noOriginalSize, 0));
        file(noOriginalSize, 0).put("compressed", Boolean.TRUE);
        file(noOriginalSize, 0).put("compressionAlgorithm", "gzip");
        assertShapeFault(noOriginalSize);

        Map<String, Object> neither = capsa();
        plain(file(neither, 0));
        file(neither, 0).put("compressed", Boolean.TRUE);
        assertShapeFault(neither);

        Map<String, Object> algorithmOnly = capsa();
        plain(file(algorithmOnly, 0));
        file(algorithmOnly, 0).put("compressionAlgorithm", "gzip");
        assertShapeFault(algorithmOnly);

        Map<String, Object> originalSizeOnly = capsa();
        plain(file(originalSizeOnly, 0));
        file(originalSizeOnly, 0).put("originalSize", number("4096"));
        assertShapeFault(originalSizeOnly);

        Map<String, Object> falseWithMembers = capsa();
        plain(file(falseWithMembers, 0));
        file(falseWithMembers, 0).put("compressed", Boolean.FALSE);
        file(falseWithMembers, 0).put("compressionAlgorithm", "gzip");
        file(falseWithMembers, 0).put("originalSize", number("4096"));
        assertShapeFault(falseWithMembers);
    }

    @Test
    void checkCapsaShape_refusesAnUnknownCompressionAlgorithmAndANonBooleanCompressedMember() {
        for (Object algorithm : new Object[] {"bzip2", "zstd", "GZIP", "", 7, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            Map<String, Object> first = file(capsa, 0);
            first.put("compressed", Boolean.TRUE);
            first.put("compressionAlgorithm", algorithm);
            first.put("originalSize", number("4096"));
            assertShapeFault(capsa);
        }
        for (Object compressed : new Object[] {"true", 1, StrictJson.NULL}) {
            Map<String, Object> capsa = capsa();
            plain(file(capsa, 0));
            file(capsa, 0).put("compressed", compressed);
            assertShapeFault(capsa);
        }
    }

    @Test
    void checkCapsaShape_refusesAFileWithAMalformedMember() {
        String hash = (String) file(capsa(), 0).get("hash");
        Object[][] cases = {
            {"fileId", "file_x"}, {"fileId", "file_a.enc\n"}, {"fileId", "file_" + "a".repeat(100) + ".enc"},
            {"fileId", 7}, {"mimetype", "text/plain; charset=utf-8"}, {"mimetype", "text"}, {"mimetype", "Text/*"},
            {"mimetype", ""}, {"transform", "has space"}, {"transform", ""}, {"transform", "caf\u00e9"},
            {"transform", 7}, {"hash", hash.toUpperCase()}, {"hash", hash.substring(1)}, {"hash", hash + "0"},
            {"iv", "AAAA"}, {"iv", 7}, {"filenameIV", "AAAA"}, {"authTag", "AAAA"}, {"filenameAuthTag", "AAAA"},
            {"encryptedFilename", ""}, {"encryptedFilename", "A"}, {"encryptedFilename", "AR"},
            {"encryptedFilename", "AAAA=" }, {"encryptedFilename", 7},
        };
        for (Object[] change : cases) {
            Map<String, Object> capsa = capsa();
            file(capsa, 0).put((String) change[0], change[1]);
            assertShapeFault(capsa);
        }
    }

    @Test
    void checkCapsaShape_acceptsAFileWithATransformAndWithoutOne() {
        Map<String, Object> capsa = capsa();
        file(capsa, 1).put("transform", "scale!#$%&'()*+,-./:;<=>?@[]^_`{|}~");
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
        file(capsa, 1).remove("transform");
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_refusesATextMemberThatIsAJsonNullOrNotAString() {
        for (String member : new String[] {"encryptedSubject", "subjectIV", "subjectAuthTag", "encryptedBody",
            "bodyIV", "bodyAuthTag", "encryptedStructured", "structuredIV", "structuredAuthTag"}) {
            for (Object bad : new Object[] {StrictJson.NULL, 7, new ArrayList<>(), Boolean.TRUE}) {
                Map<String, Object> capsa = capsa();
                capsa.put(member, bad);
                assertShapeFault(capsa);
            }
        }
    }

    @Test
    void checkCapsaShape_treatsAMissingTextMemberAndAnEmptyOneAsAbsent() {
        for (String member : new String[] {"encryptedSubject", "subjectIV", "subjectAuthTag"}) {
            Map<String, Object> missing = capsa();
            missing.remove(member);
            assertThat(CapsaShape.checkCapsaShape(missing, true, "id")).hasSize(2);
            Map<String, Object> empty = capsa();
            empty.put(member, "");
            assertThat(CapsaShape.checkCapsaShape(empty, true, "id")).hasSize(2);
        }
        Map<String, Object> noText = capsa();
        for (String member : new String[] {"encryptedSubject", "subjectIV", "subjectAuthTag", "encryptedBody",
            "bodyIV", "bodyAuthTag", "encryptedStructured", "structuredIV", "structuredAuthTag"}) {
            noText.remove(member);
        }
        assertThat(CapsaShape.checkCapsaShape(noText, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_refusesATextMemberThatIsPresentButMalformed() {
        Map<String, Object> ivShort = capsa();
        ivShort.put("subjectIV", "AAAA");
        assertShapeFault(ivShort);
        Map<String, Object> tagShort = capsa();
        tagShort.put("bodyAuthTag", "AAAA");
        assertShapeFault(tagShort);
        Map<String, Object> padded = capsa();
        padded.put("encryptedBody", padded.get("encryptedBody") + "=");
        assertShapeFault(padded);
        Map<String, Object> notCanonical = capsa();
        notCanonical.put("encryptedStructured", "AR");
        assertShapeFault(notCanonical);
    }

    @Test
    void checkCapsaShape_limitsTheCiphertextOfEachTextField() {
        Map<String, Object> subject = capsa();
        subject.put("encryptedSubject", "A".repeat(65_536));
        assertThat(CapsaShape.checkCapsaShape(subject, true, "id")).hasSize(2);
        subject.put("encryptedSubject", "A".repeat(65_540));
        assertShapeFault(subject);

        Map<String, Object> body = capsa();
        body.put("encryptedBody", "A".repeat(1_048_576));
        assertThat(CapsaShape.checkCapsaShape(body, true, "id")).hasSize(2);
        body.put("encryptedBody", "A".repeat(1_048_580));
        assertShapeFault(body);
    }

    @Test
    void checkCapsaShape_letsATextFieldWithoutItsIvOrTagPassBecauseTheSignedStringFails() {
        Map<String, Object> capsa = capsa();
        capsa.put("subjectIV", "");
        capsa.remove("bodyAuthTag");
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_refusesRelatedPackagesThatAreNotCapsaIds() {
        for (Object bad : new Object[] {Arrays.asList("capsa_short"), Arrays.asList(7), "capsa_x",
            Arrays.asList("capsa_AAAAAAAAAAAAAAAAAAAAAA\n")}) {
            Map<String, Object> capsa = capsa();
            obj(capsa.get("metadata")).put("relatedPackages", bad);
            assertShapeFault(capsa);
        }
        List<Object> fiftyOne = new ArrayList<>();
        for (int i = 0; i < 51; i++) {
            fiftyOne.add(TestHelpers.generateCapsaId());
        }
        Map<String, Object> many = capsa();
        obj(many.get("metadata")).put("relatedPackages", fiftyOne);
        assertShapeFault(many);
        obj(many.get("metadata")).put("relatedPackages", new ArrayList<>(fiftyOne.subList(0, 50)));
        assertThat(CapsaShape.checkCapsaShape(many, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_ignoresMetadataThatIsNotAnObject() {
        Map<String, Object> capsa = capsa();
        capsa.put("metadata", "text");
        assertThat(CapsaShape.checkCapsaShape(capsa, true, "id")).hasSize(2);
    }

    @Test
    void checkCapsaShape_reportsAFormFaultOfTheCapsaBeforeAnyKeychainKeyMaterialFault() {
        Map<String, Object> capsa = capsa();
        entry(capsa, 0).put("iv", "AAAA");
        file(capsa, 0).put("hash", "nothex");
        assertShapeFault(capsa);
    }

    @Test
    void checkCapsaShape_reportsTheKeychainFaultsOfCheckKeychainLast() {
        Map<String, Object> capsa = capsa();
        entry(capsa, 0).put("iv", "AAAA");
        assertSuite(() -> CapsaShape.checkCapsaShape(capsa, true, "id"), Suite.INVALID_ENCRYPTED_KEY);
        Map<String, Object> empty = capsa();
        keychain(empty).put("keys", new ArrayList<>());
        assertShapeFault(empty);
        assertThat(CapsaShape.checkCapsaShape(empty, false, "id")).isEmpty();
    }

    @Test
    void textFields_listsStructuredSubjectAndBodyInTheSignedOrder() {
        String[][] fields = CapsaShape.textFields();
        assertThat(fields.length).isEqualTo(3);
        assertThat(fields[0]).containsExactly("structured", "encryptedStructured", "structuredIV",
                "structuredAuthTag");
        assertThat(fields[1]).containsExactly("subject", "encryptedSubject", "subjectIV", "subjectAuthTag");
        assertThat(fields[2]).containsExactly("body", "encryptedBody", "bodyIV", "bodyAuthTag");
        fields[0][0] = "changed";
        assertThat(CapsaShape.textFields()[0][0]).isEqualTo("structured");
    }
}
