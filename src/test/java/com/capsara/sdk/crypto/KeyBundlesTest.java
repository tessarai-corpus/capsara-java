package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.RawPublic;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeyBundlesTest {

    private static final ObjectMapper MAPPER = JsonMapper.getInstance();
    private static final byte[] FIELD_PRIME = Bytes.unhex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");
    private static final byte[] GROUP_ORDER = Bytes.unhex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    private static final String[] PUBLIC_KEY_MEMBERS = {
        "mlKem1024PublicKey", "ecdhP384PublicKey", "mlDsa87PublicKey", "ecdsaP384PublicKey"};
    private static final int[] PUBLIC_KEY_LENGTHS = {
        Suite.ML_KEM_PUBLIC, Suite.P384_PUBLIC, Suite.ML_DSA_PUBLIC, Suite.P384_PUBLIC};
    private static final String[] SIGNING_MEMBERS = {"mlDsa87PublicKey", "ecdsaP384PublicKey", "encryptionKeysHash"};

    private final GeneratedKeyBundle bundle = KeyGenerator.generateKeyBundle();

    private static void assertSuite(ThrowingCallable call, String code) {
        assertThatThrownBy(call).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getCode()).isEqualTo(code));
    }

    private Map<String, Object> publicMembers() {
        return new LinkedHashMap<>(bundle.getPublicKeyBundle().toMap());
    }

    private Map<String, Object> signingMembers() {
        RawPublic keys = KeyBundles.validatePublicBundle(publicMembers());
        Map<String, Object> members = new LinkedHashMap<>();
        members.put("mlDsa87PublicKey", Bytes.b64u(keys.getMlDsa()));
        members.put("ecdsaP384PublicKey", Bytes.b64u(keys.getEcdsa()));
        members.put("encryptionKeysHash", Bytes.hex(KeyBundles.encryptionKeysHash(keys)));
        return members;
    }

    private Map<String, Object> publicWith(String member, byte[] value) {
        Map<String, Object> members = publicMembers();
        members.put(member, Bytes.b64u(value));
        return members;
    }

    private byte[] decoded(String member, int length) {
        return Bytes.b64uStrict(publicMembers().get(member), length);
    }

    private ObjectNode privateNode() throws Exception {
        return (ObjectNode) MAPPER.readTree(bundle.getPrivateKeyBundle());
    }

    private static byte[] withPrefix(byte[] point, int prefix) {
        byte[] copy = point.clone();
        copy[0] = (byte) prefix;
        return copy;
    }

    private String doubledSuiteText() {
        String text = bundle.getPrivateKeyBundle();
        String doubled = text.replace("  \"suite\": \"CAPSARA-PQ1\",\n",
                "  \"suite\": \"CAPSARA-PQ1\",\n  \"suite\": \"CAPSARA-PQ1\",\n");
        assertThat(doubled).isNotEqualTo(text);
        return doubled;
    }

    // ---- public bundle ----

    @Test
    void validatePublicBundle_acceptsAGeneratedBundle() {
        RawPublic keys = KeyBundles.validatePublicBundle(publicMembers());
        assertThat(keys.getMlKem()).hasSize(Suite.ML_KEM_PUBLIC);
        assertThat(keys.getEcdh()).hasSize(Suite.P384_PUBLIC);
        assertThat(keys.getMlDsa()).hasSize(Suite.ML_DSA_PUBLIC);
        assertThat(keys.getEcdsa()).hasSize(Suite.P384_PUBLIC);
        assertThat(keys.getEcdh()[0]).isEqualTo((byte) 4);
    }

    @Test
    void validatePublicBundle_refusesAValueThatIsNotAnObject() {
        for (Object value : new Object[] {null, StrictJson.NULL, "text", 7, new ArrayList<>()}) {
            assertSuite(() -> KeyBundles.validatePublicBundle(value), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesAMissingMember() {
        for (String member : new String[] {"suite", "mlKem1024PublicKey", "ecdhP384PublicKey",
            "mlDsa87PublicKey", "ecdsaP384PublicKey"}) {
            Map<String, Object> members = publicMembers();
            members.remove(member);
            assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesAnExtraMember() {
        Map<String, Object> members = publicMembers();
        members.put("extra", "x");
        assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void validatePublicBundle_refusesAWrongSuite() {
        for (Object suite : new Object[] {"CAPSARA-PQ2", "capsara-pq1", "", null, 1}) {
            Map<String, Object> members = publicMembers();
            members.put("suite", suite);
            assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesEachKeyOneByteShort() {
        for (int i = 0; i < PUBLIC_KEY_MEMBERS.length; i++) {
            byte[] key = decoded(PUBLIC_KEY_MEMBERS[i], PUBLIC_KEY_LENGTHS[i]);
            Map<String, Object> members = publicWith(PUBLIC_KEY_MEMBERS[i], Arrays.copyOf(key, key.length - 1));
            assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesEachKeyOneByteLong() {
        for (int i = 0; i < PUBLIC_KEY_MEMBERS.length; i++) {
            byte[] key = decoded(PUBLIC_KEY_MEMBERS[i], PUBLIC_KEY_LENGTHS[i]);
            Map<String, Object> members = publicWith(PUBLIC_KEY_MEMBERS[i], Arrays.copyOf(key, key.length + 1));
            assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesAKeyThatIsNotCanonicalBase64url() {
        Map<String, Object> padded = publicMembers();
        padded.put("ecdhP384PublicKey", padded.get("ecdhP384PublicKey") + "=");
        assertSuite(() -> KeyBundles.validatePublicBundle(padded), Suite.INVALID_PUBLIC_KEY);
        Map<String, Object> number = publicMembers();
        number.put("mlDsa87PublicKey", 5);
        assertSuite(() -> KeyBundles.validatePublicBundle(number), Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void validatePublicBundle_refusesAnMlKemKeyThatFailsTheEncapsulationKeyCheck() {
        byte[] unreduced = new byte[Suite.ML_KEM_PUBLIC];
        Arrays.fill(unreduced, (byte) 0xff);
        assertSuite(() -> KeyBundles.validatePublicBundle(publicWith("mlKem1024PublicKey", unreduced)),
                Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void validatePublicBundle_refusesCompressedAndHybridPoints() {
        for (String member : new String[] {"ecdhP384PublicKey", "ecdsaP384PublicKey"}) {
            byte[] point = decoded(member, Suite.P384_PUBLIC);
            for (int prefix : new int[] {0x02, 0x03, 0x06, 0x07}) {
                Map<String, Object> members = publicWith(member, withPrefix(point, prefix));
                assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
            }
        }
    }

    @Test
    void validatePublicBundle_refusesThePointAtInfinity() {
        for (String member : new String[] {"ecdhP384PublicKey", "ecdsaP384PublicKey"}) {
            assertSuite(() -> KeyBundles.validatePublicBundle(publicWith(member, new byte[Suite.P384_PUBLIC])),
                    Suite.INVALID_PUBLIC_KEY);
            byte[] zeroCoordinates = new byte[Suite.P384_PUBLIC];
            zeroCoordinates[0] = 4;
            assertSuite(() -> KeyBundles.validatePublicBundle(publicWith(member, zeroCoordinates)),
                    Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesAPointOffTheCurve() {
        for (String member : new String[] {"ecdhP384PublicKey", "ecdsaP384PublicKey"}) {
            byte[] point = decoded(member, Suite.P384_PUBLIC);
            point[96] ^= 1;
            Map<String, Object> members = publicWith(member, point);
            assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesACoordinateThatIsNotBelowTheFieldPrime() {
        for (String member : new String[] {"ecdhP384PublicKey", "ecdsaP384PublicKey"}) {
            byte[] x = decoded(member, Suite.P384_PUBLIC);
            System.arraycopy(FIELD_PRIME, 0, x, 1, 48);
            Map<String, Object> badX = publicWith(member, x);
            assertSuite(() -> KeyBundles.validatePublicBundle(badX), Suite.INVALID_PUBLIC_KEY);
            byte[] y = decoded(member, Suite.P384_PUBLIC);
            System.arraycopy(FIELD_PRIME, 0, y, 49, 48);
            Map<String, Object> badY = publicWith(member, y);
            assertSuite(() -> KeyBundles.validatePublicBundle(badY), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundle_refusesTheSameEcdhAndEcdsaKey() {
        Map<String, Object> members = publicMembers();
        members.put("ecdsaP384PublicKey", members.get("ecdhP384PublicKey"));
        assertSuite(() -> KeyBundles.validatePublicBundle(members), Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void validatePublicBundleText_acceptsTheBundleTextWithSurroundingWhitespaceAndABom() throws Exception {
        String text = MAPPER.writeValueAsString(bundle.getPublicKeyBundle());
        assertThat(KeyBundles.validatePublicBundleText(text).getMlKem()).hasSize(Suite.ML_KEM_PUBLIC);
        assertThat(KeyBundles.validatePublicBundleText(" \n\t" + text + "\r\n")).isNotNull();
        assertThat(KeyBundles.validatePublicBundleText("\ufeff" + text)).isNotNull();
    }

    @Test
    void validatePublicBundleText_refusesATextWithADuplicateMember() throws Exception {
        String text = MAPPER.writeValueAsString(bundle.getPublicKeyBundle());
        String doubled = text.replace("{\"suite\":\"CAPSARA-PQ1\",",
                "{\"suite\":\"CAPSARA-PQ1\",\"suite\":\"CAPSARA-PQ1\",");
        assertThat(doubled).isNotEqualTo(text);
        assertSuite(() -> KeyBundles.validatePublicBundleText(doubled), Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void validatePublicBundleText_refusesTextThatIsNotJson() {
        for (String text : new String[] {"", "not json", "{", "[]", "null", "{} {}"}) {
            assertSuite(() -> KeyBundles.validatePublicBundleText(text), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validatePublicBundleText_refusesAnUnpairedSurrogateEscape() throws Exception {
        String text = MAPPER.writeValueAsString(bundle.getPublicKeyBundle());
        String bad = text.replace("CAPSARA-PQ1", "CAPSARA-PQ\\ud8001");
        assertSuite(() -> KeyBundles.validatePublicBundleText(bad), Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void checkPublicBundle_returnsTheComputedFingerprint() {
        KeyBundles.CheckedBundle checked = KeyBundles.checkPublicBundle(publicMembers(),
                bundle.getPublicKeyFingerprint());
        assertThat(checked.getFingerprint()).isEqualTo(bundle.getPublicKeyFingerprint());
        assertThat(checked.getKeys().getMlKem()).hasSize(Suite.ML_KEM_PUBLIC);
        assertThat(KeyBundles.checkPublicBundle(publicMembers(), null).getFingerprint())
                .isEqualTo(bundle.getPublicKeyFingerprint());
    }

    @Test
    void checkPublicBundle_refusesAStatedFingerprintThatIsNotTheComputedOne() {
        String other = KeyGenerator.generateKeyBundle().getPublicKeyFingerprint();
        assertSuite(() -> KeyBundles.checkPublicBundle(publicMembers(), other), Suite.FINGERPRINT_MISMATCH);
        assertSuite(() -> KeyBundles.checkPublicBundle(publicMembers(), ""), Suite.FINGERPRINT_MISMATCH);
        assertSuite(() -> KeyBundles.checkPublicBundle(publicMembers(),
                bundle.getPublicKeyFingerprint().toUpperCase()), Suite.FINGERPRINT_MISMATCH);
    }

    @Test
    void checkPublicBundle_reportsAnInvalidBundleBeforeAMismatch() {
        Map<String, Object> members = publicMembers();
        members.remove("suite");
        assertSuite(() -> KeyBundles.checkPublicBundle(members, "0".repeat(64)), Suite.INVALID_PUBLIC_KEY);
    }

    // ---- fingerprint ----

    @Test
    void fingerprint_isSixtyFourLowercaseHexCharactersAndDiffersBetweenBundles() {
        String fingerprint = KeyBundles.fingerprintOf(KeyBundles.validatePublicBundle(publicMembers()));
        assertThat(fingerprint).matches("[a-f0-9]{64}").isEqualTo(bundle.getPublicKeyFingerprint());
        assertThat(KeyGenerator.generateKeyBundle().getPublicKeyFingerprint()).isNotEqualTo(fingerprint);
    }

    @Test
    void fingerprint_isTheSameFromTheWholeBundleAndFromTheCreatorSigningKeys() {
        RawPublic keys = KeyBundles.validatePublicBundle(publicMembers());
        KeyBundles.RawSigning signing = KeyBundles.validateCreatorSigningKeys(signingMembers());
        assertThat(KeyBundles.fingerprintOfSigning(signing)).isEqualTo(KeyBundles.fingerprintOf(keys));
    }

    @Test
    void fingerprint_inputsHaveTheirFixedLengths() {
        RawPublic keys = KeyBundles.validatePublicBundle(publicMembers());
        byte[] encHash = KeyBundles.encryptionKeysHash(keys);
        byte[] sigHash = KeyBundles.signingKeysHash(keys.getMlDsa(), keys.getEcdsa());
        assertThat(KeyBundles.encryptionKeysInput(keys.getMlKem(), keys.getEcdh())).hasSize(1693);
        assertThat(KeyBundles.signingKeysInput(keys.getMlDsa(), keys.getEcdsa())).hasSize(2717);
        assertThat(KeyBundles.fingerprintInput(encHash, sigHash)).hasSize(88);
        assertThat(encHash).hasSize(32);
        assertThat(sigHash).hasSize(32);
    }

    @Test
    void fingerprintInput_refusesAnInnerHashOfTheWrongLength() {
        assertThatThrownBy(() -> KeyBundles.fingerprintInput(new byte[31], new byte[32]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyBundles.fingerprintInput(new byte[32], new byte[64]))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void fingerprint_changesWhenAnyOneKeyChanges() {
        RawPublic keys = KeyBundles.validatePublicBundle(publicMembers());
        RawPublic other = KeyBundles.validatePublicBundle(
                KeyGenerator.generateKeyBundle().getPublicKeyBundle().toMap());
        String base = KeyBundles.fingerprintOf(keys);
        assertThat(KeyBundles.fingerprintOf(new RawPublic(other.getMlKem(), keys.getEcdh(), keys.getMlDsa(),
                keys.getEcdsa()))).isNotEqualTo(base);
        assertThat(KeyBundles.fingerprintOf(new RawPublic(keys.getMlKem(), other.getEcdh(), keys.getMlDsa(),
                keys.getEcdsa()))).isNotEqualTo(base);
        assertThat(KeyBundles.fingerprintOf(new RawPublic(keys.getMlKem(), keys.getEcdh(), other.getMlDsa(),
                keys.getEcdsa()))).isNotEqualTo(base);
        assertThat(KeyBundles.fingerprintOf(new RawPublic(keys.getMlKem(), keys.getEcdh(), keys.getMlDsa(),
                other.getEcdsa()))).isNotEqualTo(base);
    }

    // ---- creator signing keys ----

    @Test
    void validateCreatorSigningKeys_acceptsTheSigningKeysOfABundle() {
        KeyBundles.RawSigning signing = KeyBundles.validateCreatorSigningKeys(signingMembers());
        assertThat(signing.getMlDsa()).hasSize(Suite.ML_DSA_PUBLIC);
        assertThat(signing.getEcdsa()).hasSize(Suite.P384_PUBLIC);
        assertThat(signing.getEncHash()).hasSize(32);
    }

    @Test
    void validateCreatorSigningKeys_refusesAValueThatIsNotTheObject() {
        String asText = signingMembers().toString();
        for (Object value : new Object[] {null, StrictJson.NULL, asText, 7, new ArrayList<>(),
            new LinkedHashMap<>()}) {
            assertSuite(() -> KeyBundles.validateCreatorSigningKeys(value), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validateCreatorSigningKeys_refusesASuiteMemberAndAnyOtherExtraMember() {
        Map<String, Object> withSuite = signingMembers();
        withSuite.put("suite", Suite.SUITE);
        assertSuite(() -> KeyBundles.validateCreatorSigningKeys(withSuite), Suite.INVALID_PUBLIC_KEY);
        Map<String, Object> extra = signingMembers();
        extra.put("extra", "x");
        assertSuite(() -> KeyBundles.validateCreatorSigningKeys(extra), Suite.INVALID_PUBLIC_KEY);
        Map<String, Object> encryptionKey = signingMembers();
        encryptionKey.put("mlKem1024PublicKey", publicMembers().get("mlKem1024PublicKey"));
        assertSuite(() -> KeyBundles.validateCreatorSigningKeys(encryptionKey), Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void validateCreatorSigningKeys_refusesAMissingMember() {
        for (String member : SIGNING_MEMBERS) {
            Map<String, Object> members = signingMembers();
            members.remove(member);
            assertSuite(() -> KeyBundles.validateCreatorSigningKeys(members), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validateCreatorSigningKeys_refusesAMemberThatIsNotAString() {
        for (String member : SIGNING_MEMBERS) {
            for (Object value : new Object[] {7, StrictJson.NULL, new ArrayList<>(), Boolean.TRUE}) {
                Map<String, Object> members = signingMembers();
                members.put(member, value);
                assertSuite(() -> KeyBundles.validateCreatorSigningKeys(members), Suite.INVALID_PUBLIC_KEY);
            }
        }
    }

    @Test
    void validateCreatorSigningKeys_refusesABadHash() {
        String hash = (String) signingMembers().get("encryptionKeysHash");
        for (String bad : new String[] {hash.toUpperCase(), hash.substring(1), hash + "0",
            hash.substring(0, 63) + "\n", "", "zz" + hash.substring(2)}) {
            Map<String, Object> members = signingMembers();
            members.put("encryptionKeysHash", bad);
            assertSuite(() -> KeyBundles.validateCreatorSigningKeys(members), Suite.INVALID_PUBLIC_KEY);
        }
    }

    @Test
    void validateCreatorSigningKeys_refusesBadKeys() {
        Map<String, Object> shortMlDsa = signingMembers();
        String mlDsa = (String) shortMlDsa.get("mlDsa87PublicKey");
        shortMlDsa.put("mlDsa87PublicKey", mlDsa.substring(0, mlDsa.length() - 4));
        assertSuite(() -> KeyBundles.validateCreatorSigningKeys(shortMlDsa), Suite.INVALID_PUBLIC_KEY);
        byte[] point = Bytes.b64uStrict(signingMembers().get("ecdsaP384PublicKey"), Suite.P384_PUBLIC);
        point[96] ^= 1;
        Map<String, Object> offCurve = signingMembers();
        offCurve.put("ecdsaP384PublicKey", Bytes.b64u(point));
        assertSuite(() -> KeyBundles.validateCreatorSigningKeys(offCurve), Suite.INVALID_PUBLIC_KEY);
        Map<String, Object> padded = signingMembers();
        padded.put("mlDsa87PublicKey", padded.get("mlDsa87PublicKey") + "=");
        assertSuite(() -> KeyBundles.validateCreatorSigningKeys(padded), Suite.INVALID_PUBLIC_KEY);
    }

    // ---- point and scalar checks ----

    @Test
    void isValidP384Scalar_checksLengthZeroAndTheGroupOrder() {
        assertThat(KeyBundles.isValidP384Scalar(new byte[48])).isFalse();
        byte[] one = new byte[48];
        one[47] = 1;
        assertThat(KeyBundles.isValidP384Scalar(one)).isTrue();
        byte[] below = GROUP_ORDER.clone();
        below[47] -= 1;
        assertThat(KeyBundles.isValidP384Scalar(below)).isTrue();
        assertThat(KeyBundles.isValidP384Scalar(GROUP_ORDER)).isFalse();
        byte[] above = GROUP_ORDER.clone();
        above[47] += 1;
        assertThat(KeyBundles.isValidP384Scalar(above)).isFalse();
        byte[] ones = new byte[48];
        Arrays.fill(ones, (byte) 0xff);
        assertThat(KeyBundles.isValidP384Scalar(ones)).isFalse();
        assertThat(KeyBundles.isValidP384Scalar(new byte[47])).isFalse();
        assertThat(KeyBundles.isValidP384Scalar(new byte[49])).isFalse();
    }

    @Test
    void isValidP384Public_acceptsAGeneratedPointAndRefusesTheWrongLength() {
        byte[] point = decoded("ecdhP384PublicKey", Suite.P384_PUBLIC);
        assertThat(KeyBundles.isValidP384Public(point)).isTrue();
        assertThat(KeyBundles.isValidP384Public(Arrays.copyOf(point, 96))).isFalse();
        assertThat(KeyBundles.isValidP384Public(Arrays.copyOf(point, 98))).isFalse();
        assertThat(KeyBundles.isValidP384Public(new byte[0])).isFalse();
    }

    // ---- bundle text ----

    @Test
    void bundleTextOf_removesOneBomAndJsonWhitespaceOnly() {
        assertThat(KeyBundles.bundleTextOf("\ufeff {}\n")).isEqualTo("{}");
        assertThat(KeyBundles.bundleTextOf(" \t\r\n{}\r\n\t ")).isEqualTo("{}");
        assertThat(KeyBundles.bundleTextOf("\ufeff\ufeff{}")).isEqualTo("\ufeff{}");
        assertThat(KeyBundles.bundleTextOf("\u00a0{}")).isEqualTo("\u00a0{}");
        assertThat(KeyBundles.bundleTextOf("{}\u2028")).isEqualTo("{}\u2028");
        assertThat(KeyBundles.bundleTextOf("")).isEmpty();
        assertThat(KeyBundles.bundleTextOf(" \n ")).isEmpty();
    }

    // ---- private bundle ----

    @Test
    void loadPrivateBundle_roundTripsAGeneratedBundle() {
        LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(bundle.getPrivateKeyBundle());
        assertThat(loaded.getFingerprint()).isEqualTo(bundle.getPublicKeyFingerprint());
        RawPublic expected = KeyBundles.validatePublicBundle(publicMembers());
        assertThat(loaded.getPublicKeys().getMlKem()).isEqualTo(expected.getMlKem());
        assertThat(loaded.getPublicKeys().getEcdh()).isEqualTo(expected.getEcdh());
        assertThat(loaded.getPublicKeys().getMlDsa()).isEqualTo(expected.getMlDsa());
        assertThat(loaded.getPublicKeys().getEcdsa()).isEqualTo(expected.getEcdsa());
        assertThat(loaded.getMlKemSeed()).hasSize(Suite.ML_KEM_SEED);
        assertThat(loaded.getEcdhScalar()).hasSize(Suite.P384_SCALAR);
        assertThat(loaded.getMlDsaSeed()).hasSize(Suite.ML_DSA_SEED);
        assertThat(loaded.getEcdsaScalar()).hasSize(Suite.P384_SCALAR);
    }

    @Test
    void loadPrivateBundle_zeroOverwritesTheSeedsAndScalars() {
        LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(bundle.getPrivateKeyBundle());
        loaded.zero();
        assertThat(loaded.getMlKemSeed()).containsOnly(0);
        assertThat(loaded.getEcdhScalar()).containsOnly(0);
        assertThat(loaded.getMlDsaSeed()).containsOnly(0);
        assertThat(loaded.getEcdsaScalar()).containsOnly(0);
    }

    @Test
    void generatedPrivateBundle_hasTheWriterFormat() {
        String text = bundle.getPrivateKeyBundle();
        assertThat(text).startsWith("{\n  \"type\": \"capsara-private-key-bundle\",\n  \"suite\": \"CAPSARA-PQ1\",\n"
                + "  \"fingerprint\": \"" + bundle.getPublicKeyFingerprint() + "\",\n  \"mlKem1024Seed\": \"");
        assertThat(text).endsWith("\"\n}\n");
        assertThat(text).doesNotContain("\r").doesNotStartWith("\ufeff");
        String[] lines = text.split("\n", -1);
        assertThat(lines).hasSize(10);
        String[] order = {"type", "suite", "fingerprint", "mlKem1024Seed", "ecdhP384PrivateKey", "mlDsa87Seed",
            "ecdsaP384PrivateKey"};
        for (int i = 0; i < order.length; i++) {
            assertThat(lines[i + 1]).startsWith("  \"" + order[i] + "\": \"");
        }
        assertThat(lines[0]).isEqualTo("{");
        assertThat(lines[8]).isEqualTo("}");
        assertThat(lines[9]).isEmpty();
    }

    @Test
    void generatedPrivateBundle_isOneJsonObjectWithOnlyItsMembers() throws Exception {
        List<String> names = new ArrayList<>();
        privateNode().fieldNames().forEachRemaining(names::add);
        assertThat(names).containsExactly("type", "suite", "fingerprint", "mlKem1024Seed", "ecdhP384PrivateKey",
                "mlDsa87Seed", "ecdsaP384PrivateKey");
    }

    @Test
    void loadPrivateBundle_acceptsABomAndJsonWhitespaceAroundTheText() {
        String text = bundle.getPrivateKeyBundle();
        assertThat(KeyBundles.loadPrivateBundle("\ufeff" + text).getFingerprint())
                .isEqualTo(bundle.getPublicKeyFingerprint());
        assertThat(KeyBundles.loadPrivateBundle(" \t\r\n" + text + " \r\n\t").getFingerprint())
                .isEqualTo(bundle.getPublicKeyFingerprint());
        assertThat(KeyBundles.loadPrivateBundle("\ufeff \n" + text)).isNotNull();
    }

    @Test
    void loadPrivateBundle_refusesOtherWhitespaceAndASecondBom() {
        String text = bundle.getPrivateKeyBundle();
        for (String prefix : new String[] {"\u00a0", "\u2028", "\ufeff\ufeff", "\u000b", "\u000c", "\u3000"}) {
            assertSuite(() -> KeyBundles.loadPrivateBundle(prefix + text), Suite.INVALID_PRIVATE_KEY);
        }
        assertSuite(() -> KeyBundles.loadPrivateBundle(text + "\u00a0"), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> KeyBundles.loadPrivateBundle(text + "\u2028"), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundleFromBytes_loadsValidUtf8BytesAsTheTextDoes() {
        byte[] bytes = bundle.getPrivateKeyBundle().getBytes(StandardCharsets.UTF_8);

        assertThat(KeyBundles.loadPrivateBundle(bytes).getFingerprint()).isEqualTo(bundle.getPublicKeyFingerprint());
    }

    @Test
    void loadPrivateBundleFromBytes_refusesBytesThatAreNotUtf8AndNull() {
        byte[] text = bundle.getPrivateKeyBundle().getBytes(StandardCharsets.UTF_8);
        byte[] broken = Arrays.copyOf(text, text.length + 1);
        broken[text.length] = (byte) 0xff;
        byte[] truncated = {(byte) 0xe2, (byte) 0x82};

        assertSuite(() -> KeyBundles.loadPrivateBundle(broken), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> KeyBundles.loadPrivateBundle(truncated), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> KeyBundles.loadPrivateBundle((byte[]) null), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_refusesNullAndTextThatIsNotAnObject() {
        assertSuite(() -> KeyBundles.loadPrivateBundle((String) null), Suite.INVALID_PRIVATE_KEY);
        String twoObjects = bundle.getPrivateKeyBundle() + "{}";
        for (String text : new String[] {"", "not json", "[]", "null", "\"x\"", "7", "{", twoObjects}) {
            assertSuite(() -> KeyBundles.loadPrivateBundle(text), Suite.INVALID_PRIVATE_KEY);
        }
    }

    @Test
    void loadPrivateBundle_refusesAnUnknownTypeOrSuite() throws Exception {
        for (String value : new String[] {"capsara-password-bundle", "", "Capsara-Private-Key-Bundle"}) {
            ObjectNode node = privateNode();
            node.put("type", value);
            assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
        }
        ObjectNode suite = privateNode();
        suite.put("suite", "CAPSARA-PQ2");
        assertSuite(() -> KeyBundles.loadPrivateBundle(suite.toString()), Suite.INVALID_PRIVATE_KEY);
        ObjectNode typeNumber = privateNode();
        typeNumber.put("type", 3);
        assertSuite(() -> KeyBundles.loadPrivateBundle(typeNumber.toString()), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_refusesAMissingOrExtraMember() throws Exception {
        for (String member : new String[] {"type", "suite", "mlKem1024Seed", "ecdhP384PrivateKey", "mlDsa87Seed",
            "ecdsaP384PrivateKey"}) {
            ObjectNode node = privateNode();
            node.remove(member);
            assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
        }
        ObjectNode extra = privateNode();
        extra.put("extra", "x");
        assertSuite(() -> KeyBundles.loadPrivateBundle(extra.toString()), Suite.INVALID_PRIVATE_KEY);
        ObjectNode publicKey = privateNode();
        publicKey.put("mlKem1024PublicKey", "x");
        assertSuite(() -> KeyBundles.loadPrivateBundle(publicKey.toString()), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_refusesAZeroScalar() throws Exception {
        for (String member : new String[] {"ecdhP384PrivateKey", "ecdsaP384PrivateKey"}) {
            ObjectNode node = privateNode();
            node.put(member, Bytes.b64u(new byte[48]));
            assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
        }
    }

    @Test
    void loadPrivateBundle_refusesAScalarEqualToOrAboveTheGroupOrder() throws Exception {
        byte[] above = GROUP_ORDER.clone();
        above[47] += 1;
        byte[] ones = new byte[48];
        Arrays.fill(ones, (byte) 0xff);
        for (String member : new String[] {"ecdhP384PrivateKey", "ecdsaP384PrivateKey"}) {
            for (byte[] scalar : new byte[][] {GROUP_ORDER, above, ones}) {
                ObjectNode node = privateNode();
                node.put(member, Bytes.b64u(scalar));
                assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
            }
        }
    }

    @Test
    void loadPrivateBundle_refusesEqualScalars() throws Exception {
        ObjectNode node = privateNode();
        node.put("ecdsaP384PrivateKey", node.get("ecdhP384PrivateKey").asText());
        node.remove("fingerprint");
        assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_refusesWrongSeedAndScalarLengths() throws Exception {
        String[] members = {"mlKem1024Seed", "ecdhP384PrivateKey", "mlDsa87Seed", "ecdsaP384PrivateKey"};
        int[] lengths = {Suite.ML_KEM_SEED, Suite.P384_SCALAR, Suite.ML_DSA_SEED, Suite.P384_SCALAR};
        for (int i = 0; i < members.length; i++) {
            byte[] value = Bytes.b64uStrict(privateNode().get(members[i]).asText(), lengths[i]);
            for (int length : new int[] {lengths[i] - 1, lengths[i] + 1, 0}) {
                ObjectNode node = privateNode();
                node.put(members[i], Bytes.b64u(Arrays.copyOf(value, length)));
                assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
            }
            ObjectNode padded = privateNode();
            padded.put(members[i], padded.get(members[i]).asText() + "=");
            assertSuite(() -> KeyBundles.loadPrivateBundle(padded.toString()), Suite.INVALID_PRIVATE_KEY);
            ObjectNode number = privateNode();
            number.put(members[i], 5);
            assertSuite(() -> KeyBundles.loadPrivateBundle(number.toString()), Suite.INVALID_PRIVATE_KEY);
        }
    }

    @Test
    void loadPrivateBundle_refusesAFingerprintThatIsNotTheDerivedOne() throws Exception {
        String other = KeyGenerator.generateKeyBundle().getPublicKeyFingerprint();
        ObjectNode node = privateNode();
        node.put("fingerprint", other);
        assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_refusesAMalformedFingerprintMember() throws Exception {
        String fingerprint = bundle.getPublicKeyFingerprint();
        for (String bad : new String[] {fingerprint.toUpperCase(), fingerprint.substring(1), fingerprint + "0", "",
            fingerprint.substring(0, 63) + "\n"}) {
            ObjectNode node = privateNode();
            node.put("fingerprint", bad);
            assertSuite(() -> KeyBundles.loadPrivateBundle(node.toString()), Suite.INVALID_PRIVATE_KEY);
        }
        ObjectNode number = privateNode();
        number.put("fingerprint", 5);
        assertSuite(() -> KeyBundles.loadPrivateBundle(number.toString()), Suite.INVALID_PRIVATE_KEY);
        ObjectNode nullValue = privateNode();
        nullValue.putNull("fingerprint");
        assertSuite(() -> KeyBundles.loadPrivateBundle(nullValue.toString()), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_loadsABundleWithoutAFingerprintMember() throws Exception {
        ObjectNode node = privateNode();
        node.remove("fingerprint");
        LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(node.toString());
        assertThat(loaded.getFingerprint()).isEqualTo(bundle.getPublicKeyFingerprint());
    }

    @Test
    void loadPrivateBundle_acceptsMembersInAnyOrderInCompactText() throws Exception {
        ObjectNode node = privateNode();
        ObjectNode reversed = MAPPER.createObjectNode();
        List<String> names = new ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        for (int i = names.size() - 1; i >= 0; i--) {
            reversed.set(names.get(i), node.get(names.get(i)));
        }
        assertThat(KeyBundles.loadPrivateBundle(reversed.toString()).getFingerprint())
                .isEqualTo(bundle.getPublicKeyFingerprint());
    }

    @Test
    void loadPrivateBundle_refusesATextWithADuplicateMember() {
        assertSuite(() -> KeyBundles.loadPrivateBundle(doubledSuiteText()), Suite.INVALID_PRIVATE_KEY);
        String escaped = bundle.getPrivateKeyBundle().replace("  \"suite\": \"CAPSARA-PQ1\",\n",
                "  \"suite\": \"CAPSARA-PQ1\",\n  \"s\\u0075ite\": \"CAPSARA-PQ1\",\n");
        assertSuite(() -> KeyBundles.loadPrivateBundle(escaped), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_reportsATruncatedTextWithAnEarlierDuplicateAsInvalid() {
        String doubled = doubledSuiteText();
        String truncated = doubled.substring(0, doubled.length() / 2);
        assertSuite(() -> KeyBundles.loadPrivateBundle(truncated), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_refusesTextNestedSixtyFiveDeep() {
        String deepArray = "[".repeat(65) + "]".repeat(65);
        assertSuite(() -> KeyBundles.loadPrivateBundle(deepArray), Suite.INVALID_PRIVATE_KEY);
        // The bundle object itself is one level, so a member nested 64 deep makes 65
        String deepMember = bundle.getPrivateKeyBundle().replace("\n}\n", ",\n  \"deep\": " + "[".repeat(64)
                + "]".repeat(64) + "\n}\n");
        assertSuite(() -> KeyBundles.loadPrivateBundle(deepMember), Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void loadPrivateBundle_refusesAnUnpairedSurrogateEscape() {
        String text = bundle.getPrivateKeyBundle().replace("CAPSARA-PQ1", "CAPSARA-PQ\\ud8001");
        assertSuite(() -> KeyBundles.loadPrivateBundle(text), Suite.INVALID_PRIVATE_KEY);
    }

    // ---- generation ----

    @Test
    void generate_givesDistinctKeysEachCall() {
        KeyBundles.Generated first = KeyBundles.generate();
        KeyBundles.Generated second = KeyBundles.generate();
        assertThat(first.getFingerprint()).isNotEqualTo(second.getFingerprint());
        assertThat(first.getPrivateKeyBundle()).isNotEqualTo(second.getPrivateKeyBundle());
        assertThat(first.getPublicKeys().getMlKem()).isNotEqualTo(second.getPublicKeys().getMlKem());
        assertThat(first.getPublicKeys().getEcdh()).isNotEqualTo(second.getPublicKeys().getEcdh());
        assertThat(first.getPublicKeys().getMlDsa()).isNotEqualTo(second.getPublicKeys().getMlDsa());
        assertThat(first.getPublicKeys().getEcdsa()).isNotEqualTo(second.getPublicKeys().getEcdsa());
    }

    @Test
    void generate_makesTheTwoP384KeysOfABundleDifferent() {
        KeyBundles.Generated generated = KeyBundles.generate();
        assertThat(generated.getPublicKeys().getEcdh()).isNotEqualTo(generated.getPublicKeys().getEcdsa());
        LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(generated.getPrivateKeyBundle());
        assertThat(loaded.getEcdhScalar()).isNotEqualTo(loaded.getEcdsaScalar());
        assertThat(loaded.getFingerprint()).isEqualTo(generated.getFingerprint());
    }

    @Test
    void generate_givesValidPublicKeysThatTheFingerprintMatches() {
        KeyBundles.Generated generated = KeyBundles.generate();
        RawPublic keys = generated.getPublicKeys();
        assertThat(KeyBundles.isValidP384Public(keys.getEcdh())).isTrue();
        assertThat(KeyBundles.isValidP384Public(keys.getEcdsa())).isTrue();
        assertThat(KeyBundles.fingerprintOf(keys)).isEqualTo(generated.getFingerprint());
    }
}
