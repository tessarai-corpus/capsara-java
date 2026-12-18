package com.capsara.sdk.crypto;

import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.KeyWrap;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.RawPublic;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.models.GeneratedKeyBundle;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeyWrapTest {

    private static final String CAPSA_ID = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
    private static final String PARTY = "party_alice";

    private final GeneratedKeyBundle generated = KeyGenerator.generateKeyBundle();
    private final LoadedPrivateKeyBundle receiver = KeyBundles.loadPrivateBundle(generated.getPrivateKeyBundle());
    private final RawPublic receiverPublic = receiver.getPublicKeys();

    private static void assertSuite(ThrowingCallable call, String code) {
        assertThatThrownBy(call).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getCode()).isEqualTo(code));
    }

    private String fingerprint() {
        return generated.getPublicKeyFingerprint();
    }

    // ---- key encapsulation ----

    @Test
    void encapsulate_decapsulate_agreeOnTheSecret() {
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(receiverPublic);
        assertThat(encapsulation.getKemCiphertext()).hasSize(Suite.KEM_CIPHERTEXT);
        assertThat(encapsulation.getSharedSecret()).hasSize(32);
        assertThat(KeyWrap.decapsulate(receiver, encapsulation.getKemCiphertext()))
                .isEqualTo(encapsulation.getSharedSecret());
    }

    @Test
    void encapsulate_usesFreshRandomnessEachTime() {
        KeyWrap.Encapsulation first = KeyWrap.encapsulate(receiverPublic);
        KeyWrap.Encapsulation second = KeyWrap.encapsulate(receiverPublic);
        assertThat(first.getKemCiphertext()).isNotEqualTo(second.getKemCiphertext());
        assertThat(first.getSharedSecret()).isNotEqualTo(second.getSharedSecret());
        byte[] firstEphemeral = Arrays.copyOfRange(first.getKemCiphertext(), Suite.ML_KEM_CIPHERTEXT,
                Suite.KEM_CIPHERTEXT);
        byte[] secondEphemeral = Arrays.copyOfRange(second.getKemCiphertext(), Suite.ML_KEM_CIPHERTEXT,
                Suite.KEM_CIPHERTEXT);
        assertThat(firstEphemeral).isNotEqualTo(secondEphemeral);
    }

    @Test
    void encapsulate_endsWithAValidEphemeralPoint() {
        byte[] ciphertext = KeyWrap.encapsulate(receiverPublic).getKemCiphertext();
        byte[] point = Arrays.copyOfRange(ciphertext, Suite.ML_KEM_CIPHERTEXT, Suite.KEM_CIPHERTEXT);
        assertThat(point[0]).isEqualTo((byte) 4);
        assertThat(KeyBundles.isValidP384Public(point)).isTrue();
    }

    @Test
    void decapsulate_refusesACiphertextOfTheWrongLength() {
        byte[] ciphertext = KeyWrap.encapsulate(receiverPublic).getKemCiphertext();
        for (int length : new int[] {0, Suite.ML_KEM_CIPHERTEXT, Suite.KEM_CIPHERTEXT - 1,
            Suite.KEM_CIPHERTEXT + 1}) {
            byte[] changed = Arrays.copyOf(ciphertext, length);
            assertSuite(() -> KeyWrap.decapsulate(receiver, changed), Suite.INVALID_KEM_CIPHERTEXT);
        }
    }

    @Test
    void decapsulate_refusesAnEphemeralPointThatIsNotValid() {
        byte[] ciphertext = KeyWrap.encapsulate(receiverPublic).getKemCiphertext();
        byte[] offCurve = ciphertext.clone();
        offCurve[Suite.KEM_CIPHERTEXT - 1] ^= 1;
        assertSuite(() -> KeyWrap.decapsulate(receiver, offCurve), Suite.INVALID_KEM_CIPHERTEXT);
        byte[] compressed = ciphertext.clone();
        compressed[Suite.ML_KEM_CIPHERTEXT] = 2;
        assertSuite(() -> KeyWrap.decapsulate(receiver, compressed), Suite.INVALID_KEM_CIPHERTEXT);
        byte[] zeroPoint = ciphertext.clone();
        Arrays.fill(zeroPoint, Suite.ML_KEM_CIPHERTEXT, Suite.KEM_CIPHERTEXT, (byte) 0);
        assertSuite(() -> KeyWrap.decapsulate(receiver, zeroPoint), Suite.INVALID_KEM_CIPHERTEXT);
    }

    @Test
    void decapsulate_withAChangedMlKemByteGivesAnotherSecretNotAnError() {
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(receiverPublic);
        for (int index : new int[] {0, 100, Suite.ML_KEM_CIPHERTEXT - 1}) {
            byte[] changed = encapsulation.getKemCiphertext().clone();
            changed[index] ^= 1;
            byte[] secret = KeyWrap.decapsulate(receiver, changed);
            assertThat(secret).hasSize(32).isNotEqualTo(encapsulation.getSharedSecret());
        }
    }

    @Test
    void decapsulate_withAnotherBundleGivesAnotherSecret() {
        LoadedPrivateKeyBundle other = KeyBundles.loadPrivateBundle(
                KeyGenerator.generateKeyBundle().getPrivateKeyBundle());
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(receiverPublic);
        assertThat(KeyWrap.decapsulate(other, encapsulation.getKemCiphertext()))
                .isNotEqualTo(encapsulation.getSharedSecret());
    }

    @Test
    void combine_hashesTheFourFieldsAndRefusesAWrongLength() {
        byte[] ssPq = TestHelpers.randomBytes(32);
        byte[] ssT = TestHelpers.randomBytes(48);
        byte[] ctT = receiverPublic.getEcdh();
        byte[] ekT = receiverPublic.getEcdsa();
        byte[] combined = KeyWrap.combine(ssPq, ssT, ctT, ekT);
        assertThat(combined).hasSize(32).isEqualTo(KeyWrap.combine(ssPq, ssT, ctT, ekT));
        assertThat(KeyWrap.combine(TestHelpers.randomBytes(32), ssT, ctT, ekT)).isNotEqualTo(combined);
        assertThat(KeyWrap.combine(ssPq, ssT, ekT, ctT)).isNotEqualTo(combined);
        assertThatThrownBy(() -> KeyWrap.combine(new byte[31], ssT, ctT, ekT))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyWrap.combine(ssPq, new byte[47], ctT, ekT))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyWrap.combine(ssPq, ssT, new byte[96], ekT))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyWrap.combine(ssPq, ssT, ctT, new byte[98]))
                .isInstanceOf(IllegalArgumentException.class);
    }

    // ---- binding and wrap ----

    @Test
    void wrapBinding_isTheSuiteTheCapsaThePartyAndTheFingerprintBehindLengthPrefixes() {
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] expected = Bytes.concat(
                Bytes.lp16(Bytes.utf8("CAPSARA-PQ1")),
                Bytes.lp16(Bytes.utf8(CAPSA_ID)),
                Bytes.lp16(Bytes.utf8(PARTY)),
                Bytes.lp16(Bytes.unhex(fingerprint())));
        assertThat(binding).isEqualTo(expected);
    }

    @Test
    void wrapBinding_dependsOnTheCapsaThePartyAndTheFingerprint() {
        byte[] base = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        assertThat(KeyWrap.wrapBinding("capsa_BBBBBBBBBBBBBBBBBBBBBB", PARTY, fingerprint())).isNotEqualTo(base);
        assertThat(KeyWrap.wrapBinding(CAPSA_ID, "party_bob", fingerprint())).isNotEqualTo(base);
        assertThat(KeyWrap.wrapBinding(CAPSA_ID, PARTY, "0".repeat(64))).isNotEqualTo(base);
    }

    @Test
    void wrapBinding_refusesAFingerprintThatIsNotLowercaseHexOfThirtyTwoBytes() {
        assertThatThrownBy(() -> KeyWrap.wrapBinding(CAPSA_ID, PARTY, "0".repeat(62)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyWrap.wrapBinding(CAPSA_ID, PARTY, "0".repeat(66)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyWrap.wrapBinding(CAPSA_ID, PARTY, "A".repeat(64)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void deriveWrapKey_isThirtyTwoBytesAndDependsOnTheSecretAndTheBinding() {
        byte[] secret = TestHelpers.randomBytes(32);
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] key = KeyWrap.deriveWrapKey(secret, binding);
        assertThat(key).hasSize(32).isEqualTo(KeyWrap.deriveWrapKey(secret, binding));
        assertThat(KeyWrap.deriveWrapKey(TestHelpers.randomBytes(32), binding)).isNotEqualTo(key);
        assertThat(KeyWrap.deriveWrapKey(secret, KeyWrap.wrapBinding(CAPSA_ID, "party_bob", fingerprint())))
                .isNotEqualTo(key);
    }

    @Test
    void wrapMasterKey_unwrapMasterKey_roundTrip() {
        byte[] wrapKey = TestHelpers.randomBytes(32);
        byte[] iv = TestHelpers.generateTestIV();
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] masterKey = TestHelpers.generateTestMasterKey();
        byte[] wrapped = KeyWrap.wrapMasterKey(wrapKey, iv, binding, masterKey);
        assertThat(wrapped).hasSize(Suite.ENCRYPTED_KEY);
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv, binding, wrapped)).isEqualTo(masterKey);
    }

    @Test
    void wrapMasterKey_refusesAMasterKeyThatIsNot32Bytes() {
        byte[] wrapKey = TestHelpers.randomBytes(32);
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        assertThatThrownBy(() -> KeyWrap.wrapMasterKey(wrapKey, TestHelpers.generateTestIV(), binding,
                new byte[31])).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void unwrapMasterKey_returnsNullWhenTheTagDoesNotVerify() {
        byte[] wrapKey = TestHelpers.randomBytes(32);
        byte[] iv = TestHelpers.generateTestIV();
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] wrapped = KeyWrap.wrapMasterKey(wrapKey, iv, binding, TestHelpers.generateTestMasterKey());

        byte[] flippedTag = wrapped.clone();
        flippedTag[47] ^= 1;
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv, binding, flippedTag)).isNull();
        byte[] flippedBody = wrapped.clone();
        flippedBody[0] ^= 1;
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv, binding, flippedBody)).isNull();
        assertThat(KeyWrap.unwrapMasterKey(TestHelpers.randomBytes(32), iv, binding, wrapped)).isNull();
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, TestHelpers.generateTestIV(), binding, wrapped)).isNull();
    }

    @Test
    void unwrapMasterKey_returnsNullForAWrappedKeyOfTheWrongLength() {
        byte[] wrapKey = TestHelpers.randomBytes(32);
        byte[] iv = TestHelpers.generateTestIV();
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] wrapped = KeyWrap.wrapMasterKey(wrapKey, iv, binding, TestHelpers.generateTestMasterKey());
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv, binding, Arrays.copyOf(wrapped, 47))).isNull();
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv, binding, Arrays.copyOf(wrapped, 49))).isNull();
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv, binding, new byte[0])).isNull();
    }

    @Test
    void unwrapMasterKey_failsWhenTheCapsaThePartyOrTheFingerprintIsNotTheBoundOne() {
        byte[] wrapKey = TestHelpers.randomBytes(32);
        byte[] iv = TestHelpers.generateTestIV();
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] wrapped = KeyWrap.wrapMasterKey(wrapKey, iv, binding, TestHelpers.generateTestMasterKey());
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv,
                KeyWrap.wrapBinding("capsa_BBBBBBBBBBBBBBBBBBBBBB", PARTY, fingerprint()), wrapped)).isNull();
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv,
                KeyWrap.wrapBinding(CAPSA_ID, "party_bob", fingerprint()), wrapped)).isNull();
        assertThat(KeyWrap.unwrapMasterKey(wrapKey, iv,
                KeyWrap.wrapBinding(CAPSA_ID, PARTY, "1".repeat(64)), wrapped)).isNull();
    }

    @Test
    void entryRoundTrip_throughEncapsulationAndTheDecryptorsUnwrap() {
        byte[] masterKey = TestHelpers.generateTestMasterKey();
        byte[] iv = TestHelpers.generateTestIV();
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(receiverPublic);
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] wrapped = KeyWrap.wrapMasterKey(KeyWrap.deriveWrapKey(encapsulation.getSharedSecret(), binding), iv,
                binding, masterKey);

        byte[] opened = CapsaDecryptor.unwrapEntry(CAPSA_ID, PARTY, fingerprint(), encapsulation.getKemCiphertext(),
                iv, wrapped, receiver);
        assertThat(opened).isEqualTo(masterKey);
        assertSuite(() -> CapsaDecryptor.unwrapEntry(CAPSA_ID, "party_bob", fingerprint(),
                encapsulation.getKemCiphertext(), iv, wrapped, receiver), Suite.KEY_DECRYPTION_FAILED);
    }

    @Test
    void entryRoundTrip_aChangedMlKemByteFailsTheUnwrap() {
        byte[] masterKey = TestHelpers.generateTestMasterKey();
        byte[] iv = TestHelpers.generateTestIV();
        KeyWrap.Encapsulation encapsulation = KeyWrap.encapsulate(receiverPublic);
        byte[] binding = KeyWrap.wrapBinding(CAPSA_ID, PARTY, fingerprint());
        byte[] wrapped = KeyWrap.wrapMasterKey(KeyWrap.deriveWrapKey(encapsulation.getSharedSecret(), binding), iv,
                binding, masterKey);
        byte[] changed = encapsulation.getKemCiphertext().clone();
        changed[10] ^= 1;
        assertSuite(() -> CapsaDecryptor.unwrapEntry(CAPSA_ID, PARTY, fingerprint(), changed, iv, wrapped, receiver),
                Suite.KEY_DECRYPTION_FAILED);
    }

    // ---- key commitment ----

    @Test
    void keyCommitmentOf_isSixtyFourLowercaseHexCharactersAndDeterministic() {
        byte[] masterKey = TestHelpers.generateTestMasterKey();
        String commitment = KeyWrap.keyCommitmentOf(masterKey, CAPSA_ID);
        assertThat(commitment).matches("[a-f0-9]{64}").isEqualTo(KeyWrap.keyCommitmentOf(masterKey, CAPSA_ID));
    }

    @Test
    void keyCommitmentOf_isBoundToTheCapsaAndTheKey() {
        byte[] masterKey = TestHelpers.generateTestMasterKey();
        String commitment = KeyWrap.keyCommitmentOf(masterKey, CAPSA_ID);
        assertThat(KeyWrap.keyCommitmentOf(masterKey, "capsa_BBBBBBBBBBBBBBBBBBBBBB")).isNotEqualTo(commitment);
        assertThat(KeyWrap.keyCommitmentOf(TestHelpers.generateTestMasterKey(), CAPSA_ID)).isNotEqualTo(commitment);
    }

    @Test
    void keyCommitmentOf_refusesAMasterKeyThatIsNot32Bytes() {
        assertThatThrownBy(() -> KeyWrap.keyCommitmentOf(new byte[16], CAPSA_ID))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void keyCommitmentMatches_acceptsTheRightKeyAndDetectsEveryMismatch() {
        byte[] masterKey = TestHelpers.generateTestMasterKey();
        String commitment = KeyWrap.keyCommitmentOf(masterKey, CAPSA_ID);
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, commitment)).isTrue();
        assertThat(KeyWrap.keyCommitmentMatches(TestHelpers.generateTestMasterKey(), CAPSA_ID, commitment)).isFalse();
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, "capsa_BBBBBBBBBBBBBBBBBBBBBB", commitment)).isFalse();
        String flipped = (commitment.charAt(0) == '0' ? "1" : "0") + commitment.substring(1);
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, flipped)).isFalse();
    }

    @Test
    void keyCommitmentMatches_refusesAStatedValueThatIsNotLowercaseHex() {
        byte[] masterKey = TestHelpers.generateTestMasterKey();
        String commitment = KeyWrap.keyCommitmentOf(masterKey, CAPSA_ID);
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, commitment.toUpperCase())).isFalse();
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, commitment.substring(1))).isFalse();
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, commitment + "0")).isFalse();
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, commitment + "\n")).isFalse();
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, "")).isFalse();
        assertThat(KeyWrap.keyCommitmentMatches(masterKey, CAPSA_ID, null)).isFalse();
    }
}
