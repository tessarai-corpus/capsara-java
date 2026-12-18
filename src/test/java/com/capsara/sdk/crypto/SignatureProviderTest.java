package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.RawPublic;
import com.capsara.sdk.internal.crypto.SignatureProvider;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.models.CapsaSignature;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignatureProviderTest {

    private static final String MESSAGE = "capsa_AAAAAAAAAAAAAAAAAAAAAA|3.0.0|1234|CAPSARA-PQ1|party_alice";
    private static final BigInteger GROUP_ORDER = new BigInteger(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16);

    private final LoadedPrivateKeyBundle signer = KeyBundles.loadPrivateBundle(
            KeyGenerator.generateKeyBundle().getPrivateKeyBundle());
    private final LoadedPrivateKeyBundle other = KeyBundles.loadPrivateBundle(
            KeyGenerator.generateKeyBundle().getPrivateKeyBundle());

    private static byte[] mlDsaOf(CapsaSignature[] signatures) {
        return Bytes.b64uStrict(signatures[0].getSignature(), Suite.ML_DSA_SIGNATURE);
    }

    private static byte[] ecdsaOf(CapsaSignature[] signatures) {
        return Bytes.b64uStrict(signatures[1].getSignature(), Suite.ECDSA_SIGNATURE);
    }

    private static boolean verify(String message, RawPublic keys, CapsaSignature[] signatures) {
        return SignatureProvider.verify(message, keys.getMlDsa(), keys.getEcdsa(), mlDsaOf(signatures),
                ecdsaOf(signatures));
    }

    @Test
    void sign_givesTheMlDsaSignatureThenTheEcdsaSignatureInWireForm() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        assertThat(signatures).hasSize(2);
        assertThat(signatures[0].getAlgorithm()).isEqualTo("ML-DSA-87");
        assertThat(signatures[1].getAlgorithm()).isEqualTo("ECDSA-P384-SHA384");
        assertThat(signatures[0].getSignature()).hasSize(6170).matches("[A-Za-z0-9_-]+");
        assertThat(signatures[1].getSignature()).hasSize(128).matches("[A-Za-z0-9_-]+");
        assertThat(mlDsaOf(signatures)).hasSize(4627);
        assertThat(ecdsaOf(signatures)).hasSize(96);
    }

    @Test
    void verify_acceptsTheSignaturesOfTheSameBundle() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        assertThat(verify(MESSAGE, signer.getPublicKeys(), signatures)).isTrue();
    }

    @Test
    void verify_acceptsAnEmptyAndANonAsciiMessage() {
        for (String message : new String[] {"", "caf\u00e9 \u4e2d\u6587 " + new String(Character.toChars(0x1F600))}) {
            CapsaSignature[] signatures = SignatureProvider.sign(message, signer);
            assertThat(verify(message, signer.getPublicKeys(), signatures)).isTrue();
        }
    }

    @Test
    void verify_refusesAMessageThatChangedByOneCharacter() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        assertThat(verify(MESSAGE + " ", signer.getPublicKeys(), signatures)).isFalse();
        assertThat(verify(MESSAGE.replace("alice", "alicf"), signer.getPublicKeys(), signatures)).isFalse();
        assertThat(verify("", signer.getPublicKeys(), signatures)).isFalse();
    }

    @Test
    void verify_refusesAnotherBundlesKeys() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        assertThat(verify(MESSAGE, other.getPublicKeys(), signatures)).isFalse();
    }

    @Test
    void verify_needsBothSignaturesToBeValid() {
        CapsaSignature[] mine = SignatureProvider.sign(MESSAGE, signer);
        CapsaSignature[] theirs = SignatureProvider.sign(MESSAGE, other);
        RawPublic keys = signer.getPublicKeys();
        // A valid ML-DSA signature beside an ECDSA signature of another key, and the other way round
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(), mlDsaOf(mine),
                ecdsaOf(theirs))).isFalse();
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(), mlDsaOf(theirs),
                ecdsaOf(mine))).isFalse();
    }

    @Test
    void verify_refusesACorruptedSignatureOfEitherKind() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        RawPublic keys = signer.getPublicKeys();
        byte[] mlDsa = mlDsaOf(signatures);
        byte[] ecdsa = ecdsaOf(signatures);
        byte[] badMlDsa = mlDsa.clone();
        badMlDsa[100] ^= 1;
        byte[] badEcdsa = ecdsa.clone();
        badEcdsa[10] ^= 1;
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(), badMlDsa, ecdsa)).isFalse();
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(), mlDsa, badEcdsa)).isFalse();
    }

    @Test
    void verify_returnsFalseForSignaturesOfTheWrongLengthWithoutThrowing() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        RawPublic keys = signer.getPublicKeys();
        byte[] mlDsa = mlDsaOf(signatures);
        byte[] ecdsa = ecdsaOf(signatures);
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(),
                Arrays.copyOf(mlDsa, mlDsa.length - 1), ecdsa)).isFalse();
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(), mlDsa,
                Arrays.copyOf(ecdsa, 95))).isFalse();
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(), new byte[0],
                new byte[0])).isFalse();
    }

    @Test
    void verify_acceptsAHighOrLowSInTheEcdsaSignature() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        RawPublic keys = signer.getPublicKeys();
        byte[] ecdsa = ecdsaOf(signatures);
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(ecdsa, 48, 96));
        byte[] flipped = ecdsa.clone();
        byte[] mirrored = GROUP_ORDER.subtract(s).toByteArray();
        Arrays.fill(flipped, 48, 96, (byte) 0);
        int copy = Math.min(mirrored.length, 48);
        System.arraycopy(mirrored, mirrored.length - copy, flipped, 96 - copy, copy);
        assertThat(flipped).isNotEqualTo(ecdsa);
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdsa(), mlDsaOf(signatures),
                flipped)).isTrue();
    }

    @Test
    void verify_doesNotAcceptTheEcdhKeyInPlaceOfTheEcdsaKey() {
        CapsaSignature[] signatures = SignatureProvider.sign(MESSAGE, signer);
        RawPublic keys = signer.getPublicKeys();
        assertThat(SignatureProvider.verify(MESSAGE, keys.getMlDsa(), keys.getEcdh(), mlDsaOf(signatures),
                ecdsaOf(signatures))).isFalse();
    }

    @Test
    void sign_refusesAMessageWithALoneSurrogate() {
        assertThatThrownBy(() -> SignatureProvider.sign("a\ud800b", signer))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SignatureProvider.verify("a\ud800b", signer.getPublicKeys().getMlDsa(),
                signer.getPublicKeys().getEcdsa(), new byte[Suite.ML_DSA_SIGNATURE],
                new byte[Suite.ECDSA_SIGNATURE])).isInstanceOf(IllegalArgumentException.class);
    }
}
