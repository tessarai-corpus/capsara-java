package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.PrivateKeyRing;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.models.GeneratedKeyBundle;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PrivateKeyRingTest {

    private final GeneratedKeyBundle current = KeyGenerator.generateKeyBundle();
    private final GeneratedKeyBundle older = KeyGenerator.generateKeyBundle();
    private final GeneratedKeyBundle oldest = KeyGenerator.generateKeyBundle();

    private static void assertSuite(ThrowingCallable call, String code) {
        assertThatThrownBy(call).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getCode()).isEqualTo(code));
    }

    private static LoadedPrivateKeyBundle load(GeneratedKeyBundle bundle) {
        return KeyBundles.loadPrivateBundle(bundle.getPrivateKeyBundle());
    }

    @Test
    void constructor_refusesNoCurrentBundle() {
        assertSuite(() -> new PrivateKeyRing(null, null), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> new PrivateKeyRing(null, Collections.singletonList(load(older))),
                Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void constructor_acceptsNullAndEmptyEarlierBundles() {
        assertThat(new PrivateKeyRing(load(current), null).getPreviousKeys()).isEmpty();
        assertThat(new PrivateKeyRing(load(current), new ArrayList<>()).getPreviousKeys()).isEmpty();
    }

    @Test
    void selectFor_returnsTheCurrentBundleForItsFingerprint() {
        LoadedPrivateKeyBundle currentKey = load(current);
        PrivateKeyRing ring = new PrivateKeyRing(currentKey, Collections.singletonList(load(older)));
        assertThat(ring.selectFor(current.getPublicKeyFingerprint())).isSameAs(currentKey);
        assertThat(ring.getCurrentKey()).isSameAs(currentKey);
    }

    @Test
    void selectFor_returnsAnEarlierBundleForItsFingerprint() {
        LoadedPrivateKeyBundle olderKey = load(older);
        LoadedPrivateKeyBundle oldestKey = load(oldest);
        PrivateKeyRing ring = new PrivateKeyRing(load(current), Arrays.asList(olderKey, oldestKey));
        assertThat(ring.selectFor(older.getPublicKeyFingerprint())).isSameAs(olderKey);
        assertThat(ring.selectFor(oldest.getPublicKeyFingerprint())).isSameAs(oldestKey);
    }

    @Test
    void selectFor_returnsNullWhenNoBundleHasTheFingerprint() {
        PrivateKeyRing ring = new PrivateKeyRing(load(current), Collections.singletonList(load(older)));
        assertThat(ring.selectFor(oldest.getPublicKeyFingerprint())).isNull();
        assertThat(ring.selectFor("0".repeat(64))).isNull();
        assertThat(ring.selectFor("")).isNull();
        assertThat(ring.selectFor(null)).isNull();
    }

    @Test
    void selectFor_prefersTheCurrentBundleThenTheFirstEarlierOne() {
        LoadedPrivateKeyBundle currentKey = load(current);
        LoadedPrivateKeyBundle sameAsCurrent = load(current);
        LoadedPrivateKeyBundle firstOlder = load(older);
        LoadedPrivateKeyBundle secondOlder = load(older);
        PrivateKeyRing ring = new PrivateKeyRing(currentKey, Arrays.asList(sameAsCurrent, firstOlder, secondOlder));
        assertThat(ring.selectFor(current.getPublicKeyFingerprint())).isSameAs(currentKey);
        assertThat(ring.selectFor(older.getPublicKeyFingerprint())).isSameAs(firstOlder);
    }

    @Test
    void selectFor_doesNotMatchAFingerprintInTheWrongCase() {
        PrivateKeyRing ring = new PrivateKeyRing(load(current), null);
        assertThat(ring.selectFor(current.getPublicKeyFingerprint().toUpperCase())).isNull();
    }

    @Test
    void getPreviousKeys_isACopyThatCannotBeChanged() {
        List<LoadedPrivateKeyBundle> previous = new ArrayList<>();
        previous.add(load(older));
        PrivateKeyRing ring = new PrivateKeyRing(load(current), previous);
        previous.add(load(oldest));
        assertThat(ring.getPreviousKeys()).hasSize(1);
        assertThatThrownBy(() -> ring.getPreviousKeys().add(load(oldest)))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void load_readsTheCurrentAndEarlierBundleTexts() {
        PrivateKeyRing ring = PrivateKeyRing.load(current.getPrivateKeyBundle(),
                Arrays.asList(older.getPrivateKeyBundle(), oldest.getPrivateKeyBundle()));
        assertThat(ring.getCurrentKey().getFingerprint()).isEqualTo(current.getPublicKeyFingerprint());
        assertThat(ring.getPreviousKeys()).hasSize(2);
        assertThat(ring.selectFor(older.getPublicKeyFingerprint())).isNotNull();
        assertThat(ring.selectFor(oldest.getPublicKeyFingerprint())).isNotNull();
    }

    @Test
    void load_acceptsNoEarlierBundles() {
        assertThat(PrivateKeyRing.load(current.getPrivateKeyBundle(), null).getPreviousKeys()).isEmpty();
        assertThat(PrivateKeyRing.load(current.getPrivateKeyBundle(), new ArrayList<>()).getPreviousKeys())
                .isEmpty();
    }

    @Test
    void load_refusesAnInvalidCurrentBundle() {
        assertSuite(() -> PrivateKeyRing.load("not a bundle", null), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> PrivateKeyRing.load(null, null), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> PrivateKeyRing.load("", Collections.singletonList(older.getPrivateKeyBundle())),
                Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void load_refusesAnInvalidEarlierBundle() {
        assertSuite(() -> PrivateKeyRing.load(current.getPrivateKeyBundle(), Arrays.asList(
                older.getPrivateKeyBundle(), "{}")), Suite.INVALID_PRIVATE_KEY);
        assertSuite(() -> PrivateKeyRing.load(current.getPrivateKeyBundle(), Collections.singletonList(null)),
                Suite.INVALID_PRIVATE_KEY);
    }

    @Test
    void zero_overwritesEveryBundleOfTheRing() {
        PrivateKeyRing ring = PrivateKeyRing.load(current.getPrivateKeyBundle(),
                Collections.singletonList(older.getPrivateKeyBundle()));
        ring.zero();
        assertThat(ring.getCurrentKey().getMlKemSeed()).containsOnly(0);
        assertThat(ring.getCurrentKey().getEcdhScalar()).containsOnly(0);
        assertThat(ring.getCurrentKey().getMlDsaSeed()).containsOnly(0);
        assertThat(ring.getCurrentKey().getEcdsaScalar()).containsOnly(0);
        LoadedPrivateKeyBundle previous = ring.getPreviousKeys().get(0);
        assertThat(previous.getMlKemSeed()).containsOnly(0);
        assertThat(previous.getEcdhScalar()).containsOnly(0);
        assertThat(previous.getMlDsaSeed()).containsOnly(0);
        assertThat(previous.getEcdsaScalar()).containsOnly(0);
    }
}
