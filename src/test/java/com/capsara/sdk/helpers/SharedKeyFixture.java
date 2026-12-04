package com.capsara.sdk.helpers;

import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.models.GeneratedKeyBundle;

/** Shared key bundle fixtures for tests: three independent bundles, each generated once and reused. */
public final class SharedKeyFixture {

    private static final GeneratedKeyBundle PRIMARY = KeyGenerator.generateKeyBundle();
    private static final GeneratedKeyBundle SECONDARY = KeyGenerator.generateKeyBundle();
    private static final GeneratedKeyBundle TERTIARY = KeyGenerator.generateKeyBundle();

    private SharedKeyFixture() {
        // Utility class
    }

    /** The primary test key bundle. */
    public static GeneratedKeyBundle getPrimaryKeyBundle() {
        return PRIMARY;
    }

    /** The secondary test key bundle. */
    public static GeneratedKeyBundle getSecondaryKeyBundle() {
        return SECONDARY;
    }

    /** The tertiary test key bundle. */
    public static GeneratedKeyBundle getTertiaryKeyBundle() {
        return TERTIARY;
    }
}
