package com.capsara.sdk.internal.json;

/**
 * Reads a test fixture file as strict JSON with a nesting limit above the SDK's, because the file holds texts
 * that test that limit. It lives in this package to use the reader's package-private overload, so the SDK's
 * public {@code parse} keeps its limit of {@link StrictJson#MAX_DEPTH}.
 */
public final class FixtureJson {

    private static final int FIXTURE_DEPTH = 1000;

    private FixtureJson() {
    }

    /**
     * Parse a fixture file's text.
     *
     * @param text the file's text
     * @return the value, in the types {@link StrictJson#parse(String)} gives
     */
    public static Object parse(String text) {
        return StrictJson.parse(text, FIXTURE_DEPTH).value();
    }
}
