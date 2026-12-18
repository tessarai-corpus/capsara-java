package com.capsara.sdk.models;

/** Options of {@link com.capsara.sdk.CapsaraClient#verifyCapsa}. */
public final class VerifyCapsaOptions {

    private ExpectedCreatorKey expectedCreatorKey;

    /**
     * The creator key the capsa must have been signed with, or null to expect no particular key.
     *
     * @return the expected key
     */
    public ExpectedCreatorKey getExpectedCreatorKey() {
        return expectedCreatorKey;
    }

    /**
     * Sets the creator key the capsa must have been signed with. A capsa signed with any other key is
     * refused with FINGERPRINT_MISMATCH.
     *
     * @param expectedCreatorKey the expected key
     */
    public void setExpectedCreatorKey(ExpectedCreatorKey expectedCreatorKey) {
        this.expectedCreatorKey = expectedCreatorKey;
    }
}
