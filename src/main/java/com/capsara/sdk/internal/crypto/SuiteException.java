package com.capsara.sdk.internal.crypto;

/**
 * A failure of a CAPSARA-PQ1 rule. The message is the fixed caller-facing text for the code, the same in
 * every SDK; the detail says what was wrong, for logs and tests, and is never shown to a caller.
 */
public final class SuiteException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String code;
    private final String detail;
    private String fingerprint;

    /** A failure with the standard message of its code. */
    public SuiteException(String code, String detail) {
        this(code, detail, Suite.messageFor(code));
    }

    /**
     * A failure with a message of its own.
     *
     * @param code    the error code
     * @param detail  what was wrong, for logs and tests
     * @param message the caller-facing message
     */
    public SuiteException(String code, String detail, String message) {
        super(message);
        this.code = code;
        this.detail = detail;
    }

    public String getCode() {
        return code;
    }

    public String getDetail() {
        return detail;
    }

    /**
     * Name the key fingerprint this failure is about, for the details of the error a caller sees.
     *
     * @param value the fingerprint of the caller's keychain entry
     * @return this exception
     */
    public SuiteException withFingerprint(String value) {
        this.fingerprint = value;
        return this;
    }

    /** The fingerprint this failure is about, or null when it has none. */
    public String getFingerprint() {
        return fingerprint;
    }
}
