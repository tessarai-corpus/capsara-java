package com.capsara.sdk.internal.crypto;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A failure of a CAPSARA-PQ1 rule. The message is the fixed caller-facing text for the code, the same in
 * every SDK; the detail says what was wrong, for logs and tests, and is never shown to a caller.
 */
public final class SuiteException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String code;
    private final String detail;
    private String fingerprint;
    private final Map<String, String> details = new LinkedHashMap<>();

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

    /**
     * Add a member to the details of the error a caller sees.
     *
     * @param name  the member name
     * @param value its value
     * @return this exception
     */
    public SuiteException withDetail(String name, String value) {
        details.put(name, value);
        return this;
    }

    /** The members this failure adds to the details of the error a caller sees; empty when it adds none. */
    public Map<String, String> getDetails() {
        return details;
    }
}
