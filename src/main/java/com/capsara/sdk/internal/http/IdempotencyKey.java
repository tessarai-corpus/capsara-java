package com.capsara.sdk.internal.http;

import java.security.SecureRandom;
import java.util.Base64;

/** The Idempotency-Key that makes a resent request safe: the token refresh and the audit entry carry one. */
public final class IdempotencyKey {

    /** The header that lets the server answer a resent request again rather than act on it twice. */
    public static final String HEADER = "Idempotency-Key";

    private static final SecureRandom RANDOM = new SecureRandom();

    private IdempotencyKey() {
    }

    /**
     * A new key for one logical call: 16 random bytes in base64url with no padding, 22 characters. Every resend
     * of that call carries the same key, and the next call gets a new one.
     *
     * @return the key
     */
    public static String newKey() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
