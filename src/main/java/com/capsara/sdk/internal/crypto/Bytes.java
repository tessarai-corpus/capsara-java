package com.capsara.sdk.internal.crypto;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;

/** Byte and encoding helpers of the CAPSARA-PQ1 suite: concatenation, length prefixes, hex and strict base64url. */
public final class Bytes {

    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();
    private static final Pattern LOWER_HEX = Pattern.compile("(?:[0-9a-f]{2})*");
    private static final Pattern BASE64URL_ALPHABET = Pattern.compile("[A-Za-z0-9_-]*");
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    /** The largest integer every implementation represents exactly: 2^53 - 1. */
    public static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;

    private Bytes() {
    }

    /** Concatenate byte strings. */
    public static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        byte[] out = new byte[length];
        int at = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, at, part.length);
            at += part.length;
        }
        return out;
    }

    /** Lowercase hex, two characters per byte. */
    public static String hex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xFF;
            out[i * 2] = HEX_CHARS[value >>> 4];
            out[i * 2 + 1] = HEX_CHARS[value & 0x0F];
        }
        return new String(out);
    }

    /**
     * Decode lowercase hex.
     *
     * @param text an even number of the characters 0-9 and a-f
     * @return the decoded bytes
     * @throws IllegalArgumentException for anything else, uppercase included
     */
    public static byte[] unhex(String text) {
        if (text == null || !LOWER_HEX.matcher(text).matches()) {
            throw new IllegalArgumentException("not lowercase hex");
        }
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) ((Character.digit(text.charAt(i * 2), 16) << 4)
                    | Character.digit(text.charAt(i * 2 + 1), 16));
        }
        return out;
    }

    /**
     * UTF-8 bytes of a string.
     *
     * @param text a well-formed string
     * @return its UTF-8 encoding, with no byte order mark
     * @throws IllegalArgumentException if the string holds an unpaired surrogate, which has no UTF-8 encoding
     */
    public static byte[] utf8(String text) {
        for (int i = 0; i < text.length(); i++) {
            char unit = text.charAt(i);
            if (Character.isHighSurrogate(unit) && i + 1 < text.length()
                    && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(unit)) {
                throw new IllegalArgumentException("the string is not well-formed Unicode");
            }
        }
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** Base64url without padding. */
    public static String b64u(byte[] bytes) {
        return ENCODER.encodeToString(bytes);
    }

    private static byte[] b64uDecode(Object value) {
        if (!(value instanceof String)) {
            return null;
        }
        String text = (String) value;
        if (!BASE64URL_ALPHABET.matcher(text).matches() || text.length() % 4 == 1) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = DECODER.decode(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
        // SECURITY: decoders differ in what they tolerate, so the text must be exactly what encoding
        // the decoded bytes gives back; unused trailing bits that are not zero fail here
        return ENCODER.encodeToString(bytes).equals(text) ? bytes : null;
    }

    /**
     * Strict base64url decode of a value that must have an exact length.
     *
     * @param value          the value to decode; anything but a string is refused
     * @param requiredLength the exact decoded length in bytes
     * @return the decoded bytes, or null when the value is not canonical unpadded base64url of that length
     */
    public static byte[] b64uStrict(Object value, int requiredLength) {
        byte[] bytes = b64uDecode(value);
        return bytes != null && bytes.length == requiredLength ? bytes : null;
    }

    /**
     * Strict base64url decode of a value of at least a given length.
     *
     * @param value         the value to decode; anything but a string is refused
     * @param minimumLength the least decoded length in bytes
     * @return the decoded bytes, or null when the value is not canonical unpadded base64url of that length
     */
    public static byte[] b64uStrictAny(Object value, int minimumLength) {
        byte[] bytes = b64uDecode(value);
        return bytes != null && bytes.length >= minimumLength ? bytes : null;
    }

    /** One byte holding an integer from 0 to 255. */
    public static byte[] u8(int value) {
        if (value < 0 || value > 0xFF) {
            throw new IllegalArgumentException("U8 out of range");
        }
        return new byte[] {(byte) value};
    }

    /** Two bytes, big-endian, holding an integer from 0 to 65535. */
    public static byte[] u16(int value) {
        if (value < 0 || value > 0xFFFF) {
            throw new IllegalArgumentException("U16 out of range");
        }
        return new byte[] {(byte) (value >>> 8), (byte) value};
    }

    /** Eight bytes, big-endian, holding an integer from 0 to 2^53 - 1. */
    public static byte[] u64(long value) {
        if (value < 0 || value > MAX_SAFE_INTEGER) {
            throw new IllegalArgumentException("U64 out of range");
        }
        byte[] out = new byte[8];
        for (int i = 7; i >= 0; i--) {
            out[i] = (byte) value;
            value >>>= 8;
        }
        return out;
    }

    /** A byte string behind its two-byte big-endian length. */
    public static byte[] lp16(byte[] bytes) {
        return concat(u16(bytes.length), bytes);
    }

    /**
     * Encode a list of strings so that the order of its items does not matter.
     *
     * @param items the strings, in any order
     * @return the item count, then each item length-prefixed, in ascending order of the items' UTF-8 bytes
     */
    public static byte[] list(List<String> items) {
        List<byte[]> encoded = new ArrayList<>();
        for (String item : items) {
            encoded.add(utf8(item));
        }
        // The sort is on the encoded bytes as unsigned values, never on locale or UTF-16 order
        encoded.sort(Arrays::compareUnsigned);
        byte[][] parts = new byte[encoded.size() + 1][];
        parts[0] = u16(encoded.size());
        for (int i = 0; i < encoded.size(); i++) {
            parts[i + 1] = lp16(encoded.get(i));
        }
        return concat(parts);
    }

    /** Overwrite secret bytes that are no longer needed. */
    public static void zero(byte[]... buffers) {
        for (byte[] buffer : buffers) {
            if (buffer != null) {
                Arrays.fill(buffer, (byte) 0);
            }
        }
    }
}
