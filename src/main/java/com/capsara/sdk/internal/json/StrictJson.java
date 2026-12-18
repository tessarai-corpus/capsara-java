package com.capsara.sdk.internal.json;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A JSON parser for text whose every member matters: capsas, key bundles and the responses that carry them.
 *
 * <p>It reads the whole text as exactly one JSON value, nested at most {@link #MAX_DEPTH} levels, and reports
 * the two faults an ordinary parser hides: a member name that appears twice in one object, and a member name
 * or string value with an unpaired surrogate. Objects become {@link Map}, arrays {@link List}, strings
 * {@link String}, numbers {@link Num}, booleans {@link Boolean} and null {@link #NULL}, so a missing member
 * (a null from {@code Map.get}) is never confused with a JSON null.
 */
public final class StrictJson {

    /** The most arrays and objects that may be open at once; text nested deeper is not accepted as JSON. */
    public static final int MAX_DEPTH = 64;

    /** The JSON value {@code null}. */
    public static final Object NULL = new Object() {
        @Override
        public String toString() {
            return "null";
        }
    };

    private StrictJson() {
    }

    /** A JSON number: its token as written and the double a correctly rounding parser reads from it. */
    public static final class Num {
        private final String token;
        private final double value;

        Num(String token) {
            this.token = token;
            this.value = Double.parseDouble(token);
        }

        /** The number token exactly as it stands in the text. */
        public String token() {
            return token;
        }

        /** The value of the token as an IEEE 754 double. */
        public double value() {
            return value;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Num && token.equals(((Num) other).token);
        }

        @Override
        public int hashCode() {
            return token.hashCode();
        }

        @Override
        public String toString() {
            return token;
        }
    }

    /** The text is not one complete, well-formed JSON value, or nests deeper than {@link #MAX_DEPTH}. */
    public static final class NotJsonException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        NotJsonException(String message) {
            super(message);
        }
    }

    /** A parsed text: its value, and where its first duplicate member name or unpaired surrogate is. */
    public static final class Parsed {
        private final Object value;
        private final List<Object> faultPath;
        private final boolean faultIsSurrogate;

        Parsed(Object value, List<Object> faultPath, boolean faultIsSurrogate) {
            this.value = value;
            this.faultPath = faultPath;
            this.faultIsSurrogate = faultIsSurrogate;
        }

        /** Whether the first fault is an unpaired surrogate; otherwise it is a duplicate member name. */
        public boolean faultIsSurrogate() {
            return faultIsSurrogate;
        }

        /** The parsed value. Where an object names a member twice, the last value is the one kept. */
        public Object value() {
            return value;
        }

        /**
         * Path of the object that holds the first fault in the text, or null when the text has none.
         *
         * @return member names (String) and array indexes (Integer) from the root to that object; empty for
         *     the root itself
         */
        public List<Object> faultPath() {
            return faultPath;
        }
    }

    /**
     * Whether a string is well-formed Unicode: every surrogate code unit is half of a correctly ordered pair.
     *
     * @param text the string to check
     * @return false if it holds an unpaired surrogate
     */
    public static boolean isWellFormed(String text) {
        for (int i = 0; i < text.length(); i++) {
            char unit = text.charAt(i);
            if (Character.isHighSurrogate(unit) && i + 1 < text.length()
                    && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(unit)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Decode bytes as UTF-8 without repair.
     *
     * @param bytes the bytes to decode
     * @return the text, a leading byte order mark kept as U+FEFF, or null when the bytes are not valid UTF-8
     */
    public static String decodeUtf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /**
     * Parse JSON text.
     *
     * @param text well-formed Unicode text
     * @return the value and the path of its first fault, if any; the fault is reported only because the whole
     *     text was read to its end and found well-formed
     * @throws NotJsonException if the text is not exactly one well-formed JSON value, or nests too deeply
     */
    public static Parsed parse(String text) {
        return parse(text, MAX_DEPTH);
    }

    /**
     * Parse JSON text with a nesting limit of the caller's choosing. Only code in this package can use it,
     * for a reader of a file that is itself deeper than {@link #MAX_DEPTH} because it holds texts that test
     * that limit; the SDK reads every text it receives with {@link #parse(String)}.
     *
     * @param text     well-formed Unicode text
     * @param maxDepth the most arrays and objects open at once
     * @return the value and the path of its first fault, if any
     * @throws NotJsonException if the text is not exactly one well-formed JSON value, or nests deeper than
     *     {@code maxDepth}
     */
    static Parsed parse(String text, int maxDepth) {
        Reader reader = new Reader(text, maxDepth);
        Object value = reader.readValue(new ArrayList<>(), Collections.emptyList(), 0);
        reader.skipWhitespace();
        if (reader.at != text.length()) {
            throw new NotJsonException("text after the JSON value");
        }
        return new Parsed(value, reader.faultPath, reader.faultIsSurrogate);
    }

    /**
     * Convert a parsed value to a Jackson tree, for binding to a model.
     *
     * @param value a value from {@link #parse}
     * @return the same value; a number with an integral value in the long range becomes an integer node, so
     *     {@code 1e3} binds as 1000
     */
    public static JsonNode toJsonNode(Object value) {
        JsonNodeFactory factory = JsonNodeFactory.instance;
        if (value instanceof Map) {
            ObjectNode node = factory.objectNode();
            for (Map.Entry<?, ?> member : ((Map<?, ?>) value).entrySet()) {
                node.set((String) member.getKey(), toJsonNode(member.getValue()));
            }
            return node;
        }
        if (value instanceof List) {
            ArrayNode node = factory.arrayNode();
            for (Object item : (List<?>) value) {
                node.add(toJsonNode(item));
            }
            return node;
        }
        if (value instanceof String) {
            return factory.textNode((String) value);
        }
        if (value instanceof Boolean) {
            return factory.booleanNode((Boolean) value);
        }
        if (value instanceof Num) {
            double number = ((Num) value).value();
            boolean integral = number == Math.rint(number) && Math.abs(number) < 9.2e18;
            return integral ? factory.numberNode((long) number) : factory.numberNode(number);
        }
        return factory.nullNode();
    }

    /** A single pass over the text: grammar, depth, values and the first fault, all in text order. */
    private static final class Reader {
        private final String text;
        private final int maxDepth;
        private int at;
        private List<Object> faultPath;
        private boolean faultIsSurrogate;

        Reader(String text, int maxDepth) {
            this.text = text;
            this.maxDepth = maxDepth;
        }

        private NotJsonException notJson(String what) {
            return new NotJsonException(what + " at offset " + at);
        }

        void skipWhitespace() {
            while (at < text.length()) {
                char unit = text.charAt(at);
                if (unit != ' ' && unit != '\t' && unit != '\n' && unit != '\r') {
                    return;
                }
                at++;
            }
        }

        private char peek() {
            if (at >= text.length()) {
                throw notJson("unexpected end of text");
            }
            return text.charAt(at);
        }

        /**
         * Reads one value.
         *
         * @param path   path of the value being read
         * @param holder path of the nearest object that contains it: the object a fault in a string belongs to
         * @param open   arrays and objects open around this value
         */
        Object readValue(List<Object> path, List<Object> holder, int open) {
            skipWhitespace();
            char first = peek();
            if (first == '{') {
                return readObject(path, open);
            }
            if (first == '[') {
                return readArray(path, holder, open);
            }
            if (first == '"') {
                return readString(holder);
            }
            if (first == '-' || (first >= '0' && first <= '9')) {
                return readNumber();
            }
            if (text.startsWith("true", at)) {
                at += 4;
                return Boolean.TRUE;
            }
            if (text.startsWith("false", at)) {
                at += 5;
                return Boolean.FALSE;
            }
            if (text.startsWith("null", at)) {
                at += 4;
                return NULL;
            }
            throw notJson("unexpected character");
        }

        private Object readObject(List<Object> path, int open) {
            if (open >= maxDepth) {
                throw notJson("nested too deeply");
            }
            at++;
            Map<String, Object> members = new LinkedHashMap<>();
            Set<String> seen = new HashSet<>();
            skipWhitespace();
            if (peek() == '}') {
                at++;
                return members;
            }
            while (true) {
                skipWhitespace();
                if (peek() != '"') {
                    throw notJson("expected a member name");
                }
                // Names are compared as decoded, so "a" and its escaped spelling are one name
                String name = readString(path);
                if (!seen.add(name) && faultPath == null) {
                    faultPath = new ArrayList<>(path);
                }
                skipWhitespace();
                if (peek() != ':') {
                    throw notJson("expected ':'");
                }
                at++;
                List<Object> memberPath = new ArrayList<>(path);
                memberPath.add(name);
                members.put(name, readValue(memberPath, path, open + 1));
                skipWhitespace();
                char next = peek();
                at++;
                if (next == '}') {
                    return members;
                }
                if (next != ',') {
                    throw notJson("expected ',' or '}'");
                }
            }
        }

        private Object readArray(List<Object> path, List<Object> holder, int open) {
            if (open >= maxDepth) {
                throw notJson("nested too deeply");
            }
            at++;
            List<Object> items = new ArrayList<>();
            skipWhitespace();
            if (peek() == ']') {
                at++;
                return items;
            }
            while (true) {
                List<Object> itemPath = new ArrayList<>(path);
                itemPath.add(items.size());
                items.add(readValue(itemPath, holder, open + 1));
                skipWhitespace();
                char next = peek();
                at++;
                if (next == ']') {
                    return items;
                }
                if (next != ',') {
                    throw notJson("expected ',' or ']'");
                }
            }
        }

        private String readString(List<Object> holder) {
            at++;
            StringBuilder decoded = new StringBuilder();
            while (true) {
                char unit = peek();
                at++;
                if (unit == '"') {
                    break;
                }
                if (unit < 0x20) {
                    throw notJson("control character in a string");
                }
                if (unit != '\\') {
                    decoded.append(unit);
                    continue;
                }
                char escape = peek();
                at++;
                switch (escape) {
                    case '"':
                    case '\\':
                    case '/':
                        decoded.append(escape);
                        break;
                    case 'b':
                        decoded.append('\b');
                        break;
                    case 'f':
                        decoded.append('\f');
                        break;
                    case 'n':
                        decoded.append('\n');
                        break;
                    case 'r':
                        decoded.append('\r');
                        break;
                    case 't':
                        decoded.append('\t');
                        break;
                    case 'u':
                        decoded.append(readHexUnit());
                        break;
                    default:
                        throw notJson("unknown escape");
                }
            }
            String value = decoded.toString();
            // Raw text is already well-formed, so an unpaired surrogate here was written as an escape
            if (faultPath == null && !isWellFormed(value)) {
                faultIsSurrogate = true;
                faultPath = new ArrayList<>(holder);
            }
            return value;
        }

        private char readHexUnit() {
            if (at + 4 > text.length()) {
                throw notJson("truncated escape");
            }
            int unit = 0;
            for (int i = 0; i < 4; i++) {
                char digit = text.charAt(at + i);
                // JSON allows only the ASCII digits 0-9, a-f and A-F here
                if (digit >= '0' && digit <= '9') {
                    unit = unit * 16 + (digit - '0');
                } else if (digit >= 'a' && digit <= 'f') {
                    unit = unit * 16 + (digit - 'a' + 10);
                } else if (digit >= 'A' && digit <= 'F') {
                    unit = unit * 16 + (digit - 'A' + 10);
                } else {
                    throw notJson("malformed escape");
                }
            }
            at += 4;
            return (char) unit;
        }

        private boolean isDigit() {
            return at < text.length() && text.charAt(at) >= '0' && text.charAt(at) <= '9';
        }

        private void readDigits() {
            if (!isDigit()) {
                throw notJson("expected a digit");
            }
            while (isDigit()) {
                at++;
            }
        }

        private Num readNumber() {
            final int start = at;
            if (text.charAt(at) == '-') {
                at++;
            }
            if (at < text.length() && text.charAt(at) == '0') {
                at++;
            } else {
                readDigits();
            }
            if (at < text.length() && text.charAt(at) == '.') {
                at++;
                readDigits();
            }
            if (at < text.length() && (text.charAt(at) == 'e' || text.charAt(at) == 'E')) {
                at++;
                if (at < text.length() && (text.charAt(at) == '+' || text.charAt(at) == '-')) {
                    at++;
                }
                readDigits();
            }
            Num number = new Num(text.substring(start, at));
            // A token that rounds to infinity is not JSON: it is refused as a syntax error is, in this pass
            if (Double.isInfinite(number.value())) {
                throw notJson("number outside the binary64 range");
            }
            return number;
        }
    }
}
