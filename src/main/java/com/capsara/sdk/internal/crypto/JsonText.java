package com.capsara.sdk.internal.crypto;

import com.capsara.sdk.internal.json.StrictJson;

import java.util.List;
import java.util.function.Function;

/**
 * Reads JSON text whose every member matters, in one fixed order: the encoding first, then the grammar,
 * then the members. The order is what makes two faults in one text give the same code everywhere.
 */
public final class JsonText {

    private JsonText() {
    }

    /**
     * Parse JSON held in a string.
     *
     * @param text    the text
     * @param codeFor gives the error code for a fault in the object at a path; the empty path stands for
     *                the whole text
     * @return the parsed value, as {@link StrictJson} represents it
     * @throws SuiteException                  if the string is not well-formed Unicode (the code of the whole
     *                                         text), or names a member twice or holds an escaped unpaired
     *                                         surrogate (the code of the object that holds the fault)
     * @throws StrictJson.NotJsonException     if the text is not one complete JSON value; a fault that
     *                                         comes before the syntax error is then not reported
     */
    public static Object parse(String text, Function<List<Object>, String> codeFor) {
        if (!StrictJson.isWellFormed(text)) {
            throw notUnicode(codeFor);
        }
        StrictJson.Parsed parsed = StrictJson.parse(text);
        if (parsed.faultPath() != null) {
            String code = codeFor.apply(parsed.faultPath());
            String detail = "duplicate member name or unpaired surrogate in /" + pathText(parsed.faultPath());
            throw Suite.VALIDATION_ERROR.equals(code)
                    ? new SuiteException(code, detail, parsed.faultIsSurrogate()
                            ? Suite.NOT_UNICODE_MESSAGE : Suite.DUPLICATE_MEMBER_MESSAGE)
                    : new SuiteException(code, detail);
        }
        return parsed.value();
    }

    /**
     * Parse JSON held in bytes, as a response body arrives.
     *
     * @param body    the bytes
     * @param codeFor gives the error code for a fault in the object at a path
     * @return the parsed value
     * @throws SuiteException              if the bytes are not valid UTF-8, or for a fault in a member
     * @throws StrictJson.NotJsonException if the text is not one complete JSON value
     */
    public static Object parse(byte[] body, Function<List<Object>, String> codeFor) {
        String text = StrictJson.decodeUtf8(body);
        if (text == null) {
            throw notUnicode(codeFor);
        }
        return parse(text, codeFor);
    }

    private static SuiteException notUnicode(Function<List<Object>, String> codeFor) {
        // Bytes or code units that are not text belong to no object, so the code is the whole text's
        String code = codeFor.apply(List.of());
        return Suite.VALIDATION_ERROR.equals(code)
                ? new SuiteException(code, "the text is not well-formed Unicode", Suite.NOT_UNICODE_MESSAGE)
                : new SuiteException(code, "the text is not well-formed Unicode");
    }

    private static String pathText(List<Object> path) {
        StringBuilder text = new StringBuilder();
        for (Object step : path) {
            if (text.length() > 0) {
                text.append('/');
            }
            text.append(step);
        }
        return text.toString();
    }

    /**
     * The code of a fault inside a capsa read as text: the nearest named object that contains it decides.
     *
     * @param path path of the object that holds the fault
     * @return the code for an element of {@code signatures}, for {@code creatorSigningKeys}, or the
     *     validation code for any other object of the capsa
     */
    public static String capsaFaultCode(List<Object> path) {
        if (path.size() >= 2 && "signatures".equals(path.get(0)) && path.get(1) instanceof Integer) {
            return Suite.INVALID_SIGNATURE_SET;
        }
        if (!path.isEmpty() && "creatorSigningKeys".equals(path.get(0))) {
            return Suite.INVALID_PUBLIC_KEY;
        }
        return Suite.VALIDATION_ERROR;
    }
}
