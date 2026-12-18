package com.capsara.sdk.internal.utils;

import java.io.IOException;
import java.util.regex.Pattern;

/** Keeps a signed download URL out of everything a caller can read from a failure. */
public final class UrlText {

    private static final Pattern URL = Pattern.compile("\\b[A-Za-z][A-Za-z0-9+.-]*://[^\\s\"'<>]+");

    private UrlText() {
    }

    /**
     * Text with every URL, and every copy of the download URL's query string, taken out.
     *
     * @param text        the text, may be null
     * @param downloadUrl the download URL, may be null
     * @return the text without them, or null for null
     */
    public static String withoutUrls(String text, String downloadUrl) {
        if (text == null) {
            return null;
        }
        String cleaned = URL.matcher(text).replaceAll("[URL]");
        String query = queryOf(downloadUrl);
        if (!query.isEmpty()) {
            cleaned = cleaned.replace(query, "[query]");
        }
        return cleaned;
    }

    /**
     * A failed blob request as the caller may see it. A failure that names no URL is returned as it is. One
     * that does is replaced by a failure with the same text without the URL, and without the original as its
     * cause.
     *
     * @param failure     the failure
     * @param downloadUrl the download URL of the request
     * @return a failure whose messages hold no URL and no part of the download URL's query string
     */
    public static Throwable withoutUrls(Throwable failure, String downloadUrl) {
        boolean named = false;
        for (Throwable t = failure; t != null && !named; t = t.getCause() == t ? null : t.getCause()) {
            String message = t.getMessage();
            named = message != null && !message.equals(withoutUrls(message, downloadUrl));
        }
        if (!named) {
            return failure;
        }
        String message = failure.getMessage() != null ? failure.getMessage() : failure.getClass().getSimpleName();
        return new IOException(withoutUrls(message, downloadUrl));
    }

    private static String queryOf(String url) {
        if (url == null) {
            return "";
        }
        int start = url.indexOf('?');
        return start >= 0 ? url.substring(start + 1) : "";
    }
}
