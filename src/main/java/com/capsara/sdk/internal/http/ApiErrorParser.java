package com.capsara.sdk.internal.http;

import com.capsara.sdk.internal.json.JsonMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.http.HttpHeaders;
import java.time.Clock;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/** Parses API error responses for every service; unreadable bodies map to HTTP_status. */
public final class ApiErrorParser {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();
    private static final Pattern DELTA_SECONDS = Pattern.compile("^-?\\d+(\\.\\d+)?$");

    private ApiErrorParser() {
    }

    /**
     * Parse an error response without headers.
     *
     * @param statusCode HTTP status code
     * @param body       raw response body, may be null
     * @return parsed error
     */
    public static ApiError parse(int statusCode, String body) {
        return parse(statusCode, body, null);
    }

    /**
     * Parse an error response.
     *
     * @param statusCode HTTP status code
     * @param body       raw response body, may be null
     * @param headers    response headers; their Retry-After is the wait a 429 or 503 asks for, ahead of the
     *                   body's retryAfter
     * @return parsed error; a 429 or 503 that asked for a wait carries it in {@code details.retryAfter}
     */
    public static ApiError parse(int statusCode, String body, HttpHeaders headers) {
        String code = "HTTP_" + statusCode;
        String message = reasonPhrase(statusCode);
        Object details = null;
        Duration retryDelay = null;

        String requestId = null;

        JsonNode root = readRoot(body);
        JsonNode error = root != null && root.get("error") != null && root.get("error").isObject()
                ? root.get("error") : null;
        // Status 426, or the upgrade code with any status, is one error: this SDK version is too old
        JsonNode statedCode = error != null ? error.get("code") : null;
        boolean hasCode = statedCode != null && statedCode.isTextual() && !statedCode.asText().isEmpty();
        boolean upgradeRequired = statusCode == UPGRADE_REQUIRED_STATUS
                || (hasCode && SDK_UPGRADE_REQUIRED.equals(statedCode.asText()));
        if (upgradeRequired) {
            code = SDK_UPGRADE_REQUIRED;
            message = SDK_UPGRADE_REQUIRED_MESSAGE;
        }
        if (error != null) {
            if (upgradeRequired || hasCode) {
                if (!upgradeRequired) {
                    code = statedCode.asText();
                }
                JsonNode messageNode = error.get("message");
                if (messageNode != null && messageNode.isTextual() && !messageNode.asText().isEmpty()) {
                    message = messageNode.asText();
                }
                JsonNode detailsNode = error.get("details");
                if (detailsNode != null && !detailsNode.isNull()) {
                    details = OBJECT_MAPPER.convertValue(detailsNode, Object.class);
                }
            }
            JsonNode retryNode = error.get("retryAfter");
            if (retryNode != null && retryNode.isNumber()) {
                // A negative wait is no wait; one too large to hold is the longest
                retryDelay = Duration.ofMillis((long) (Math.max(retryNode.asDouble(), 0) * 1000));
            }
        }

        requestId = textOrNull(error != null ? error.get("requestId") : null);
        if (requestId == null && root != null) {
            requestId = textOrNull(root.get("requestId"));
        }

        // The wait is the Retry-After header first, otherwise the body's retryAfter; a text that is not a
        // number is no wait
        Duration headerDelay = parseRetryAfterHeaderDelay(headers);
        if (headerDelay != null) {
            retryDelay = headerDelay;
        }
        // The one wait is given everywhere in whole seconds, rounded up
        Double retryAfter = retryDelay == null ? null : (double) wholeSecondsUp(retryDelay);
        // An answer that asked for a wait says how long in its details, in whole seconds rounded up
        if (retryDelay != null && !upgradeRequired && HttpRetry.isRetryableStatus(statusCode)) {
            Map<String, Object> withWait = new LinkedHashMap<>();
            if (details instanceof Map) {
                ((Map<?, ?>) details).forEach((key, value) -> withWait.put(String.valueOf(key), value));
            }
            withWait.put("retryAfter", wholeSecondsUp(retryDelay));
            details = withWait;
        }

        return new ApiError(statusCode, code, message, details, retryAfter, retryDelay, body, requestId);
    }

    /**
     * A wait in whole seconds, rounded up.
     *
     * @param wait the wait, not negative
     * @return the seconds
     */
    static long wholeSecondsUp(Duration wait) {
        long millis = wait.toMillis();
        return millis / 1000 + (millis % 1000 == 0 ? 0 : 1);
    }

    /** Code of the error for a server that no longer accepts this SDK version. */
    public static final String SDK_UPGRADE_REQUIRED = "SDK_UPGRADE_REQUIRED";

    /** The message of SDK_UPGRADE_REQUIRED when the server's response carries none. */
    public static final String SDK_UPGRADE_REQUIRED_MESSAGE =
            "This Capsara SDK version is no longer supported. Upgrade to version 3.2.0 or later.";

    private static final int UPGRADE_REQUIRED_STATUS = 426;

    /**
     * Whether a response says this SDK version is no longer supported.
     *
     * @param statusCode HTTP status code
     * @param body       response body as text or bytes, may be null
     * @return true for status 426, or for a body whose error code is SDK_UPGRADE_REQUIRED with any status;
     *     such a response is never retried and never triggers a token refresh, because only upgrading the
     *     SDK can change the answer
     */
    public static boolean isSdkUpgradeRequired(int statusCode, Object body) {
        if (statusCode == UPGRADE_REQUIRED_STATUS) {
            return true;
        }
        String text = body instanceof byte[]
                ? new String((byte[]) body, java.nio.charset.StandardCharsets.UTF_8)
                : body instanceof String ? (String) body : null;
        JsonNode root = readRoot(text);
        JsonNode error = root != null ? root.get("error") : null;
        JsonNode code = error != null && error.isObject() ? error.get("code") : null;
        return code != null && code.isTextual() && SDK_UPGRADE_REQUIRED.equals(code.asText());
    }

    /**
     * Exact delay from a Retry-After header: decimal seconds (a negative number is zero), or an HTTP-date
     * (a past date is zero).
     *
     * @param headers response headers, may be null
     * @return the delay, or null when the header is absent or unreadable
     */
    static Duration parseRetryAfterHeaderDelay(HttpHeaders headers) {
        return parseRetryAfterHeaderDelay(headers, Clock.systemUTC());
    }

    /**
     * Exact delay from a Retry-After header, reading the current time from the given clock.
     *
     * @param headers response headers, may be null
     * @param clock   the time source an HTTP-date is measured against
     * @return the delay, or null when the header is absent or unreadable
     */
    static Duration parseRetryAfterHeaderDelay(HttpHeaders headers, Clock clock) {
        if (headers == null) {
            return null;
        }
        String value = headers.firstValue("Retry-After").orElse(null);
        if (value == null || value.isEmpty()) {
            return null;
        }
        String trimmed = value.trim();
        if (DELTA_SECONDS.matcher(trimmed).matches()) {
            // A negative wait is no wait; one too large to hold is the longest
            return Duration.ofMillis((long) (Math.max(Double.parseDouble(trimmed), 0) * 1000));
        }
        try {
            ZonedDateTime date = ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME);
            Duration delay = Duration.between(clock.instant(), date.toInstant());
            return delay.isNegative() ? Duration.ZERO : delay;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static JsonNode readRoot(String body) {
        if (body == null || body.isEmpty()) {
            return null;
        }
        try {
            JsonNode root = OBJECT_MAPPER.readTree(body);
            return root != null && root.isObject() ? root : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static String textOrNull(JsonNode node) {
        return node != null && node.isTextual() ? node.asText() : null;
    }


    /**
     * Standard reason phrase for a status code.
     *
     * @param statusCode HTTP status code
     * @return reason phrase, or "HTTP status" for codes without one here
     */
    public static String reasonPhrase(int statusCode) {
        switch (statusCode) {
            case 400:
                return "Bad Request";
            case 401:
                return "Unauthorized";
            case 403:
                return "Forbidden";
            case 404:
                return "Not Found";
            case 405:
                return "Method Not Allowed";
            case 408:
                return "Request Timeout";
            case 409:
                return "Conflict";
            case 410:
                return "Gone";
            case 413:
                return "Payload Too Large";
            case 415:
                return "Unsupported Media Type";
            case 422:
                return "Unprocessable Entity";
            case 429:
                return "Too Many Requests";
            case 500:
                return "Internal Server Error";
            case 501:
                return "Not Implemented";
            case 502:
                return "Bad Gateway";
            case 503:
                return "Service Unavailable";
            case 504:
                return "Gateway Timeout";
            default:
                return "HTTP " + statusCode;
        }
    }
}
