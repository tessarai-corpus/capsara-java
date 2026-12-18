package com.capsara.sdk.internal;

import com.capsara.sdk.exceptions.CapsaraException;

import java.io.InputStream;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/** SDK version information, read from the build's project version. */
public final class SdkVersion {

    private static final String VERSION_RESOURCE = "/com/capsara/sdk/sdk-version.properties";

    public static final String VERSION = loadVersion();
    public static final String SDK_NAME = "Capsara-SDK-java";

    /**
     * Default User-Agent, {@code Capsara-SDK-java/<version> (Java <java.version>; <os>)}: one shape in every SDK.
     */
    public static final String DEFAULT_USER_AGENT = SDK_NAME + "/" + VERSION
            + " (Java " + token(System.getProperty("java.version")) + "; "
            + osName(System.getProperty("os.name")) + ")";

    private SdkVersion() {
    }

    /** Builds a user agent string, appending the custom agent if provided. */
    public static String buildUserAgent(String customAgent) {
        if (customAgent != null && !customAgent.isEmpty()) {
            return DEFAULT_USER_AGENT + " " + customAgent;
        }
        return DEFAULT_USER_AGENT;
    }

    /** Message of the {@code VALIDATION_ERROR} for a User-Agent the SDK will not send; the same text in every SDK. */
    public static final String INVALID_USER_AGENT_MESSAGE =
            "The user agent must contain only printable ASCII characters (0x20-0x7E); "
            + "control characters and non-ASCII characters cannot be sent in a header.";

    /**
     * Message of the {@code VALIDATION_ERROR} for an access token that cannot go in a header; the same text
     * in every SDK. It never holds the token.
     */
    public static final String INVALID_ACCESS_TOKEN_MESSAGE =
            "The access token must contain only printable ASCII characters (0x20-0x7E); "
            + "control characters and non-ASCII characters cannot be sent in a header.";

    /**
     * Whether text can go in a request header as it is: printable ASCII only.
     *
     * @param text the text
     * @return true when every character is printable ASCII
     */
    public static boolean isSendableHeaderText(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 || c > 0x7e) {
                return false;
            }
        }
        return true;
    }

    /**
     * Refuses an access token of the caller that cannot go in a header, at client construction and never at
     * request time.
     *
     * @param accessToken the token the caller configured, may be null
     * @throws CapsaraException {@code VALIDATION_ERROR} (status 0, reason {@code INVALID_ACCESS_TOKEN})
     */
    public static void requireValidAccessToken(String accessToken) {
        if (accessToken != null && !isSendableHeaderText(accessToken)) {
            throw CapsaraException.validationError(INVALID_ACCESS_TOKEN_MESSAGE,
                    Map.of("reason", "INVALID_ACCESS_TOKEN"));
        }
    }

    /**
     * Refuses a whole User-Agent the HTTP stack could refuse or that could inject a header, so the check
     * happens once at client construction and never at request time.
     *
     * @param userAgent the complete header value the client would send
     * @throws CapsaraException {@code VALIDATION_ERROR} (status 0) when it holds a character outside printable ASCII
     */
    public static void requireValidUserAgent(String userAgent) {
        if (!isSendableHeaderText(userAgent)) {
            throw CapsaraException.validationError(INVALID_USER_AGENT_MESSAGE, null);
        }
    }

    /**
     * Refuses a custom User-Agent suffix by checking the whole User-Agent it would produce.
     *
     * @param customAgent the suffix the caller configured, may be null
     * @throws CapsaraException {@code VALIDATION_ERROR} (status 0), see {@link #requireValidUserAgent(String)}
     */
    public static void requireValidSuffix(String customAgent) {
        requireValidUserAgent(buildUserAgent(customAgent));
    }

    /** The operating system family every SDK names: Windows, Linux, macOS, or unknown for anything else. */
    private static String osName(String value) {
        if (value == null) {
            return "unknown";
        }
        String name = value.trim().toLowerCase(Locale.ROOT);
        if (name.startsWith("windows")) {
            return "Windows";
        }
        if (name.startsWith("linux")) {
            return "Linux";
        }
        if (name.startsWith("mac") || name.startsWith("darwin")) {
            return "macOS";
        }
        return "unknown";
    }

    /** A runtime token with the characters the User-Agent shape reserves replaced. */
    private static String token(String value) {
        if (value == null || value.isBlank()) {
            return "unknown";
        }
        return value.replaceAll("[;()\\r\\n]", "_");
    }

    private static String loadVersion() {
        try (InputStream in = SdkVersion.class.getResourceAsStream(VERSION_RESOURCE)) {
            if (in == null) {
                return "unknown";
            }
            Properties properties = new Properties();
            properties.load(in);
            String version = properties.getProperty("version");
            return version == null || version.isEmpty() || version.startsWith("${") ? "unknown" : version;
        } catch (Exception e) {
            return "unknown";
        }
    }
}
