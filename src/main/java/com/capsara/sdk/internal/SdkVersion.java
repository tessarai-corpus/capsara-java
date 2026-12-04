package com.capsara.sdk.internal;

import com.capsara.sdk.exceptions.CapsaraException;

import java.io.InputStream;
import java.util.Locale;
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
     * Refuses a whole User-Agent the HTTP stack could refuse or that could inject a header, so the check
     * happens once at client construction and never at request time.
     *
     * @param userAgent the complete header value the client would send
     * @throws CapsaraException {@code VALIDATION_ERROR} (status 0) when it holds a character outside printable ASCII
     */
    public static void requireValidUserAgent(String userAgent) {
        for (int i = 0; i < userAgent.length(); i++) {
            char c = userAgent.charAt(i);
            if (c < 0x20 || c > 0x7e) {
                throw CapsaraException.validationError(INVALID_USER_AGENT_MESSAGE, null);
            }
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
