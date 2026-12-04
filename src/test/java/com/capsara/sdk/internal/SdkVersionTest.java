package com.capsara.sdk.internal;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SdkVersionTest {

    @Test
    void version_isTheProjectVersionFromTheBuild() {
        String expected = System.getProperty("capsara.expectedSdkVersion");
        assertThat(expected).as("set by the build from the project version").isNotBlank();

        assertThat(SdkVersion.VERSION).isEqualTo(expected);
    }

    @Test
    void version_isThePreReleaseOfTheThreeZeroLine() {
        assertThat(SdkVersion.VERSION).isEqualTo("3.0.0");
        assertThat(SdkVersion.VERSION).matches("[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.]+)?");
    }

    @Test
    void userAgent_reportsTheProjectVersionRuntimeAndOs() {
        String expected = System.getProperty("capsara.expectedSdkVersion");
        String osName = System.getProperty("os.name").toLowerCase(java.util.Locale.ROOT);
        String os = osName.startsWith("windows") ? "Windows"
                : osName.startsWith("linux") ? "Linux"
                : osName.startsWith("mac") ? "macOS" : "unknown";
        String runtime = "(Java " + System.getProperty("java.version") + "; " + os + ")";

        assertThat(SdkVersion.buildUserAgent(null)).isEqualTo("Capsara-SDK-java/" + expected + " " + runtime);
        assertThat(SdkVersion.buildUserAgent("MyApp/2.0"))
                .isEqualTo("Capsara-SDK-java/" + expected + " " + runtime + " MyApp/2.0");
    }
}
