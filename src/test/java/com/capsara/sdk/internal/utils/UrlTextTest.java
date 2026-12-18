package com.capsara.sdk.internal.utils;

import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;

class UrlTextTest {

    private static final String DOWNLOAD_URL = "https://blob.test/container/blob.enc?sv=2024&sig=SECRETSIGNATURE";

    @Test
    void withoutUrls_replacesAUrlAndTheQuery() {
        String cleaned = UrlText.withoutUrls(
                "GET " + DOWNLOAD_URL + " failed; sv=2024&sig=SECRETSIGNATURE again", DOWNLOAD_URL);

        assertThat(cleaned).doesNotContain("://").doesNotContain("sig=").doesNotContain("SECRETSIGNATURE");
    }

    @Test
    void withoutUrls_leavesTextWithoutThemAsItIs() {
        assertThat(UrlText.withoutUrls("The connection was reset", DOWNLOAD_URL))
                .isEqualTo("The connection was reset");
    }

    @Test
    void withoutUrls_returnsAFailureThatNamesNoUrlAsTheSameInstance() {
        IOException failure = new IOException("The connection was reset");

        assertThat(UrlText.withoutUrls(failure, DOWNLOAD_URL)).isSameAs(failure);
    }

    @Test
    void withoutUrls_replacesAFailureWhoseCauseQuotesTheUrl() {
        Throwable failure = new IllegalStateException("The request failed",
                new IOException("Could not reach " + DOWNLOAD_URL));

        Throwable cleaned = UrlText.withoutUrls(failure, DOWNLOAD_URL);

        assertThat(cleaned).isInstanceOf(IOException.class);
        assertThat(cleaned.getCause()).isNull();
        assertThat(cleaned.getMessage()).doesNotContain(DOWNLOAD_URL).doesNotContain("sig=");
    }
}
