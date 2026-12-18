package com.capsara.sdk.internal;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/** The SDK's single message channel. */
class SdkLoggerTest {

    @Test
    void ofNull_isTheSilentLogger() {
        assertThat(SdkLogger.of(null)).isSameAs(SdkLogger.silent());
        assertThatCode(() -> SdkLogger.of(null, true).log("x")).doesNotThrowAnyException();
    }

    @Test
    void log_alwaysReachesTheSink() {
        List<String> messages = new ArrayList<>();

        SdkLogger.of(messages::add).log("warning");

        assertThat(messages).containsExactly("warning");
    }

    @Test
    void logRetry_reachesTheSinkOnlyWhenRetryLoggingIsOn() {
        List<String> messages = new ArrayList<>();

        SdkLogger.of(messages::add).logRetry("off");
        SdkLogger.of(messages::add, true).logRetry("on");

        assertThat(messages).containsExactly("on");
    }

    @Test
    void aThrowingSink_isSwallowed() {
        SdkLogger logger = SdkLogger.of(m -> {
            throw new IllegalStateException("boom");
        }, true);

        assertThatCode(() -> logger.log("x")).doesNotThrowAnyException();
        assertThatCode(() -> logger.logRetry("x")).doesNotThrowAnyException();
    }

    @Test
    void aSinkThrowingAnError_isSwallowed() {
        SdkLogger logger = SdkLogger.of(m -> {
            throw new AssertionError("boom");
        }, true);

        assertThatCode(() -> logger.log("x")).doesNotThrowAnyException();
        assertThatCode(() -> logger.logRetry("x")).doesNotThrowAnyException();
    }
}
