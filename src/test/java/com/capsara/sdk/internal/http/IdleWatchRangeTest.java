package com.capsara.sdk.internal.http;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThatCode;

/** An idle limit too long for nanoseconds in a long is watched as the longest one. */
class IdleWatchRangeTest {

    @Test
    void anIdleLimitOfForever_isWatched() {
        assertThatCode(() -> new IdleWatch(Duration.ofSeconds(Long.MAX_VALUE))).doesNotThrowAnyException();
    }
}
