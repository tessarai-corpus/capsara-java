package com.capsara.sdk.builder;

import org.junit.jupiter.api.Test;

import java.time.OffsetDateTime;

import static org.assertj.core.api.Assertions.assertThat;

/** An expiration at the very ends of the date range is written, not thrown on. */
class FormatMillisRangeTest {

    @Test
    void theLastAndFirstDatesThereAre_areWritten() {
        assertThat(CapsaBuilder.formatMillis(OffsetDateTime.MAX)).isNotEmpty();
        assertThat(CapsaBuilder.formatMillis(OffsetDateTime.MIN)).isNotEmpty();
    }
}
