package com.capsara.sdk.golden;

import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.internal.http.HttpRetry;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Golden tests for RetryConfig: construction, setters, backoff calculation.
 */
class RetryGoldenTest {

    // Default Construction Tests

    @Test
    void defaults_hasExpectedValues() {
        RetryConfig config = RetryConfig.defaults();

        assertThat(config.getMaxRetries()).isEqualTo(3);
        assertThat(config.getBaseDelay()).isEqualTo(Duration.ofMillis(1000));
        assertThat(config.getMaxDelay()).isEqualTo(Duration.ofSeconds(30));
        assertThat(config.isEnableLogging()).isFalse();
        assertThat(config.getLogger()).isNull();
    }

    @Test
    void noArgConstructor_matchesDefaults() {
        RetryConfig config = new RetryConfig();

        assertThat(config.getMaxRetries()).isEqualTo(3);
        assertThat(config.getBaseDelay()).isEqualTo(Duration.ofMillis(1000));
        assertThat(config.getMaxDelay()).isEqualTo(Duration.ofSeconds(30));
    }

    // Custom Construction Tests

    @Test
    void twoArgConstructor_setsValues() {
        RetryConfig config = new RetryConfig(5, Duration.ofMillis(200));

        assertThat(config.getMaxRetries()).isEqualTo(5);
        assertThat(config.getBaseDelay()).isEqualTo(Duration.ofMillis(200));
        // maxDelay should remain default
        assertThat(config.getMaxDelay()).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void threeArgConstructor_setsAllValues() {
        RetryConfig config = new RetryConfig(10, Duration.ofMillis(500), Duration.ofMinutes(1));

        assertThat(config.getMaxRetries()).isEqualTo(10);
        assertThat(config.getBaseDelay()).isEqualTo(Duration.ofMillis(500));
        assertThat(config.getMaxDelay()).isEqualTo(Duration.ofMinutes(1));
    }

    // Setter Tests

    @Test
    void setters_overrideValues() {
        RetryConfig config = new RetryConfig();

        config.setMaxRetries(7);
        config.setBaseDelay(Duration.ofMillis(250));
        config.setMaxDelay(Duration.ofMinutes(2));
        config.setEnableLogging(true);

        assertThat(config.getMaxRetries()).isEqualTo(7);
        assertThat(config.getBaseDelay()).isEqualTo(Duration.ofMillis(250));
        assertThat(config.getMaxDelay()).isEqualTo(Duration.ofMinutes(2));
        assertThat(config.isEnableLogging()).isTrue();
    }

    // Backoff Calculation Tests

    @Test
    void backoff_doublesOnEachRetryWithUpToThirtyPercentJitter() {
        RetryConfig config = new RetryConfig(3, Duration.ofMillis(100));

        for (int attempt = 0; attempt < 4; attempt++) {
            long base = 100L << attempt;
            assertThat(HttpRetry.backoff(config, attempt).toMillis()).isBetween(base, (long) (base * 1.3));
        }
    }

    @Test
    void backoff_firstRetryWaitsTheBaseDelayPlusJitter() {
        RetryConfig config = new RetryConfig(3, Duration.ofSeconds(1));

        assertThat(HttpRetry.backoff(config, 0).toMillis()).isBetween(1000L, 1300L);
    }

    @Test
    void backoff_isCappedAtTheMaximumDelay() {
        RetryConfig config = new RetryConfig(10, Duration.ofSeconds(1), Duration.ofSeconds(5));

        assertThat(HttpRetry.backoff(config, 10)).isEqualTo(Duration.ofSeconds(5));
    }
}
