package com.capsara.sdk.models;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Defaults every caller shares cannot be changed by one of them: the shared default limits refuse every
 * setter, and the timeout and retry defaults are a new instance each time they are asked for.
 */
class SharedDefaultsTest {

    @Test
    void theSharedDefaultLimitsRefuseEverySetterAndKeepTheirValues() {
        SystemLimits shared = SystemLimits.DEFAULT;
        long fileSize = shared.getMaxFileSize();

        assertThatThrownBy(() -> shared.setMaxFileSize(1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setMaxFilesPerCapsa(1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setMaxTotalSize(1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setMaxRequestSize(1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setMaxRequestFieldBytes(1))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setMaxFilesPerRequest(1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setMaxCapsasPerRequest(1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setMaxExpirationDays(1)).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> shared.setFromDefaults(false)).isInstanceOf(UnsupportedOperationException.class);

        assertThat(SystemLimits.DEFAULT.getMaxFileSize()).isEqualTo(fileSize).isEqualTo(52428800L);
        assertThat(SystemLimits.DEFAULT.isFromDefaults()).isTrue();
    }

    @Test
    void otherLimitsStayWritable() {
        SystemLimits limits = new SystemLimits();
        limits.setMaxFileSize(7);
        assertThat(limits.getMaxFileSize()).isEqualTo(7);
    }

    @Test
    void theTimeoutAndRetryDefaultsAreANewInstanceEachTime() {
        HttpTimeoutConfig timeouts = HttpTimeoutConfig.defaults();
        timeouts.setApiTimeout(Duration.ofMillis(1));
        RetryConfig retry = RetryConfig.defaults();
        retry.setMaxRetries(99);

        assertThat(HttpTimeoutConfig.defaults().getApiTimeout()).isEqualTo(Duration.ofMinutes(12));
        assertThat(RetryConfig.defaults().getMaxRetries()).isEqualTo(3);
    }
}
