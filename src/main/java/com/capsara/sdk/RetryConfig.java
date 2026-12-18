package com.capsara.sdk;

import com.capsara.sdk.internal.utils.Arguments;

import java.time.Duration;
import java.util.function.Consumer;

/** Retry configuration for HTTP requests: the backoff doubles on each retry, up to the maximum delay. */
public final class RetryConfig {

    private int maxRetries = 3;
    private Duration baseDelay = Duration.ofMillis(1000);
    private Duration maxDelay = Duration.ofSeconds(30);
    private boolean enableLogging;
    private Consumer<String> logger;

    /** A copy, so that changing this config after a client was built does not reach the client. */
    RetryConfig copy() {
        RetryConfig copy = new RetryConfig();
        copy.maxRetries = maxRetries;
        copy.baseDelay = baseDelay;
        copy.maxDelay = maxDelay;
        copy.enableLogging = enableLogging;
        copy.logger = logger;
        return copy;
    }

    public RetryConfig() {
    }

    /** Creates a retry config with custom retries and base delay. */
    public RetryConfig(int maxRetries, Duration baseDelay) {
        Arguments.require("baseDelay", baseDelay);
        this.maxRetries = maxRetries;
        this.baseDelay = baseDelay;
    }

    /** Creates a retry config with custom retries, base delay and maximum delay. */
    public RetryConfig(int maxRetries, Duration baseDelay, Duration maxDelay) {
        Arguments.require("baseDelay", baseDelay, "maxDelay", maxDelay);
        this.maxRetries = maxRetries;
        this.baseDelay = baseDelay;
        this.maxDelay = maxDelay;
    }

    public int getMaxRetries() {
        return maxRetries;
    }

    public void setMaxRetries(int maxRetries) {
        this.maxRetries = maxRetries;
    }

    /** Delay before the first retry; each later retry doubles it, up to the maximum delay. */
    public Duration getBaseDelay() {
        return baseDelay;
    }

    public void setBaseDelay(Duration baseDelay) {
        this.baseDelay = baseDelay;
    }

    public Duration getMaxDelay() {
        return maxDelay;
    }

    public void setMaxDelay(Duration maxDelay) {
        this.maxDelay = maxDelay;
    }

    /** Whether each retry attempt is reported through the logger (default false). */
    public boolean isEnableLogging() {
        return enableLogging;
    }

    public void setEnableLogging(boolean enableLogging) {
        this.enableLogging = enableLogging;
    }

    /**
     * Logger for retry messages. When set it takes them in place of the client logger, which is otherwise
     * the fallback.
     */
    public Consumer<String> getLogger() {
        return logger;
    }

    public void setLogger(Consumer<String> logger) {
        this.logger = logger;
    }

    public static RetryConfig defaults() {
        return new RetryConfig();
    }
}
