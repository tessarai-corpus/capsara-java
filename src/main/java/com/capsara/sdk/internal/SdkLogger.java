package com.capsara.sdk.internal;

import java.util.function.Consumer;

/**
 * The SDK's single message channel. Every warning and retry notice goes through the caller's logger;
 * with no logger the messages are discarded, so the SDK writes nothing to stdout or stderr.
 */
public final class SdkLogger {

    private static final SdkLogger SILENT = new SdkLogger(null, false);

    private final Consumer<String> sink;
    private final boolean retryLogging;

    private SdkLogger(Consumer<String> sink, boolean retryLogging) {
        this.sink = sink;
        this.retryLogging = retryLogging;
    }

    /**
     * Wrap a logger callback; retry messages are not reported.
     *
     * @param sink the caller's logger, or null to discard every message
     * @return the logger
     */
    public static SdkLogger of(Consumer<String> sink) {
        return of(sink, false);
    }

    /**
     * Wrap a logger callback.
     *
     * @param sink         the caller's logger, or null to discard every message
     * @param retryLogging whether retry attempts are reported too
     * @return the logger
     */
    public static SdkLogger of(Consumer<String> sink, boolean retryLogging) {
        return sink == null ? SILENT : new SdkLogger(sink, retryLogging);
    }

    /**
     * A logger that discards every message.
     *
     * @return the silent logger
     */
    public static SdkLogger silent() {
        return SILENT;
    }

    /**
     * Report a message. A logger that throws never breaks the SDK call.
     *
     * @param message the message
     */
    public void log(String message) {
        if (sink == null) {
            return;
        }
        try {
            sink.accept(message);
        } catch (Throwable ignored) {
            // The caller's logger failed, even with an Error; the SDK call carries on regardless.
        }
    }

    /**
     * Report a retry attempt, only when retry logging is enabled.
     *
     * @param message the retry message
     */
    public void logRetry(String message) {
        if (retryLogging) {
            log(message);
        }
    }
}
