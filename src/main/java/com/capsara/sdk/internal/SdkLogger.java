package com.capsara.sdk.internal;

import java.util.function.Consumer;

/**
 * The SDK's single message channel. Every warning and retry notice goes through the caller's logger;
 * with no logger the messages are discarded, so the SDK writes nothing to stdout or stderr.
 */
public final class SdkLogger {

    private static final SdkLogger SILENT = new SdkLogger(null, false, null);

    private final Consumer<String> sink;
    private final boolean retryLogging;
    private final Consumer<String> retrySink;

    private SdkLogger(Consumer<String> sink, boolean retryLogging, Consumer<String> retrySink) {
        this.sink = sink;
        this.retryLogging = retryLogging;
        this.retrySink = retrySink;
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
        return of(sink, retryLogging, null);
    }

    /**
     * Wrap a logger callback, with retry attempts sent to their own logger when one is given.
     *
     * @param sink         the caller's logger, or null to discard every message
     * @param retryLogging whether retry attempts are reported
     * @param retrySink    the logger that takes retry attempts in place of {@code sink}, or null
     * @return the logger
     */
    public static SdkLogger of(Consumer<String> sink, boolean retryLogging, Consumer<String> retrySink) {
        return sink == null && retrySink == null ? SILENT : new SdkLogger(sink, retryLogging, retrySink);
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
        if (!retryLogging) {
            return;
        }
        if (retrySink == null) {
            log(message);
            return;
        }
        try {
            retrySink.accept(message);
        } catch (Throwable ignored) {
            // The caller's logger failed, even with an Error; the SDK call carries on regardless.
        }
    }
}
