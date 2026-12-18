package com.capsara.sdk.models;

import java.util.function.Consumer;

/** Options of a key rotation. */
public final class RotateKeyOptions {

    private Consumer<GeneratedKeyBundle> onKeyBundleGenerated;
    private String reason;

    /** Receives the new key bundle before it is registered, so it can be stored first; may be null. */
    public Consumer<GeneratedKeyBundle> getOnKeyBundleGenerated() {
        return onKeyBundleGenerated;
    }

    public void setOnKeyBundleGenerated(Consumer<GeneratedKeyBundle> onKeyBundleGenerated) {
        this.onKeyBundleGenerated = onKeyBundleGenerated;
    }

    /** The reason recorded in key history; may be null. */
    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }
}
