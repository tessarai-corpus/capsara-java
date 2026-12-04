package com.capsara.sdk.builder;

import com.capsara.sdk.models.RecipientConfig;

import java.time.Clock;
import java.util.function.Supplier;

/**
 * Test-only bridge to the builder's package-private hooks, for tests that live in another package (the
 * vector tests). It sits in the builder's package so it can reach them; it is never part of the SDK.
 */
public final class BuilderVectorHooks {

    private BuilderVectorHooks() {
        // Utility class
    }

    /**
     * Replace the builder's source of 12-byte IVs.
     *
     * @param builder  the builder to change
     * @param ivSource supplier of 12-byte IVs
     */
    public static void setIvSource(CapsaBuilder builder, Supplier<byte[]> ivSource) {
        builder.setIvSource(ivSource);
    }

    /**
     * Give the builder its recipient with stated permissions and actingFor.
     *
     * @param builder   the builder to change
     * @param recipient the recipient configuration, used as given
     */
    public static void setRecipient(CapsaBuilder builder, RecipientConfig recipient) {
        builder.setRecipient(recipient);
    }

    /**
     * Replace the clock the builder reads for expiration checks.
     *
     * @param builder the builder to change
     * @param clock   the clock to read the current time from
     */
    public static void setClock(CapsaBuilder builder, Clock clock) {
        builder.setClock(clock);
    }
}
