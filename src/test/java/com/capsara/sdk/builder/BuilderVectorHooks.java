package com.capsara.sdk.builder;

import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.SystemLimits;

import java.time.Clock;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/**
 * Test-only bridge to the builder's package-private members, for tests that live in another package: its
 * constructors and build (applications get a builder from the client, and the client builds when it sends),
 * and its hooks. It sits in the builder's package so it can reach them; it is never part of the SDK.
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
     * A builder for a creator whose private key bundle is given as text; the text is validated when the
     * capsa is built.
     *
     * @param creatorId         creator party ID
     * @param creatorPrivateKey creator's private key bundle text
     * @param limits            system limits, or null for the defaults
     * @return the builder
     */
    public static CapsaBuilder newBuilder(String creatorId, String creatorPrivateKey, SystemLimits limits) {
        return new CapsaBuilder(creatorId, creatorPrivateKey, limits);
    }

    /**
     * A builder for a creator whose private key bundle is already loaded, as the client makes one.
     *
     * @param creatorId  creator party ID
     * @param creatorKey creator's loaded private key bundle
     * @param limits     system limits, or null for the defaults
     * @return the builder
     */
    public static CapsaBuilder newBuilder(String creatorId, LoadedPrivateKeyBundle creatorKey, SystemLimits limits) {
        return new CapsaBuilder(creatorId, creatorKey, limits);
    }

    /**
     * Build the capsa, as the client does when it sends.
     *
     * @param builder   the builder
     * @param partyKeys public key bundles of the parties the capsa goes to
     * @return the built capsa
     */
    public static BuiltCapsa build(CapsaBuilder builder, PartyKey[] partyKeys) {
        return builder.build(partyKeys);
    }

    /**
     * Build the capsa off the calling thread, as the client does when it sends.
     *
     * @param builder   the builder
     * @param partyKeys public key bundles of the parties the capsa goes to
     * @return the built capsa
     */
    public static CompletableFuture<BuiltCapsa> buildAsync(CapsaBuilder builder, PartyKey[] partyKeys) {
        return builder.buildAsync(partyKeys);
    }

    /**
     * Give the builder its recipient with stated permissions and actingFor, used as given.
     *
     * @param builder     the builder to change
     * @param partyId     the recipient's party ID
     * @param permissions the recipient's permissions
     * @param actingFor   whom the recipient acts for, or null for none
     */
    public static void setRecipient(CapsaBuilder builder, String partyId, String[] permissions, String[] actingFor) {
        RecipientConfig recipient = new RecipientConfig();
        recipient.setPartyId(partyId);
        recipient.setPermissions(permissions);
        recipient.setActingFor(actingFor);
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
