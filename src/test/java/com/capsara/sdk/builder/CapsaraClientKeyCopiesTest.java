package com.capsara.sdk.builder;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A builder, and a call that decrypts, each work on their own copy of the creator's private key:
 * setPrivateKey and a builder's close never overwrite a copy another holder still uses.
 */
class CapsaraClientKeyCopiesTest {

    private static final String CREATOR = "party_creator_copies";
    private static final String RECIPIENT = "party_recipient_copies";
    private static final String LOGIN_OK = "{\"party\":{\"id\":\"" + CREATOR + "\",\"email\":\"a@b.c\","
            + "\"name\":\"Me\",\"kind\":\"user\"},\"accessToken\":\"access-1\",\"refreshToken\":\"refresh-1\","
            + "\"expiresIn\":900}";

    private StubServer server;
    private CapsaraClient client;
    private final GeneratedKeyBundle keyA = SharedKeyFixture.getPrimaryKeyBundle();
    private final GeneratedKeyBundle keyB = SharedKeyFixture.getSecondaryKeyBundle();
    private final GeneratedKeyBundle recipientKey = SharedKeyFixture.getTertiaryKeyBundle();

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        server.on("/api/auth/login", StubServer.json(200, LOGIN_OK));
        server.on("/api/limits", StubServer.json(500, "{}"));
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        client = new CapsaraClient(server.baseUrl(), options);
        client.loginAsync(new AuthCredentials(CREATOR, "pw")).join();
    }

    @AfterEach
    void stop() {
        client.close();
        server.close();
    }

    private CapsaBuilder ready() {
        return client.createCapsaBuilderAsync().join().addRecipient(RECIPIENT).withSubject("subject")
                .withExpiration(OffsetDateTime.now(ZoneOffset.UTC).plusDays(30));
    }

    /** Builds with the parties' keys and checks the capsa verifies as signed by the creator's key given. */
    private void verifiesAsSignedBy(CapsaBuilder builder, GeneratedKeyBundle creatorKey) {
        PartyKey[] partyKeys = {TestHelpers.createMockPartyKey(CREATOR, creatorKey),
            TestHelpers.createMockPartyKey(RECIPIENT, recipientKey)};
        BuiltCapsa built = builder.build(partyKeys);
        String json = TestHelpers.responseJson(built, CREATOR, creatorKey, RECIPIENT);
        assertThat(CapsaraClient.verifyCapsa(json, built.getCapsa().getPackageId()).getCreatorKeyFingerprint())
                .isEqualTo(creatorKey.getPublicKeyFingerprint());
    }

    @Test
    void aBuilderMadeBeforeSetPrivateKey_stillSignsWithTheKeyItWasMadeWith() {
        client.setPrivateKey(keyA.getPrivateKeyBundle());
        try (CapsaBuilder before = ready()) {
            client.setPrivateKey(keyB.getPrivateKeyBundle());

            verifiesAsSignedBy(before, keyA);
            try (CapsaBuilder after = ready()) {
                verifiesAsSignedBy(after, keyB);
            }
        }
    }

    @Test
    void aBuilderWhoseLimitsAreLoadingWhenSetPrivateKeyRuns_signsWithTheKeyItWasAskedWith() {
        CountDownLatch gate = new CountDownLatch(1);
        server.on("/api/limits", StubServer.gated(StubServer.json(500, "{}"), gate));
        client.setPrivateKey(keyA.getPrivateKeyBundle());

        CompletableFuture<CapsaBuilder> pending = client.createCapsaBuilderAsync();
        client.setPrivateKey(keyB.getPrivateKeyBundle());
        gate.countDown();

        try (CapsaBuilder builder = pending.join()) {
            verifiesAsSignedBy(builder.addRecipient(RECIPIENT).withSubject("subject")
                    .withExpiration(OffsetDateTime.now(ZoneOffset.UTC).plusDays(30)), keyA);
        }
    }

    @Test
    void closingABuilder_overwritesOnlyItsOwnCopy() {
        client.setPrivateKey(keyA.getPrivateKeyBundle());
        CapsaBuilder closed = ready();
        try (CapsaBuilder kept = ready()) {
            closed.close();

            verifiesAsSignedBy(kept, keyA);
            try (CapsaBuilder later = ready()) {
                verifiesAsSignedBy(later, keyA);
            }
        }
    }

    @Test
    void aGetCapsaInFlight_keepsTheKeyItStartedWithWhenSetPrivateKeyRuns() throws Exception {
        // The capsa is sent to the recipient, who is this client for the test
        PartyKey[] partyKeys = {TestHelpers.createMockPartyKey(CREATOR, keyA),
            TestHelpers.createMockPartyKey(RECIPIENT, recipientKey)};
        BuiltCapsa built;
        client.setPrivateKey(keyA.getPrivateKeyBundle());
        try (CapsaBuilder builder = ready()) {
            built = builder.build(partyKeys);
        }
        String id = built.getCapsa().getPackageId();
        CountDownLatch gate = new CountDownLatch(1);
        server.on("/api/capsas/" + id, StubServer.gated(StubServer.jsonBytes(200,
                TestHelpers.responseBody(built, CREATOR, keyA, RECIPIENT)), gate));
        client.setPrivateKey(recipientKey.getPrivateKeyBundle());
        // The client reads as the recipient for this capsa
        java.lang.reflect.Field creator = CapsaraClient.class.getDeclaredField("creatorId");
        creator.setAccessible(true);
        creator.set(client, RECIPIENT);

        CompletableFuture<?> pending = client.getCapsaAsync(id);
        client.setPrivateKey(keyB.getPrivateKeyBundle());
        gate.countDown();

        assertThat(pending.join()).isNotNull();
    }
}
