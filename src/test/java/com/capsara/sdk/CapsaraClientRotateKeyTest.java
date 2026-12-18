package com.capsara.sdk;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraAccountException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.KeyRotationResult;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.RotateKeyOptions;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Key rotation hands the new key bundle to the caller first and switches keys only once registered. */
class CapsaraClientRotateKeyTest {

    private static final String OLD_KEY = SharedKeyFixture.getPrimaryKeyBundle().getPrivateKeyBundle();
    private static final String KEY_OK = keyAnswer();

    private StubServer server;
    private CapsaraClient client;
    private Object oldKey;

    /** What the server answers a registered key with: the bundle it holds and its fingerprint. */
    private static String keyAnswer() {
        try {
            return "{\"publicKeyBundle\":" + JsonMapper.getInstance().writeValueAsString(
                    SharedKeyFixture.getSecondaryKeyBundle().getPublicKeyBundle())
                    + ",\"publicKeyFingerprint\":\"fp\"}";
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(1, Duration.ofMillis(1), Duration.ofMillis(1)));
        client = new CapsaraClient(server.baseUrl(), options);
        client.setPrivateKey(OLD_KEY);
        oldKey = field("creatorPrivateKey");
    }

    @AfterEach
    void stop() {
        client.close();
        server.close();
    }

    private Object field(String name) throws Exception {
        Field field = CapsaraClient.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(client);
    }

    private static RotateKeyOptions options(Consumer<GeneratedKeyBundle> onKeyBundleGenerated, String reason) {
        RotateKeyOptions options = new RotateKeyOptions();
        options.setOnKeyBundleGenerated(onKeyBundleGenerated);
        options.setReason(reason);
        return options;
    }

    @Test
    void rotate_givesTheKeyBundleToTheCallerBeforeRegisteringAndSwitchesKeys() throws Exception {
        server.on("/api/account/key", StubServer.json(200, KEY_OK));
        AtomicReference<GeneratedKeyBundle> handed = new AtomicReference<>();
        AtomicInteger requestsWhenHanded = new AtomicInteger(-1);

        KeyRotationResult result = client.rotateKeyAsync(options(bundle -> {
            handed.set(bundle);
            requestsWhenHanded.set(server.requestsTo("/api/account/key").size());
        }, null)).join();

        assertThat(requestsWhenHanded.get()).isZero();
        assertThat(result.getKeyBundle()).isSameAs(handed.get());
        assertThat(result.getKeyBundle().getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(field("creatorPrivateKey")).isNotNull();
        assertThat(((LoadedPrivateKeyBundle) field("creatorPrivateKey"))
                .getFingerprint()).isEqualTo(result.getKeyBundle().getPublicKeyFingerprint());
        List<?> previous = (List<?>) field("previousPrivateKeys");
        assertThat(previous).hasSize(1);
        assertThat(((LoadedPrivateKeyBundle) previous.get(0)).getFingerprint())
                .isEqualTo(SharedKeyFixture.getPrimaryKeyBundle().getPublicKeyFingerprint());
    }

    @Test
    void rotate_registersThePublicKeyBundleWithItsFingerprint() throws Exception {
        server.on("/api/account/key", StubServer.json(200, KEY_OK));

        KeyRotationResult result = client.rotateKeyAsync().join();

        JsonNode body = JsonMapper.getInstance().readTree(server.requestsTo("/api/account/key").get(0).body);
        assertThat(body.get("publicKeyFingerprint").asText())
                .isEqualTo(result.getKeyBundle().getPublicKeyFingerprint());
        assertThat(body.get("publicKeyBundle")).isEqualTo(
                JsonMapper.getInstance().valueToTree(result.getKeyBundle().getPublicKeyBundle()));
        assertThat(body.get("publicKeyBundle").get("suite").asText()).isEqualTo("CAPSARA-PQ1");
        assertThat(body.has("publicKey")).isFalse();
    }

    @Test
    void rotate_capsaWrappedToTheOldBundle_stillOpensAfterwards() throws Exception {
        GeneratedKeyBundle creator = SharedKeyFixture.getSecondaryKeyBundle();
        GeneratedKeyBundle recipient = SharedKeyFixture.getPrimaryKeyBundle();
        BuiltCapsa built;
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(
                "party_creator_rotate", creator.getPrivateKeyBundle(), null)) {
            builder.withExpiration(java.time.OffsetDateTime.now().plusDays(7));
            builder.addRecipient("party_recipient_rotate").addTextFile("a.txt", "hello").withSubject("Before");
            built = BuilderVectorHooks.build(builder, new PartyKey[]{
                TestHelpers.createMockPartyKey("party_creator_rotate", creator),
                TestHelpers.createMockPartyKey("party_recipient_rotate", recipient)});
        }
        String capsaId = built.getCapsa().getPackageId();
        server.on("/api/account/key", StubServer.json(200, KEY_OK));
        server.on("/api/capsas/" + capsaId, StubServer.jsonBytes(200, TestHelpers.responseBody(
                built, "party_creator_rotate", creator, "party_recipient_rotate")));

        client.rotateKeyAsync().join();

        assertThat(client.getCapsaAsync(capsaId).join().getSubject()).isEqualTo("Before");
    }

    @Test
    void rotate_responseWithAMemberTwiceInsideTheBundle_failsWithInvalidPublicKey() throws Exception {
        server.on("/api/account/key", StubServer.json(200,
                "{\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\",\"suite\":\"CAPSARA-PQ1\"},"
                        + "\"publicKeyFingerprint\":\"fp\"}"));

        Throwable thrown = catchThrowable(() -> client.rotateKeyAsync().join());

        assertThat(thrown.getCause()).isInstanceOf(CapsaraAccountException.class);
        CapsaraException ex = (CapsaraException) thrown.getCause();
        assertThat(ex.getCode()).isEqualTo("INVALID_PUBLIC_KEY");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getMessage()).isEqualTo(Suite.messageFor("INVALID_PUBLIC_KEY"));
        assertThat((List<?>) field("previousPrivateKeys")).isEmpty();
    }

    @Test
    void accountKeyResponse_withAMemberTwiceInsideTheBundle_failsWithInvalidPublicKey() {
        server.on("/api/account/key", StubServer.json(200,
                "{\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\",\"suite\":\"CAPSARA-PQ1\"},"
                        + "\"publicKeyFingerprint\":\"fp\"}"));

        Throwable thrown = catchThrowable(() -> client.getCurrentPublicKeyAsync().join());

        assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("INVALID_PUBLIC_KEY");
    }

    @Test
    void accountKeyResponse_withAMemberTwiceOutsideTheBundle_failsWithValidationError() {
        server.on("/api/account/key", StubServer.json(200,
                "{\"publicKeyFingerprint\":\"a\",\"publicKeyFingerprint\":\"b\"}"));

        Throwable thrown = catchThrowable(() -> client.getCurrentPublicKeyAsync().join());

        assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("VALIDATION_ERROR");
    }

    @Test
    void rotate_withReason_sendsItAndKeepsOnePreviousCopy() throws Exception {
        server.on("/api/account/key", StubServer.json(200,
                KEY_OK));
        client.addPreviousPrivateKey(OLD_KEY);

        client.rotateKeyAsync(options(null, "compromised")).join();

        assertThat(server.requestsTo("/api/account/key").get(0).body).contains("\"reason\":\"compromised\"");
        assertThat((List<?>) field("previousPrivateKeys")).hasSize(1);
    }

    @Test
    void rotate_withoutReason_sendsNoReason() {
        server.on("/api/account/key", StubServer.json(200,
                KEY_OK));

        client.rotateKeyAsync(options(null, null)).join();

        assertThat(server.requestsTo("/api/account/key").get(0).body).doesNotContain("reason");
    }

    @Test
    void addPreviousPrivateKey_twice_keepsOneCopy() throws Exception {
        String other = SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle();

        client.addPreviousPrivateKey(other);
        client.addPreviousPrivateKey(other);

        assertThat((List<?>) field("previousPrivateKeys")).hasSize(1);
    }

    @Test
    void rotate_networkFailure_isAccountNetworkErrorAndKeepsTheCurrentKey() throws Exception {
        server.on("/api/account/key", StubServer.dropConnection());

        Throwable thrown = catchThrowable(() -> client.rotateKeyAsync(options(null, "r")).join());

        assertThat(thrown.getCause()).isInstanceOf(com.capsara.sdk.exceptions.CapsaraAccountException.class);
        assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("NETWORK_ERROR");
        assertThat(field("creatorPrivateKey")).isSameAs(oldKey);
    }

    @Test
    void rotate_callbackFailure_sendsNothingAndKeepsTheCurrentKey() throws Exception {
        IllegalStateException storageDown = new IllegalStateException("storage down");

        Throwable thrown = catchThrowable(() -> client.rotateKeyAsync(options(keyPair -> {
            throw storageDown;
        }, null)).join());

        assertThat(thrown).isInstanceOf(CompletionException.class).hasCauseReference(storageDown);
        assertThat(server.requestsTo("/api/account/key")).isEmpty();
        assertThat(field("creatorPrivateKey")).isSameAs(oldKey);
        assertThat((List<?>) field("previousPrivateKeys")).isEmpty();
    }

    @Test
    void rotate_serverRejection_keepsTheCurrentKeyButTheCallerHasTheNewBundle() throws Exception {
        server.on("/api/account/key", StubServer.json(400,
                "{\"error\":{\"code\":\"FINGERPRINT_MISMATCH\",\"message\":\"Fingerprint does not match\"}}"));
        AtomicReference<GeneratedKeyBundle> handed = new AtomicReference<>();

        Throwable thrown = catchThrowable(() -> client.rotateKeyAsync(options(handed::set, null)).join());

        assertThat(thrown.getCause()).isInstanceOf(CapsaraException.class);
        assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("FINGERPRINT_MISMATCH");
        assertThat(handed.get()).isNotNull();
        assertThat(handed.get().getPrivateKeyBundle()).contains("capsara-private-key-bundle");
        assertThat(field("creatorPrivateKey")).isSameAs(oldKey);
        assertThat((List<?>) field("previousPrivateKeys")).isEmpty();
    }
}
