package com.capsara.sdk;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Caller-reachable client failures carry an SDK code and status 0. */
class CapsaraClientCodedErrorsTest {

    private static final GeneratedKeyBundle KEYS = SharedKeyFixture.getPrimaryKeyBundle();

    private StubServer server;
    private CapsaraClient client;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(1, Duration.ofMillis(1), Duration.ofMillis(1)));
        client = new CapsaraClient(server.baseUrl(), options);
    }

    @AfterEach
    void stop() {
        client.close();
        server.close();
    }

    private static CapsaraException failure(CompletableFuture<?> future) {
        Throwable thrown = catchThrowable(future::join);
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isInstanceOf(CapsaraException.class);
        return (CapsaraException) thrown.getCause();
    }

    private static void assertCode(CapsaraException ex, String code) {
        assertThat(ex.getCode()).isEqualTo(code);
        assertThat(ex.getStatusCode()).isZero();
    }

    private void login() {
        server.on("/api/auth/login", StubServer.json(200,
                "{\"party\":{\"id\":\"party_me\"},\"accessToken\":\"a\",\"refreshToken\":\"r\",\"expiresIn\":900}"));
        client.loginAsync(new AuthCredentials("party_me", "pw")).join();
    }

    @Test
    void getWithoutPrivateKey_isMissingPrivateKeyBeforeAnyRequest() {
        CapsaraException ex = failure(client.getCapsaAsync(TestHelpers.generateCapsaId()));

        assertThat(ex).isExactlyInstanceOf(CapsaraException.class);
        assertCode(ex, "MISSING_PRIVATE_KEY");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void downloadOnCacheMissWithoutPrivateKey_isMissingPrivateKey() {
        CapsaraException ex = failure(client.downloadFileAsync(
                TestHelpers.generateCapsaId(), TestHelpers.generateFileId()));

        assertCode(ex, "MISSING_PRIVATE_KEY");
    }

    @Test
    void builderOrSendBeforeLogin_isNotLoggedIn_evenWithoutAKey() {
        assertCode(failure(client.createCapsaBuilderAsync()), "NOT_LOGGED_IN");
        assertCode(failure(client.sendCapsasAsync(new CapsaBuilder[0])), "NOT_LOGGED_IN");
    }

    @Test
    void builderAfterLoginWithoutKey_isMissingPrivateKey() {
        login();

        assertCode(failure(client.createCapsaBuilderAsync()), "MISSING_PRIVATE_KEY");
    }

    @Test
    void sendWithNoCapsas_isValidationErrorWithoutDetails() {
        login();

        CapsaraException ex = failure(client.sendCapsasAsync(new CapsaBuilder[0]));

        assertCode(ex, "VALIDATION_ERROR");
        assertThat(ex.getDetails()).isNull();
    }

    @Test
    void downloadOfAFileNotInTheCapsa_isFileNotFound() throws Exception {
        String creatorId = "party_creator_coded";
        BuiltCapsa built;
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(creatorId, KEYS.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(7));
            builder.addRecipient("party_me").addTextFile("a.txt", "hello");
            built = BuilderVectorHooks.build(builder, new PartyKey[]{
                TestHelpers.createMockPartyKey(creatorId, KEYS),
                TestHelpers.createMockPartyKey("party_me", SharedKeyFixture.getSecondaryKeyBundle())});
        }
        String capsaId = built.getCapsa().getPackageId();
        String missing = TestHelpers.generateFileId();
        server.on("/api/capsas/" + capsaId, StubServer.jsonBytes(200,
                TestHelpers.responseBody(built, creatorId, KEYS, "party_me")));
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());

        CapsaraException ex = failure(client.downloadFileAsync(capsaId, missing));

        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertCode(ex, "FILE_NOT_FOUND");
        assertThat(ex.getDetails()).isEqualTo(Map.of("capsaId", capsaId, "fileId", missing));
    }

    @Test
    void setPrivateKey_withAnUnusableBundle_isInvalidPrivateKeyWithTheFixedMessage() throws Exception {
        ObjectNode badFingerprint = (ObjectNode) JsonMapper.getInstance().readTree(KEYS.getPrivateKeyBundle());
        badFingerprint.put("fingerprint", "0".repeat(64));
        String[] unusable = {
            "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----", "", "not json",
            badFingerprint.toString()};

        for (String text : unusable) {
            CapsaraException ex = (CapsaraException) catchThrowable(() -> client.setPrivateKey(text));

            assertThat(ex).isExactlyInstanceOf(CapsaraException.class);
            assertCode(ex, "INVALID_PRIVATE_KEY");
            assertThat(ex.getMessage()).isEqualTo(Suite.messageFor("INVALID_PRIVATE_KEY"));
            assertThat(ex.getDetails()).isNull();
        }
    }

    @Test
    void generatedKeyBundle_isAcceptedByTheClient() {
        GeneratedKeyBundle generated = CapsaraClient.generateKeyBundle();

        client.setPrivateKey(generated.getPrivateKeyBundle());
        client.addPreviousPrivateKey(generated.getPrivateKeyBundle());

        assertThat(generated.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(generated.getPublicKeyFingerprint()).matches("[0-9a-f]{64}");
    }

    @Test
    void addFileWithUnreadablePathOrNoSource_isValidationError() {
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder("party_me", KEYS.getPrivateKeyBundle(), null)) {
            assertThatThrownBy(() -> builder.addFile("Z:/definitely/missing/file.bin"))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> assertCode((CapsaraException) e, "VALIDATION_ERROR"));
            assertThatThrownBy(() -> builder.addFile(FileInput.fromBytes(null, "x.bin")))
                    .isInstanceOf(CapsaraException.class)
                    .satisfies(e -> assertCode((CapsaraException) e, "VALIDATION_ERROR"));
        }
    }
}
