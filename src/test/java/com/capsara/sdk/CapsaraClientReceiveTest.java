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
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaStatus;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Receive through the client: the capsa's own creator key, no key lookups, rotated keys, refused responses. */
class CapsaraClientReceiveTest {

    private static final String CREATOR = "party_creator_client";
    private static final String RECIPIENT = "party_recipient_client";
    private static final String SUBJECT = "Quarterly report";

    private StubServer server;
    private CapsaraClient client;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        client = new CapsaraClient(server.baseUrl(), options);
    }

    @AfterEach
    void stop() {
        client.close();
        server.close();
    }

    private static BuiltCapsa buildFor(GeneratedKeyBundle recipientKeys) throws Exception {
        GeneratedKeyBundle creatorKeys = SharedKeyFixture.getPrimaryKeyBundle();
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creatorKeys.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(7));
            builder.addRecipient(RECIPIENT).addTextFile("a.txt", "hello").withSubject(SUBJECT);
            return BuilderVectorHooks.build(builder, new PartyKey[]{
                TestHelpers.createMockPartyKey(CREATOR, creatorKeys),
                TestHelpers.createMockPartyKey(RECIPIENT, recipientKeys)});
        }
    }

    /** The capsa as the API returns it to the recipient: only the recipient's own keychain entry. */
    private static byte[] ownEntryBody(BuiltCapsa built) {
        return TestHelpers.responseBody(built, CREATOR, SharedKeyFixture.getPrimaryKeyBundle(), RECIPIENT);
    }

    /** The same response with every keychain entry in it; the digests already cover all of them. */
    private static byte[] allEntriesBody(BuiltCapsa built) throws Exception {
        ObjectNode capsa = (ObjectNode) JsonMapper.getInstance().readTree(ownEntryBody(built));
        ((ObjectNode) capsa.get("keychain")).set("keys",
                JsonMapper.getInstance().valueToTree(built.getCapsa().getKeychain().getKeys()));
        return capsa.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String idOf(BuiltCapsa built) {
        return built.getCapsa().getPackageId();
    }

    private static CapsaraCapsaException capsaFailure(Throwable thrown) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isInstanceOf(CapsaraCapsaException.class);
        return (CapsaraCapsaException) thrown.getCause();
    }

    @Test
    void receive_verifiesWithTheCapsasCreatorKeyAndNeverLooksUpPartyKeys() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        DecryptedCapsa decrypted = client.getCapsaAsync(idOf(built)).join();

        assertThat(decrypted.getSubject()).isEqualTo(SUBJECT);
        assertThat(decrypted.getCreatorKeyFingerprint())
                .isEqualTo(SharedKeyFixture.getPrimaryKeyBundle().getPublicKeyFingerprint());
        assertThat(decrypted.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(decrypted.getSignatures()).hasSize(2);
        assertThat(server.requestsTo("/api/party/keys")).isEmpty();
    }

    @Test
    void receive_loggedInParty_picksItsOwnEntryFromSeveral() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        server.on("/api/auth/login", StubServer.json(200, "{\"party\":{\"id\":\"" + RECIPIENT + "\","
                + "\"email\":\"a@b.c\",\"name\":\"Me\",\"kind\":\"user\"},\"accessToken\":\"access-1\","
                + "\"refreshToken\":\"refresh-1\",\"expiresIn\":900}"));
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, allEntriesBody(built)));
        client.loginAsync(new AuthCredentials(RECIPIENT, "pw")).join();
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        DecryptedCapsa decrypted = client.getCapsaAsync(idOf(built)).join();

        assertThat(decrypted.getSubject()).isEqualTo(SUBJECT);
    }

    @Test
    void receive_noPartyIdAndSeveralEntries_failsWithPrivateKeyNotAvailable() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, allEntriesBody(built)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());

        assertThat(capsaFailure(thrown).getCode()).isEqualTo("PRIVATE_KEY_NOT_AVAILABLE");
    }

    @Test
    void receive_capsaEncryptedToRotatedKey_opensWithPreviousKey() throws Exception {
        GeneratedKeyBundle oldKeys = SharedKeyFixture.getSecondaryKeyBundle();
        GeneratedKeyBundle newKeys = SharedKeyFixture.getTertiaryKeyBundle();
        BuiltCapsa built = buildFor(oldKeys);
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)));
        client.setPrivateKey(newKeys.getPrivateKeyBundle());
        client.addPreviousPrivateKey(oldKeys.getPrivateKeyBundle());

        DecryptedCapsa decrypted = client.getCapsaAsync(idOf(built)).join();

        assertThat(decrypted.getSubject()).isEqualTo(SUBJECT);
    }

    @Test
    void receive_previousKeysFromOptions_areUsed() throws Exception {
        GeneratedKeyBundle oldKeys = SharedKeyFixture.getSecondaryKeyBundle();
        GeneratedKeyBundle newKeys = SharedKeyFixture.getTertiaryKeyBundle();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setPreviousPrivateKeys(List.of(oldKeys.getPrivateKeyBundle()));
        BuiltCapsa built = buildFor(oldKeys);
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)));

        try (CapsaraClient withOptions = new CapsaraClient(server.baseUrl(), options)) {
            withOptions.setPrivateKey(newKeys.getPrivateKeyBundle());
            assertThat(withOptions.getCapsaAsync(idOf(built)).join().getSubject()).isEqualTo(SUBJECT);
        }
    }

    @Test
    void receive_withoutTheKeyItWasEncryptedTo_failsWithPrivateKeyNotAvailable() throws Exception {
        BuiltCapsa built = buildFor(SharedKeyFixture.getSecondaryKeyBundle());
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)));
        client.setPrivateKey(SharedKeyFixture.getTertiaryKeyBundle().getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());

        CapsaraCapsaException ex = capsaFailure(thrown);
        assertThat(ex.getCode()).isEqualTo("PRIVATE_KEY_NOT_AVAILABLE");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getMessage()).isEqualTo(Suite.messageFor("PRIVATE_KEY_NOT_AVAILABLE"));
        assertThat(((Map<?, ?>) ex.getDetails()).get("capsaId")).isEqualTo(idOf(built));
        assertThat(((Map<?, ?>) ex.getDetails()).get("fingerprint"))
                .isEqualTo(SharedKeyFixture.getSecondaryKeyBundle().getPublicKeyFingerprint());
    }

    @Test
    void receive_expiredCapsa_surfacesTheServerCode() {
        String capsaId = TestHelpers.generateCapsaId();
        server.on("/api/capsas/" + capsaId, StubServer.json(410,
                "{\"error\":{\"code\":\"ENVELOPE_EXPIRED\",\"message\":\"Capsa has expired\","
                        + "\"details\":{\"status\":\"expired\",\"expiredAt\":\"2026-11-01T00:00:00Z\"}}}"));
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(capsaId).join());

        CapsaraCapsaException ex = capsaFailure(thrown);
        assertThat(ex.getCode()).isEqualTo("ENVELOPE_EXPIRED");
        assertThat(ex.getStatusCode()).isEqualTo(410);
    }

    @Test
    void receive_responseForAnotherCapsa_failsWithSignatureVerificationFailed() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa asked = buildFor(recipientKeys);
        BuiltCapsa other = buildFor(recipientKeys);
        server.on("/api/capsas/" + idOf(asked), StubServer.jsonBytes(200, ownEntryBody(other)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(idOf(asked)).join());

        CapsaraCapsaException ex = capsaFailure(thrown);
        assertThat(ex.getCode()).isEqualTo("SIGNATURE_VERIFICATION_FAILED");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(((Map<?, ?>) ex.getDetails()).get("capsaId")).isEqualTo(idOf(asked));
    }

    @Test
    void receive_responseWithoutKeychainDigests_failsWithSignatureVerificationFailed() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        ObjectNode capsa = (ObjectNode) JsonMapper.getInstance().readTree(ownEntryBody(built));
        ((ObjectNode) capsa.get("keychain")).remove("digests");
        server.on("/api/capsas/" + idOf(built),
                StubServer.jsonBytes(200, capsa.toString().getBytes(StandardCharsets.UTF_8)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());

        assertThat(capsaFailure(thrown).getCode()).isEqualTo("SIGNATURE_VERIFICATION_FAILED");
    }

    @Test
    void receive_responseWithChangedSignedContent_failsWithSignatureVerificationFailed() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        ObjectNode capsa = (ObjectNode) JsonMapper.getInstance().readTree(ownEntryBody(built));
        capsa.put("keyCommitment", "f".repeat(64));
        server.on("/api/capsas/" + idOf(built),
                StubServer.jsonBytes(200, capsa.toString().getBytes(StandardCharsets.UTF_8)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());

        assertThat(capsaFailure(thrown).getCode()).isEqualTo("SIGNATURE_VERIFICATION_FAILED");
    }

    @Test
    void receive_capsaInTheEarlierFormat_failsWithUnsupportedSuite() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        ObjectNode capsa = (ObjectNode) JsonMapper.getInstance().readTree(ownEntryBody(built));
        capsa.putObject("signature").put("algorithm", "RS256").put("signature", "s");
        server.on("/api/capsas/" + idOf(built),
                StubServer.jsonBytes(200, capsa.toString().getBytes(StandardCharsets.UTF_8)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());

        CapsaraCapsaException ex = capsaFailure(thrown);
        assertThat(ex.getCode()).isEqualTo("UNSUPPORTED_SUITE");
        assertThat(ex.getMessage()).isEqualTo(Suite.messageFor("UNSUPPORTED_SUITE"));
    }

    @Test
    void receive_capsaWithoutVersionAndSuite_failsWithUnsupportedSuite() throws Exception {
        String capsaId = TestHelpers.generateCapsaId();
        String earlier = "{\"id\":\"" + capsaId + "\",\"creator\":\"" + CREATOR + "\","
                + "\"creatorPublicKey\":\"-----BEGIN PUBLIC KEY-----\",\"signature\":{\"algorithm\":\"RS256\"},"
                + "\"keychain\":{\"algorithm\":\"RSA-OAEP\",\"keys\":[]},\"files\":[]}";
        server.on("/api/capsas/" + capsaId, StubServer.json(200, earlier));
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(capsaId).join());

        assertThat(capsaFailure(thrown).getCode()).isEqualTo("UNSUPPORTED_SUITE");
    }

    @Test
    void receive_bodyWithAMemberNameTwice_failsWithValidationError() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        String text = new String(ownEntryBody(built), StandardCharsets.UTF_8);
        String twice = "{\"creator\":\"" + CREATOR + "\"," + text.substring(1);
        server.on("/api/capsas/" + idOf(built), StubServer.json(200, twice));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());

        CapsaraCapsaException ex = capsaFailure(thrown);
        assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(ex.getStatusCode()).isZero();
        Throwable raw = catchThrowable(() -> client.getCapsaRawAsync(idOf(built)).join());
        assertThat(capsaFailure(raw).getCode()).isEqualTo("VALIDATION_ERROR");
    }

    @Test
    void receive_bodyThatIsNotUtf8_failsWithValidationError() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        byte[] good = ownEntryBody(built);
        byte[] bad = Arrays.copyOf(good, good.length + 1);
        bad[good.length] = (byte) 0xff;
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, bad));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        Throwable decrypted = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());
        Throwable raw = catchThrowable(() -> client.getCapsaRawAsync(idOf(built)).join());

        for (Throwable thrown : new Throwable[]{decrypted, raw}) {
            CapsaraCapsaException ex = capsaFailure(thrown);
            assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
            assertThat(ex.getStatusCode()).isZero();
        }
    }

    @Test
    void receive_memberTwiceInsideASignatureOrTheCreatorSigningKeys_failsWithThatObjectsCode() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        String text = new String(ownEntryBody(built), StandardCharsets.UTF_8);
        String inSignature = text.replace("\"signatures\":[{", "\"signatures\":[{\"algorithm\":\"x\",");
        String inSigningKeys = text.replace("\"creatorSigningKeys\":{",
                "\"creatorSigningKeys\":{\"mlDsa87PublicKey\":\"x\",");
        assertThat(inSignature).isNotEqualTo(text);
        assertThat(inSigningKeys).isNotEqualTo(text);
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        server.set("/api/capsas/" + idOf(built), StubServer.json(200, inSignature));
        Throwable signature = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());
        server.set("/api/capsas/" + idOf(built), StubServer.json(200, inSigningKeys));
        Throwable signingKeys = catchThrowable(() -> client.getCapsaAsync(idOf(built)).join());

        assertThat(capsaFailure(signature).getCode()).isEqualTo("INVALID_SIGNATURE_SET");
        assertThat(capsaFailure(signingKeys).getCode()).isEqualTo("INVALID_PUBLIC_KEY");
    }

    @Test
    void receive_bodyThatIsNotJson_failsWithInvalidResponse() {
        String capsaId = TestHelpers.generateCapsaId();
        server.on("/api/capsas/" + capsaId, StubServer.text(200, "<html>gateway</html>"));
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());

        Throwable thrown = catchThrowable(() -> client.getCapsaAsync(capsaId).join());

        assertThat(capsaFailure(thrown).getCode()).isEqualTo("INVALID_RESPONSE");
    }

    @Test
    void receive_badCapsaIdArgument_failsWithValidationErrorAndSendsNothing() {
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());

        Throwable decrypted = catchThrowable(() -> client.getCapsaAsync("capsa_123").join());
        Throwable raw = catchThrowable(() -> client.getCapsaRawAsync("../party/keys").join());
        Throwable download = catchThrowable(() -> client.downloadFileAsync("capsa_x", TestHelpers.generateFileId())
                .join());

        for (Throwable thrown : new Throwable[]{decrypted, raw, download}) {
            assertThat(thrown).isInstanceOf(CompletionException.class);
            CapsaraException ex = (CapsaraException) thrown.getCause();
            assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
            assertThat(ex.getStatusCode()).isZero();
        }
        assertThat(server.requests()).isEmpty();
    }

    private static void assertMissingArgument(Throwable thrown, String argument) {
        assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException ex = (CapsaraException) thrown;
        assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(ex.getMessage()).isEqualTo("Missing required argument: " + argument);
        assertThat(ex.getDetails()).isEqualTo(java.util.Map.of("reason", "MISSING_ARGUMENT", "argument", argument));
    }

    private static void assertInvalidPrivateKey(Throwable thrown) {
        assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException ex = (CapsaraException) thrown;
        assertThat(ex.getCode()).isEqualTo("INVALID_PRIVATE_KEY");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getMessage()).isEqualTo(Suite.messageFor("INVALID_PRIVATE_KEY"));
        assertThat(ex.getDetails()).isNull();
    }

    private Object field(String name) throws Exception {
        java.lang.reflect.Field field = CapsaraClient.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(client);
    }

    @Test
    void addPreviousPrivateKey_rejectsEmptyAndUnusableKeys_withoutAddingThem() throws Exception {
        assertInvalidPrivateKey(catchThrowable(() -> client.addPreviousPrivateKey("")));
        assertInvalidPrivateKey(catchThrowable(() -> client.addPreviousPrivateKey(
                "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----")));
        assertMissingArgument(catchThrowable(() -> client.addPreviousPrivateKey(null)), "privateKey");

        assertThat((List<?>) field("previousPrivateKeys")).isEmpty();
    }

    @Test
    void setPrivateKey_rejectsAnUnusableKey_andKeepsTheCurrentOne() throws Exception {
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());
        Object current = field("creatorPrivateKey");
        assertThat(current).isNotNull();

        assertInvalidPrivateKey(catchThrowable(() -> client.setPrivateKey("garbage")));
        assertMissingArgument(catchThrowable(() -> client.setPrivateKey(null)), "privateKey");

        assertThat(field("creatorPrivateKey")).isSameAs(current);
    }

    @Test
    void previousKeysOption_withAnUnusableKey_isRejectedAtConstruction() {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setPreviousPrivateKeys(List.of(
                SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle(), "garbage"));

        assertInvalidPrivateKey(catchThrowable(() -> new CapsaraClient(server.baseUrl(), options)));
    }

    @Test
    void addPreviousPrivateKeys_addsEveryBundle_soACapsaWrappedToAnyOfThemOpens() throws Exception {
        GeneratedKeyBundle oldKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(oldKeys);
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)));
        client.setPrivateKey(SharedKeyFixture.getTertiaryKeyBundle().getPrivateKeyBundle());

        client.addPreviousPrivateKeys(SharedKeyFixture.getPrimaryKeyBundle().getPrivateKeyBundle(),
                oldKeys.getPrivateKeyBundle());

        assertThat((List<?>) field("previousPrivateKeys")).hasSize(2);
        assertThat(client.getCapsaAsync(idOf(built)).join().getSubject()).isEqualTo(SUBJECT);
    }

    @Test
    void addPreviousPrivateKeys_withOneUnusableBundle_addsNone() throws Exception {
        String usable = SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle();

        assertInvalidPrivateKey(catchThrowable(() -> client.addPreviousPrivateKeys(usable, "garbage")));
        assertInvalidPrivateKey(catchThrowable(() -> client.addPreviousPrivateKeys(usable, null)));

        assertThat((List<?>) field("previousPrivateKeys")).isEmpty();
    }

    @Test
    void addPreviousPrivateKeys_withNothingGiven_addsNothing() throws Exception {
        client.addPreviousPrivateKeys();
        assertMissingArgument(catchThrowable(() -> client.addPreviousPrivateKeys((String[]) null)), "privateKeys");

        assertThat((List<?>) field("previousPrivateKeys")).isEmpty();
    }

    @Test
    void getCapsa_returnsTheDecryptedCapsaWithItsStatusAndSizeFigures() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        DecryptedCapsa decrypted = client.getCapsaAsync(idOf(built)).join();

        assertThat(decrypted.getSubject()).isEqualTo(SUBJECT);
        assertThat(decrypted.getStatus()).isEqualTo(CapsaStatus.ACTIVE);
        assertThat(decrypted.getStats().getFileCount()).isEqualTo(1);
        assertThat(decrypted.getStats().getTotalSize()).isEqualTo(built.getFiles()[0].getMetadata().getSize());
        assertThat(decrypted.getStats().getLastAccessedAt()).isNull();
    }

    @Test
    void getCapsaRaw_returnsTheRecordStillEncrypted_andNeedsNoPrivateKey() throws Exception {
        BuiltCapsa built = buildFor(SharedKeyFixture.getSecondaryKeyBundle());
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)));

        Capsa raw = client.getCapsaRawAsync(idOf(built)).join();

        assertThat(raw.getId()).isEqualTo(idOf(built));
        assertThat(raw.getStatus()).isEqualTo(CapsaStatus.ACTIVE);
        assertThat(raw.getEncryptedSubject()).isEqualTo(built.getCapsa().getEncryptedSubject()).isNotEqualTo(SUBJECT);
    }

    @Test
    @SuppressWarnings("deprecation")
    void getDecryptedCapsa_isKeptAsAnAliasOfGetCapsa() throws Exception {
        GeneratedKeyBundle recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
        BuiltCapsa built = buildFor(recipientKeys);
        server.on("/api/capsas/" + idOf(built), StubServer.jsonBytes(200, ownEntryBody(built)),
                StubServer.jsonBytes(200, ownEntryBody(built)));
        client.setPrivateKey(recipientKeys.getPrivateKeyBundle());

        DecryptedCapsa byAlias = client.getDecryptedCapsaAsync(idOf(built)).join();
        DecryptedCapsa forDelegate = client.getDecryptedCapsaAsync(idOf(built), null).join();

        assertThat(byAlias.getSubject()).isEqualTo(SUBJECT);
        assertThat(forDelegate.getSubject()).isEqualTo(SUBJECT);
        assertThat(CapsaraClient.class.getMethod("getDecryptedCapsaAsync", String.class)
                .isAnnotationPresent(Deprecated.class)).isTrue();
    }
}
