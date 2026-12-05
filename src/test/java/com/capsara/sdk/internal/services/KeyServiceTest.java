package com.capsara.sdk.internal.services;

import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Party-key lookups stay within the server's cap of 500 ids per request. */
class KeyServiceTest {

    private static final String KEYS = "/api/party/keys";

    private StubServer server;
    private ConcurrencyConfig concurrency;
    private KeyService keys;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        concurrency = new ConcurrencyConfig();
        keys = new KeyService(HttpClientFactory.create(null), server.baseUrl(), () -> "t", null,
                new RetryConfig(1, Duration.ZERO, 1.0, Duration.ZERO), null, concurrency);
    }

    @AfterEach
    void stop() {
        server.close();
        concurrency.shutdown();
    }

    private static String[] ids(int count) {
        String[] ids = new String[count];
        for (int i = 0; i < count; i++) {
            ids[i] = "party_" + i;
        }
        return ids;
    }

    private List<JsonNode> requestedIds() throws Exception {
        List<JsonNode> bodies = new java.util.ArrayList<>();
        for (StubServer.Recorded request : server.requestsTo(KEYS)) {
            bodies.add(JsonMapper.getInstance().readTree(request.body).get("ids"));
        }
        return bodies;
    }

    @Test
    void fiveHundredIds_goInOneRequest() throws Exception {
        server.on(KEYS, StubServer.json(200, "{\"parties\":[" + record("party_0", "f") + "]}"));

        PartyKey[] result = keys.fetchPartyKeysAsync(ids(500)).join();

        assertThat(result).hasSize(1);
        assertThat(requestedIds()).singleElement().satisfies(body -> assertThat(body.size()).isEqualTo(500));
    }

    @Test
    void moreThanFiveHundredIds_areSplitAndTheResultsConcatenated() throws Exception {
        server.on(KEYS,
                StubServer.json(200, "{\"parties\":[" + record("party_0", "f0") + "]}"),
                StubServer.json(200, "{\"parties\":[" + record("party_500", "f500") + "]}"));

        PartyKey[] result = keys.fetchPartyKeysAsync(ids(501)).join();

        assertThat(result).extracting(PartyKey::getId).containsExactly("party_0", "party_500");
        List<JsonNode> bodies = requestedIds();
        assertThat(bodies).hasSize(2);
        assertThat(bodies.get(0).size()).isEqualTo(500);
        assertThat(bodies.get(1).size()).isEqualTo(1);
        assertThat(bodies.get(1).get(0).asText()).isEqualTo("party_500");
    }

    @Test
    void duplicateIds_areSentOnce() throws Exception {
        server.on(KEYS, StubServer.json(200, "{\"parties\":[]}"));
        String[] withDuplicates = new String[600];
        String[] unique = ids(300);
        System.arraycopy(unique, 0, withDuplicates, 0, 300);
        System.arraycopy(unique, 0, withDuplicates, 300, 300);

        keys.fetchPartyKeysAsync(withDuplicates).join();

        assertThat(requestedIds()).singleElement().satisfies(body -> assertThat(body.size()).isEqualTo(300));
    }

    private static String record(String id, String fingerprint) {
        return "{\"id\":\"" + id + "\",\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\"},\"fingerprint\":\""
                + fingerprint + "\"}";
    }

    private Throwable lookupFailure() {
        return catchThrowable(() -> keys.fetchPartyKeysAsync(new String[]{"party_1", "party_2"}).join());
    }

    private static CapsaraException readerFailure(String body) {
        Throwable thrown = catchThrowable(() -> KeyService.readPartyKeys(body.getBytes(StandardCharsets.UTF_8)));
        assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
        return (CapsaraException) thrown;
    }

    private static void assertInvalidResponse(CapsaraException error, String label) {
        assertThat(error.getCode()).as(label).isEqualTo("INVALID_RESPONSE");
        assertThat(error.getStatusCode()).as(label).isZero();
        assertThat(error.getDetails()).as(label).isNull();
        assertThat(error.getMessage()).as(label).isEqualTo(KeyService.INVALID_PARTY_KEYS_RESPONSE_MESSAGE);
    }

    @Test
    void malformedPartyRecord_failsTheWholeLookupWithInvalidResponse() {
        // A record that is not the server's shape is never dropped silently: the same rule in every SDK
        String bundle = "\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\"}";
        String[] malformed = {
            "\"party_2\"",
            "{" + bundle + "}",
            "{\"id\":\"\"," + bundle + "}",
            "{\"id\":\"party_2\"}",
            "{\"id\":\"party_2\",\"publicKeyBundle\":null,\"fingerprint\":\"f\"}",
            "{\"id\":\"party_2\"," + bundle + ",\"fingerprint\":5}",
            "{\"id\":\"party_2\"," + bundle + ",\"fingerprint\":\"\"}",
            "{\"id\":\"party_2\"," + bundle + ",\"fingerprint\":null}",
            "{\"id\":\"party_2\"," + bundle + ",\"fingerprint\":\"f\",\"isDelegate\":\"party_1\"}",
            "{\"id\":\"party_2\"," + bundle + ",\"fingerprint\":\"f\",\"isDelegate\":[\"party_1\",7]}",
        };
        for (String record : malformed) {
            server.on(KEYS, StubServer.json(200, "{\"parties\":[" + record("party_1", "f") + "," + record + "]}"));

            Throwable thrown = lookupFailure();

            assertThat(thrown).as(record).isInstanceOf(CompletionException.class);
            assertInvalidResponse((CapsaraException) thrown.getCause(), record);
        }
    }

    @Test
    void reader_recordWithoutOrWithEmptyFingerprint_isInvalidResponseEvenAfterAGoodRecord() {
        for (String fingerprint : new String[]{"", ",\"fingerprint\":\"\"", ",\"fingerprint\":null"}) {
            String bad = "{\"id\":\"party_2\",\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\"}" + fingerprint + "}";

            assertInvalidResponse(readerFailure("{\"parties\":[" + record("party_1", "f") + "," + bad + "]}"),
                    "after a good record, " + fingerprint);
            assertInvalidResponse(readerFailure("{\"parties\":[" + bad + "]}"), "alone, " + fingerprint);
        }
    }

    @Test
    void reader_bundleMissingOrNull_isInvalidResponse() {
        assertInvalidResponse(readerFailure("{\"parties\":[{\"id\":\"p\",\"fingerprint\":\"f\"}]}"), "missing");
        assertInvalidResponse(readerFailure(
                "{\"parties\":[{\"id\":\"p\",\"publicKeyBundle\":null,\"fingerprint\":\"f\"}]}"), "null");
    }

    @Test
    void reader_partyThatAppearsTwice_refusesTheWholeResponse() {
        String twice = "{\"parties\":[" + record("party_1", "f") + "," + record("party_2", "f") + ","
                + record("party_1", "g") + "]}";

        assertInvalidResponse(readerFailure(twice), "same id twice");
        assertInvalidResponse(readerFailure("{\"parties\":[" + record("p", "f") + "," + record("p", "f") + "]}"),
                "identical records");
    }

    @Test
    void reader_bundleThatIsAStringOrHasExtraMembers_passesBecauseTheBuilderRefusesIt() {
        PartyKey[] asString = KeyService.readPartyKeys(
                "{\"parties\":[{\"id\":\"p\",\"publicKeyBundle\":\"text\",\"fingerprint\":\"f\"}]}"
                        .getBytes(StandardCharsets.UTF_8));
        PartyKey[] withExtra = KeyService.readPartyKeys(
                ("{\"parties\":[{\"id\":\"p\",\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\",\"extra\":1},"
                        + "\"fingerprint\":\"f\"}]}").getBytes(StandardCharsets.UTF_8));

        assertThat(asString).hasSize(1);
        assertThat(asString[0].getPublicKeyBundle().toMap()).isNull();
        assertThat(withExtra[0].getPublicKeyBundle().toMap()).containsKey("extra");
    }

    @Test
    void reader_duplicateMemberInsideABundle_isInvalidPublicKey() {
        CapsaraException error = readerFailure("{\"parties\":[{\"id\":\"p\",\"publicKeyBundle\":"
                + "{\"suite\":\"CAPSARA-PQ1\",\"suite\":\"CAPSARA-PQ1\"},\"fingerprint\":\"f\"}]}");

        assertThat(error.getCode()).isEqualTo("INVALID_PUBLIC_KEY");
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getMessage()).isEqualTo(Suite.messageFor("INVALID_PUBLIC_KEY"));
    }

    @Test
    void reader_duplicateMemberOutsideABundle_isValidationError() {
        for (String body : new String[]{
            "{\"parties\":[],\"parties\":[]}",
            "{\"parties\":[{\"id\":\"p\",\"id\":\"q\",\"publicKeyBundle\":{},\"fingerprint\":\"f\"}]}",
            "{\"parties\":[{\"id\":\"p\",\"publicKeyBundle\":{},\"fingerprint\":\"f\",\"fingerprint\":\"g\"}]}"}) {
            CapsaraException error = readerFailure(body);

            assertThat(error.getCode()).as(body).isEqualTo("VALIDATION_ERROR");
            assertThat(error.getStatusCode()).as(body).isZero();
        }
    }

    @Test
    void reader_notJsonOrTruncatedAfterAnEarlierDuplicate_isInvalidResponse() {
        assertInvalidResponse(readerFailure("not json"), "not json");
        assertInvalidResponse(readerFailure(""), "empty");
        assertInvalidResponse(readerFailure("{\"parties\":[],\"parties\":["), "truncated after a duplicate");
        assertInvalidResponse(readerFailure("{\"parties\":[]} {}"), "two values");
    }

    @Test
    void reader_invalidUtf8_isInvalidResponse() {
        byte[] body = "{\"parties\":[],\"x\":\"".getBytes(StandardCharsets.UTF_8);
        byte[] bytes = Arrays.copyOf(body, body.length + 3);
        bytes[body.length] = (byte) 0xff;
        bytes[body.length + 1] = '"';
        bytes[body.length + 2] = '}';

        Throwable thrown = catchThrowable(() -> KeyService.readPartyKeys(bytes));

        assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown;
        assertThat(error.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getDetails()).isNull();
        assertThat(error.getMessage()).isEqualTo(KeyService.INVALID_PARTY_KEYS_RESPONSE_MESSAGE);
    }

    @Test
    void reader_keepsTheBundlesTheServerSentUnchanged() {
        GeneratedKeyBundle generated = SharedKeyFixture.getSecondaryKeyBundle();

        PartyKey[] parties = KeyService.readPartyKeys(TestHelpers.partyKeysBody(
                TestHelpers.createMockPartyKey("party_1", generated)));

        assertThat(parties).hasSize(1);
        assertThat(parties[0].getFingerprint()).isEqualTo(generated.getPublicKeyFingerprint());
        assertThat(parties[0].getPublicKeyBundle().toMap()).isEqualTo(generated.getPublicKeyBundle().toMap());
    }

    @Test
    void delegateLinks_areMergedAcrossChunks() {
        String[] ids = ids(501);
        server.on(KEYS,
                StubServer.json(200, "{\"parties\":[{\"id\":\"party_0\",\"publicKeyBundle\":{},"
                        + "\"fingerprint\":\"f\",\"isDelegate\":[\"a\"]}]}"),
                StubServer.json(200, "{\"parties\":[{\"id\":\"party_0\",\"publicKeyBundle\":{},"
                        + "\"fingerprint\":\"f\",\"isDelegate\":[\"b\"]}]}"));

        PartyKey[] result = keys.fetchPartyKeysAsync(ids).join();

        assertThat(result).hasSize(1);
        assertThat(result[0].getIsDelegate()).containsExactly("a", "b");
    }

    @Test
    void serverShape_isAcceptedAndEveryMalformedBodyInTheSharedVectors_isInvalidResponse() throws Exception {
        // The server always writes id, publicKeyBundle and fingerprint; isDelegate only as a list of party
        // ids; parties is always an array
        JsonNode vectors = ParityVectors.load().get("partyKeys");
        server.on(KEYS, StubServer.json(200, vectors.get("valid").toString()));
        PartyKey[] parties = keys.fetchPartyKeysAsync(new String[]{"party_1", "party_2"}).join();
        assertThat(parties).hasSize(2);
        assertThat(parties[1].getIsDelegate()).containsExactly("party_1");

        for (JsonNode malformed : vectors.get("malformed")) {
            String name = malformed.get("name").asText();
            server.on(KEYS, StubServer.json(200, malformed.get("body").toString()));

            Throwable thrown = lookupFailure();

            assertThat(thrown).as(name).isInstanceOf(CompletionException.class);
            CapsaraException error = (CapsaraException) thrown.getCause();
            assertThat(error.getCode()).as(name).isEqualTo("INVALID_RESPONSE");
            assertThat(error.getStatusCode()).as(name).isZero();
            assertThat(error.getMessage()).as(name).isEqualTo(vectors.get("message").asText());
        }
    }

    @Test
    void failureOfALaterRequest_failsTheLookup() {
        server.on(KEYS,
                StubServer.json(200, "{\"parties\":[]}"),
                StubServer.json(400, "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Too many ids\"}}"));

        Throwable thrown = catchThrowable(() -> keys.fetchPartyKeysAsync(ids(501)).join());

        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("VALIDATION_ERROR");
    }
}
