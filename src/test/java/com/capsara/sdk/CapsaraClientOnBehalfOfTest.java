package com.capsara.sdk;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.utils.OnBehalfOfWire;
import com.capsara.sdk.models.CreateAuditEntryRequest;
import com.capsara.sdk.models.CreateAuditEntryResponse;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.OnBehalfOf;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** onBehalfOf: checked before any request, put into the request, and read back from the response. */
class CapsaraClientOnBehalfOfTest {

    private static final String CREATOR = "party_creator_obo";
    private static final String RECIPIENT = "party_recipient_obo";
    private static final String MESSAGE = "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";

    private StubServer server;
    private BuiltCapsa built;
    private String capsaId;
    private String fileId;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        GeneratedKeyBundle creator = SharedKeyFixture.getPrimaryKeyBundle();
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creator.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(7));
            builder.addRecipient(RECIPIENT).addFile("hello".getBytes(StandardCharsets.UTF_8), "a.txt");
            built = BuilderVectorHooks.build(builder, new PartyKey[] {
                TestHelpers.createMockPartyKey(CREATOR, creator),
                TestHelpers.createMockPartyKey(RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle())});
        }
        capsaId = built.getCapsa().getPackageId();
        fileId = built.getFiles()[0].getMetadata().getFileId();
        serveCapsa(null);
        server.on("/api/capsas/" + capsaId + "/files/" + fileId + "/download", StubServer.json(200,
                "{\"downloadUrl\":\"" + server.baseUrl() + "/blob\",\"expiresAt\":\"2030-01-01T00:00:00Z\"}"));
        server.on("/blob", StubServer.bytes(200, built.getFiles()[0].getData()));
        server.on("/api/capsas/" + capsaId + "/audit", StubServer.json(200, "{\"success\":true}"));
    }

    @AfterEach
    void stop() {
        server.close();
    }

    /** Serves the capsa, with an {@code onBehalfOf} member next to it when a JSON value is given. */
    private void serveCapsa(String memberJson) {
        String body = new String(
                TestHelpers.responseBody(built, CREATOR, SharedKeyFixture.getPrimaryKeyBundle(), RECIPIENT),
                StandardCharsets.UTF_8);
        if (memberJson != null) {
            body = body.substring(0, body.lastIndexOf('}')) + ",\"onBehalfOf\":" + memberJson + "}";
        }
        server.set("/api/capsas/" + capsaId, StubServer.json(200, body));
    }

    private static void assertInvalidResponse(Throwable thrown) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isInstanceOf(CapsaraException.class);
        assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("INVALID_RESPONSE");
    }

    private CapsaraClient client() {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        CapsaraClient client = new CapsaraClient(server.baseUrl(), options);
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());
        return client;
    }

    private List<String> requestPaths() {
        List<String> paths = new ArrayList<>();
        for (StubServer.Recorded request : server.requests()) {
            // Closing the client logs it out; that is not a call under test
            if (!request.path.equals("/api/auth/logout")) {
                paths.add(request.method + " " + request.path);
            }
        }
        return paths;
    }

    private static void assertInvalid(Throwable thrown, String reason) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown.getCause();
        assertThat(error.getCode()).isEqualTo("INVALID_ON_BEHALF_OF");
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getDetails()).isEqualTo(Map.of("reason", reason));
        assertThat(error.getMessage()).isEqualTo(MESSAGE);
    }

    // ---- the value ----

    @Test
    void value_acceptsAllAndOneToHundredDistinctPartyIds() {
        List<String> hundred = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            hundred.add("party_" + i);
        }
        assertThat(OnBehalfOfWire.problem(null)).isNull();
        assertThat(OnBehalfOfWire.problem(OnBehalfOf.all())).isNull();
        assertThat(OnBehalfOfWire.problem(OnBehalfOf.parties("party_a"))).isNull();
        assertThat(OnBehalfOfWire.problem(OnBehalfOf.parties(hundred))).isNull();
    }

    @Test
    void value_refusesAnEmptyListABadIdADuplicateAndMoreThanHundred() {
        List<String> tooMany = new ArrayList<>();
        for (int i = 0; i < 101; i++) {
            tooMany.add("party_" + i);
        }
        OnBehalfOf[] malformed = {
            OnBehalfOf.parties(), OnBehalfOf.parties(List.of()), OnBehalfOf.parties("party a"),
            OnBehalfOf.parties("party/a"), OnBehalfOf.parties(""), OnBehalfOf.parties("x".repeat(101)),
            OnBehalfOf.parties((String) null), OnBehalfOf.parties(tooMany),
            // Both malformed and a duplicate: malformed is reported
            OnBehalfOf.parties("party a", "party a"), OnBehalfOf.parties("party_a", "party_a", "bad id"),
        };
        for (OnBehalfOf value : malformed) {
            assertProblem(OnBehalfOfWire.problem(value), "malformed");
        }
        assertProblem(OnBehalfOfWire.problem(OnBehalfOf.parties("party_a", "party_a")), "duplicate");
        assertProblem(OnBehalfOfWire.problem(OnBehalfOf.parties("party_a", "party_b", "party_a")), "duplicate");
    }

    private static void assertProblem(CapsaraException problem, String reason) {
        assertThat(problem).isNotNull();
        assertThat(problem.getClass()).isEqualTo(CapsaraException.class);
        assertThat(problem.getCode()).isEqualTo("INVALID_ON_BEHALF_OF");
        assertThat(problem.getStatusCode()).isZero();
        assertThat(problem.getDetails()).isEqualTo(Map.of("reason", reason));
        assertThat(problem.getMessage()).isEqualTo(MESSAGE);
    }

    @Test
    void value_allIsNeverAPartyId() {
        assertThat(OnBehalfOf.all().isAll()).isTrue();
        assertThat(OnBehalfOf.parties("all").isAll()).isFalse();
        assertThat(OnBehalfOfWire.key(OnBehalfOf.parties("all"))).isNotEqualTo(OnBehalfOfWire.key(OnBehalfOf.all()));
    }

    @Test
    void query_repeatsOnBehalfOfOrSendsAll() {
        assertThat(OnBehalfOfWire.query(null, true)).isEmpty();
        assertThat(OnBehalfOfWire.query(OnBehalfOf.parties("party_a", "party_b"), true))
                .isEqualTo("?onBehalfOf=party_a&onBehalfOf=party_b");
        assertThat(OnBehalfOfWire.query(OnBehalfOf.all(), false)).isEqualTo("&onBehalfOfAll=true");
    }

    @Test
    void recorded_readsTheStatedListAndRefusesAnythingElse() {
        assertThat(OnBehalfOfWire.recorded(null)).isNull();
        assertThat(OnBehalfOfWire.recorded(List.of())).isEmpty();
        assertThat(OnBehalfOfWire.recorded(List.of("a", "b"))).containsExactly("a", "b");
        assertThat(catchThrowable(() -> OnBehalfOfWire.recorded("party_a")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(catchThrowable(() -> OnBehalfOfWire.recorded(List.of(1))))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(catchThrowable(() -> OnBehalfOfWire.recorded(List.of("party a"))))
                .isInstanceOf(IllegalArgumentException.class);
    }

    // ---- the calls ----

    @Test
    void getCapsa_sendsTheListAndReturnsWhatTheServerRecorded() {
        serveCapsa("[\"party_a\",\"party_b\"]");
        try (CapsaraClient client = client()) {
            DecryptedCapsa decrypted = client.getCapsaAsync(capsaId,
                    OnBehalfOf.parties("party_a", "party_b")).join();

            assertThat(decrypted.getOnBehalfOf()).containsExactly("party_a", "party_b");
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId).get(0).query)
                .isEqualTo("onBehalfOf=party_a&onBehalfOf=party_b");
    }

    @Test
    void getCapsa_sendsAllAndAMemberThatIsAnEmptyListIsAnEmptyList() {
        serveCapsa("[]");
        try (CapsaraClient client = client()) {
            DecryptedCapsa decrypted = client.getCapsaAsync(capsaId, OnBehalfOf.all()).join();

            assertThat(decrypted.getOnBehalfOf()).isEmpty();
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId).get(0).query).isEqualTo("onBehalfOfAll=true");
    }

    @Test
    void getCapsa_withNothingGivenSendsNoQueryAndAnAbsentMemberLeavesItNull() {
        try (CapsaraClient client = client()) {
            DecryptedCapsa decrypted = client.getCapsaAsync(capsaId).join();

            assertThat(decrypted.getOnBehalfOf()).isNull();
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId).get(0).query).isNull();
    }

    @Test
    void getCapsa_aMemberThatIsNotAListOfPartyIdsIsInvalidResponse() {
        String[] bad = {"\"party_a\"", "[1]", "[\"party a\"]", "null", "{}", "[[\"party_a\"]]"};
        for (String member : bad) {
            serveCapsa(member);
            try (CapsaraClient client = client()) {
                assertInvalidResponse(catchThrowable(() -> client.getCapsaAsync(capsaId).join()));
                assertInvalidResponse(catchThrowable(() -> client.getCapsaRawAsync(capsaId).join()));
            }
        }
    }

    @Test
    void getCapsaRaw_doesNotCarryTheStatedMember() throws Exception {
        serveCapsa("[\"party_a\",\"party_b\"]");
        try (CapsaraClient client = client()) {
            Object raw = client.getCapsaRawAsync(capsaId).join();

            assertThat(JsonMapper.getInstance().writeValueAsString(raw)).doesNotContain("onBehalfOf");
        }
    }

    @Test
    void getCapsaRaw_sendsTheValue() {
        try (CapsaraClient client = client()) {
            client.getCapsaRawAsync(capsaId, OnBehalfOf.parties("party_a")).join();
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId).get(0).query).isEqualTo("onBehalfOf=party_a");
    }

    @Test
    void getCapsa_withABadValueMakesNoRequest() {
        try (CapsaraClient client = client()) {
            Throwable thrown = catchThrowable(() -> client.getCapsaAsync(capsaId, OnBehalfOf.parties())
                    .join());

            assertInvalid(thrown, "malformed");
            assertInvalid(catchThrowable(() -> client.getCapsaRawAsync(capsaId, OnBehalfOf.parties("a", "a")).join()),
                    "duplicate");
            assertInvalid(catchThrowable(() -> client.getCapsaAsync(capsaId, OnBehalfOf.parties("a b", "a b")).join()),
                    "malformed");
        }
        assertThat(requestPaths()).isEmpty();
    }

    @Test
    void concurrentOpensForDifferentValuesAreNotSharedButEqualOnesAre() {
        try (CapsaraClient client = client()) {
            var first = client.getCapsaAsync(capsaId, OnBehalfOf.parties("party_a"));
            var second = client.getCapsaAsync(capsaId, OnBehalfOf.all());

            assertThat(first).isNotSameAs(second);
            first.join();
            second.join();
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId)).hasSize(2);
    }

    @Test
    void downloadFile_sendsTheValueOnTheCapsaFetchAndOnTheDownloadUrl() {
        try (CapsaraClient client = client()) {
            client.downloadFileAsync(capsaId, fileId, OnBehalfOf.parties("party_a", "party_b")).join();
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId).get(0).query)
                .isEqualTo("onBehalfOf=party_a&onBehalfOf=party_b");
        assertThat(server.requestsTo("/api/capsas/" + capsaId + "/files/" + fileId + "/download").get(0).query)
                .isEqualTo("expires=60&onBehalfOf=party_a&onBehalfOf=party_b");
    }

    @Test
    void downloadFile_withAllSendsOnBehalfOfAll() {
        try (CapsaraClient client = client()) {
            client.downloadFileAsync(capsaId, fileId, OnBehalfOf.all()).join();
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId + "/files/" + fileId + "/download").get(0).query)
                .isEqualTo("expires=60&onBehalfOfAll=true");
    }

    @Test
    void downloadFile_withABadValueMakesNoRequest() {
        try (CapsaraClient client = client()) {
            assertInvalid(catchThrowable(() -> client.downloadFileAsync(capsaId, fileId, OnBehalfOf.parties("a b"))
                    .join()), "malformed");
        }
        assertThat(requestPaths()).isEmpty();
    }

    @Test
    void createAuditEntry_sendsTheListOrOnBehalfOfAllInTheBody() {
        try (CapsaraClient client = client()) {
            CreateAuditEntryRequest entry = new CreateAuditEntryRequest("processed", null);
            entry.setOnBehalfOf(OnBehalfOf.parties("party_a", "party_b"));
            client.createAuditEntryAsync(capsaId, entry).join();
            entry.setOnBehalfOf(OnBehalfOf.all());
            client.createAuditEntryAsync(capsaId, entry).join();
            entry.setOnBehalfOf(null);
            client.createAuditEntryAsync(capsaId, entry).join();
        }
        List<StubServer.Recorded> posts = server.requestsTo("/api/capsas/" + capsaId + "/audit");
        assertThat(posts.get(0).body).contains("\"onBehalfOf\":[\"party_a\",\"party_b\"]")
                .doesNotContain("onBehalfOfAll");
        assertThat(posts.get(1).body).contains("\"onBehalfOfAll\":true").doesNotContain("\"onBehalfOf\"");
        assertThat(posts.get(2).body).doesNotContain("onBehalfOf");
    }

    @Test
    void createAuditEntry_returnsTheServersAnswer() {
        try (CapsaraClient client = client()) {
            CreateAuditEntryResponse response = client.createAuditEntryAsync(capsaId,
                    new CreateAuditEntryRequest("processed", null)).join();

            assertThat(response.isSuccess()).isTrue();
        }
    }

    @Test
    void createAuditEntry_withABadValueMakesNoRequest() {
        try (CapsaraClient client = client()) {
            CreateAuditEntryRequest entry = new CreateAuditEntryRequest("processed", null);

            entry.setOnBehalfOf(OnBehalfOf.parties("party_a", "party_a"));

            assertInvalid(catchThrowable(() -> client.createAuditEntryAsync(capsaId, entry).join()), "duplicate");
            entry.setOnBehalfOf(OnBehalfOf.parties());
            assertInvalid(catchThrowable(() -> client.createAuditEntryAsync(capsaId, entry).join()), "malformed");
            entry.setOnBehalfOf(OnBehalfOf.parties("bad id", "bad id"));
            assertInvalid(catchThrowable(() -> client.createAuditEntryAsync(capsaId, entry).join()), "malformed");
        }
        assertThat(requestPaths()).isEmpty();
    }

    private static final String NOT_ATTRIBUTABLE = "onBehalfOf applies only to processed entries.";
    private static final String TOO_LARGE_MESSAGE =
            "details must not exceed 2KB (2048 bytes) when serialized as UTF-8 JSON";

    /** Details whose compact JSON, {"k":"..."}, is exactly the given number of UTF-8 bytes. */
    private static Map<String, Object> detailsOfBytes(int bytes, String filler, int fillerBytes) {
        int overhead = "{\"k\":\"\"}".length();
        int count = (bytes - overhead) / fillerBytes;
        String value = filler.repeat(count) + "a".repeat(bytes - overhead - count * fillerBytes);
        return Map.of("k", value);
    }

    private static void assertAuditRefused(Throwable thrown, String code, Map<String, String> details,
            String message) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown.getCause();
        assertThat(error.getCode()).isEqualTo(code);
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getDetails()).isEqualTo(details);
        assertThat(error.getMessage()).isEqualTo(message);
    }

    @Test
    void createAuditEntry_onBehalfOfOnALogEntry_isNotAttributable() {
        try (CapsaraClient client = client()) {
            for (OnBehalfOf value : new OnBehalfOf[] {OnBehalfOf.parties("party_a"), OnBehalfOf.all()}) {
                CreateAuditEntryRequest entry = new CreateAuditEntryRequest("log", Map.of("note", "x"));
                entry.setOnBehalfOf(value);

                assertAuditRefused(catchThrowable(() -> client.createAuditEntryAsync(capsaId, entry).join()),
                        "INVALID_ON_BEHALF_OF", Map.of("reason", "not_attributable"), NOT_ATTRIBUTABLE);
            }
        }
        assertThat(requestPaths()).isEmpty();
    }

    @Test
    void createAuditEntry_onBehalfOfOnAProcessedEntry_isSent() {
        try (CapsaraClient client = client()) {
            CreateAuditEntryRequest entry = new CreateAuditEntryRequest("processed", Map.of("note", "x"));
            entry.setOnBehalfOf(OnBehalfOf.parties("party_a"));
            client.createAuditEntryAsync(capsaId, entry).join();
            entry.setOnBehalfOf(OnBehalfOf.all());
            client.createAuditEntryAsync(capsaId, entry).join();
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId + "/audit")).hasSize(2);
    }

    @Test
    void createAuditEntry_malformedAndDuplicateAreCheckedBeforeNotAttributable() {
        try (CapsaraClient client = client()) {
            CreateAuditEntryRequest entry = new CreateAuditEntryRequest("log", Map.of("note", "x"));
            entry.setOnBehalfOf(OnBehalfOf.parties("a", "a"));
            assertAuditRefused(catchThrowable(() -> client.createAuditEntryAsync(capsaId, entry).join()),
                    "INVALID_ON_BEHALF_OF", Map.of("reason", "duplicate"), MESSAGE);

            entry.setOnBehalfOf(OnBehalfOf.parties());
            assertAuditRefused(catchThrowable(() -> client.createAuditEntryAsync(capsaId, entry).join()),
                    "INVALID_ON_BEHALF_OF", Map.of("reason", "malformed"), MESSAGE);
        }
        assertThat(requestPaths()).isEmpty();
    }

    @Test
    void createAuditEntry_detailsOfExactly2048Bytes_areSent_2049AreRefused() {
        try (CapsaraClient client = client()) {
            client.createAuditEntryAsync(capsaId,
                    new CreateAuditEntryRequest("log", detailsOfBytes(2048, "a", 1))).join();
            assertThat(server.requestsTo("/api/capsas/" + capsaId + "/audit")).hasSize(1);

            assertAuditRefused(catchThrowable(() -> client.createAuditEntryAsync(capsaId,
                    new CreateAuditEntryRequest("log", detailsOfBytes(2049, "a", 1))).join()),
                    "VALIDATION_ERROR", null, TOO_LARGE_MESSAGE);
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId + "/audit")).hasSize(1);
    }

    @Test
    void createAuditEntry_detailsAreCountedInBytesNotCharacters() {
        String euro = String.valueOf((char) 0x20AC);
        try (CapsaraClient client = client()) {
            client.createAuditEntryAsync(capsaId,
                    new CreateAuditEntryRequest("log", detailsOfBytes(2048, euro, 3))).join();
            assertThat(server.requestsTo("/api/capsas/" + capsaId + "/audit")).hasSize(1);

            // 2049 bytes is about 683 characters, far under 2048 characters
            assertAuditRefused(catchThrowable(() -> client.createAuditEntryAsync(capsaId,
                    new CreateAuditEntryRequest("log", detailsOfBytes(2049, euro, 3))).join()),
                    "VALIDATION_ERROR", null, TOO_LARGE_MESSAGE);
        }
        assertThat(server.requestsTo("/api/capsas/" + capsaId + "/audit")).hasSize(1);
    }

    @Test
    void createAuditEntry_checksInOrder_missingDetails_thenSize_thenOnBehalfOf() {
        try (CapsaraClient client = client()) {
            CreateAuditEntryRequest noDetails = new CreateAuditEntryRequest("log", null);
            noDetails.setOnBehalfOf(OnBehalfOf.parties("a", "a"));
            Throwable missing = catchThrowable(() -> client.createAuditEntryAsync(capsaId, noDetails).join());
            assertThat(missing).isInstanceOf(CompletionException.class);
            assertThat(((CapsaraException) missing.getCause()).getCode()).isEqualTo("MISSING_DETAILS");

            CreateAuditEntryRequest big = new CreateAuditEntryRequest("log", detailsOfBytes(2049, "a", 1));
            big.setOnBehalfOf(OnBehalfOf.parties("a", "a"));
            assertAuditRefused(catchThrowable(() -> client.createAuditEntryAsync(capsaId, big).join()),
                    "VALIDATION_ERROR", null, TOO_LARGE_MESSAGE);
        }
        assertThat(requestPaths()).isEmpty();
    }
}
