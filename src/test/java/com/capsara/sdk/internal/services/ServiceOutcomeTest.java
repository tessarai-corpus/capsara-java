package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraAccountException;
import com.capsara.sdk.exceptions.CapsaraAuditException;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.CapsaListResponse;
import com.capsara.sdk.models.CreateAuditEntryRequest;
import com.capsara.sdk.models.GetAuditEntriesFilters;
import com.capsara.sdk.models.GetAuditEntriesResponse;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.PublicKeyInfo;
import com.capsara.sdk.pq1.Pq1VectorSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import com.fasterxml.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Service outcomes for transport failures, unusual bodies and request shapes. */
class ServiceOutcomeTest {

    private static final String CAPSA_ID = "capsa_cccccccccccccccccccccc";
    private static final String FILE_ID = "file_f.enc";
    private static final String AUDIT_PATH = "/api/capsas/" + CAPSA_ID + "/audit";
    private static final String DOWNLOAD_PATH = "/api/capsas/" + CAPSA_ID + "/files/" + FILE_ID + "/download";
    private static final PublicKeyBundle BUNDLE = SharedKeyFixture.getPrimaryKeyBundle().getPublicKeyBundle();

    /** An audit entry with the members the server always sends. */
    private static final String ENTRY =
            "{\"timestamp\":\"2030-01-01T00:00:00.000Z\",\"party\":\"party_a\",\"action\":\"created\"}";

    private static String bundleJson() {
        try {
            return JsonMapper.getInstance().writeValueAsString(BUNDLE);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private StubServer server;
    private ConcurrencyConfig concurrency;
    private HttpClient client;
    private final RetryConfig retry = new RetryConfig(1, Duration.ZERO, Duration.ZERO);

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        concurrency = new ConcurrencyConfig();
        client = HttpClientFactory.create(null);
    }

    @AfterEach
    void stop() {
        server.close();
        concurrency.shutdown();
    }

    private static CapsaraException failure(CompletableFuture<?> future) {
        Throwable thrown = catchThrowable(future::join);
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isInstanceOf(CapsaraException.class);
        return (CapsaraException) thrown.getCause();
    }

    private static String deadBaseUrl() throws Exception {
        StubServer dead = new StubServer();
        String url = dead.baseUrl();
        dead.close();
        return url;
    }

    private CapsaService capsaService(String baseUrl, HttpTimeoutConfig timeout) {
        return new CapsaService(client, baseUrl, () -> "t", timeout, retry, null, concurrency);
    }

    private AuditService auditService(String baseUrl, HttpTimeoutConfig timeout) {
        return new AuditService(client, baseUrl, () -> "t", timeout, retry, null, concurrency);
    }

    private AccountService accountService(String baseUrl, HttpTimeoutConfig timeout) {
        return new AccountService(client, baseUrl, () -> "t", timeout, retry, null, concurrency);
    }

    private KeyService keyService(String baseUrl) {
        return new KeyService(client, baseUrl, () -> "t", null, retry, null, concurrency);
    }

    private DownloadService downloadService(String baseUrl, HttpTimeoutConfig timeout) {
        HttpClient blob = HttpClientFactory.createForBlob(timeout);
        return new DownloadService(client, blob, baseUrl, () -> "t", timeout, retry, null, concurrency);
    }

    private CompletableFuture<byte[]> download(String baseUrl) {
        return downloadService(baseUrl, null).downloadEncryptedFileAsync(CAPSA_ID, FILE_ID);
    }

    private CompletableFuture<GetAuditEntriesResponse> audit(String baseUrl) {
        return auditService(baseUrl, null).getAuditEntriesAsync(CAPSA_ID, null);
    }

    private static void assertNetworkError(CapsaraException ex, Class<? extends CapsaraException> type) {
        assertThat(ex).isInstanceOf(type);
        assertThat(ex.getCode()).isEqualTo("NETWORK_ERROR");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getDetails()).isInstanceOf(Map.class);
        assertThat(((Map<?, ?>) ex.getDetails()).get("originalError")).isInstanceOf(String.class);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> details(CapsaraException ex) {
        return (Map<String, Object>) ex.getDetails();
    }

    @Test
    void requestId_isExposedFromTheErrorBody() {
        server.on("/api/capsas/" + CAPSA_ID, StubServer.json(404,
                "{\"error\":{\"code\":\"ENVELOPE_NOT_FOUND\",\"message\":\"m\"},\"requestId\":\"req_1\"}"));

        CapsaraException ex = failure(capsaService(server.baseUrl(), null).getCapsaAsync(CAPSA_ID));

        assertThat(ex.getRequestId()).isEqualTo("req_1");
    }

    @Test
    void requestId_isNullWhenAbsentOrNotAString() {
        server.on("/api/capsas/" + CAPSA_ID, StubServer.json(404,
                "{\"error\":{\"code\":\"ENVELOPE_NOT_FOUND\"},\"requestId\":5}"));

        CapsaraException ex = failure(capsaService(server.baseUrl(), null).getCapsaAsync(CAPSA_ID));

        assertThat(ex.getRequestId()).isNull();
    }

    @Test
    void errorWithMessageButNoCode_usesStatusCodeAndReasonPhraseAndDropsDetails() {
        server.on("/api/capsas/" + CAPSA_ID, StubServer.json(500,
                "{\"error\":{\"message\":\"db down\",\"details\":{\"x\":1}},\"requestId\":\"req_2\"}"));

        CapsaraException ex = failure(capsaService(server.baseUrl(), null).getCapsaAsync(CAPSA_ID));

        assertThat(ex.getCode()).isEqualTo("HTTP_500");
        assertThat(ex.getMessage()).isEqualTo("Internal Server Error");
        assertThat(ex.getDetails()).isNull();
        assertThat(ex.getRequestId()).isEqualTo("req_2");
    }

    @Test
    void networkFailure_onEachService_isThatServiceTypeWithNetworkError() throws Exception {
        String dead = deadBaseUrl();

        assertNetworkError(failure(capsaService(dead, null).getCapsaAsync(CAPSA_ID)), CapsaraCapsaException.class);
        assertNetworkError(failure(capsaService(dead, null).listCapsasAsync(null)), CapsaraCapsaException.class);
        assertNetworkError(failure(auditService(dead, null).getAuditEntriesAsync(CAPSA_ID, null)),
                CapsaraAuditException.class);
        assertNetworkError(failure(auditService(dead, null).createAuditEntryAsync(CAPSA_ID,
                new CreateAuditEntryRequest("processed", null))), CapsaraAuditException.class);
        assertNetworkError(failure(accountService(dead, null).getCurrentPublicKeyAsync()),
                CapsaraAccountException.class);
        assertNetworkError(failure(accountService(dead, null).getKeyHistoryAsync()),
                CapsaraAccountException.class);
        assertNetworkError(failure(accountService(dead, null).addPublicKeyAsync(BUNDLE, "f", null)),
                CapsaraAccountException.class);
        assertNetworkError(failure(keyService(dead).fetchPartyKeysAsync(new String[]{"p"})),
                CapsaraException.class);
        assertNetworkError(failure(downloadService(dead, null).downloadEncryptedFileAsync(CAPSA_ID, FILE_ID)),
                CapsaraCapsaException.class);
    }

    @Test
    void accountServerError_isAccountTypeWithServerCode() {
        server.on("/api/account/key", StubServer.json(400,
                "{\"error\":{\"code\":\"INVALID_PUBLIC_KEY\",\"message\":\"bad key\"}}"));

        CapsaraException ex = failure(accountService(server.baseUrl(), null).addPublicKeyAsync(BUNDLE, "f", null));

        assertThat(ex).isInstanceOf(CapsaraAccountException.class);
        assertThat(ex.getCode()).isEqualTo("INVALID_PUBLIC_KEY");
        assertThat(ex.getStatusCode()).isEqualTo(400);
    }

    @ParameterizedTest
    @ValueSource(strings = {"<html>", "", "null", "[]", "5"})
    void accountNonObjectBody_isInvalidResponse(String body) {
        server.on("/api/account/key", StubServer.text(200, body));
        server.on("/api/account/key/history", StubServer.text(200, body));

        for (CompletableFuture<?> call : new CompletableFuture<?>[]{
            accountService(server.baseUrl(), null).getCurrentPublicKeyAsync(),
            accountService(server.baseUrl(), null).getKeyHistoryAsync(),
            accountService(server.baseUrl(), null).addPublicKeyAsync(BUNDLE, "f", null),
        }) {
            CapsaraException ex = failure(call);
            assertThat(ex).isInstanceOf(CapsaraAccountException.class);
            assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(ex.getStatusCode()).isZero();
            assertThat(ex.getDetails()).isNull();
        }
    }

    @Test
    void accountKeyBodyThatIsNotUtf8_isInvalidResponse() {
        byte[] prefix = "{\"publicKeyFingerprint\":\"".getBytes(StandardCharsets.UTF_8);
        byte[] body = Arrays.copyOf(prefix, prefix.length + 3);
        body[prefix.length] = (byte) 0xff;
        body[prefix.length + 1] = '"';
        body[prefix.length + 2] = '}';
        server.on("/api/account/key", StubServer.jsonBytes(200, body));

        for (CompletableFuture<?> call : new CompletableFuture<?>[]{
            accountService(server.baseUrl(), null).getCurrentPublicKeyAsync(),
            accountService(server.baseUrl(), null).addPublicKeyAsync(BUNDLE, "f", null),
        }) {
            CapsaraException ex = failure(call);
            assertThat(ex).isInstanceOf(CapsaraAccountException.class);
            assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
            assertThat(ex.getStatusCode()).isZero();
            assertThat(ex.getDetails()).isNull();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"publicKeyBundle\":null}", "{}"})
    void currentPublicKey_emptyOrMissing_isNull(String body) {
        server.on("/api/account/key", StubServer.json(200, body));

        assertThat(accountService(server.baseUrl(), null).getCurrentPublicKeyAsync().join()).isNull();
    }

    @Test
    void currentPublicKey_present_isReturned() {
        server.on("/api/account/key", StubServer.json(200,
                "{\"publicKeyBundle\":" + bundleJson() + ",\"publicKeyFingerprint\":\"ab\"}"));

        PublicKeyInfo info = accountService(server.baseUrl(), null).getCurrentPublicKeyAsync().join();

        assertThat(info.getPublicKeyBundle().getMlDsa87PublicKey()).isEqualTo(BUNDLE.getMlDsa87PublicKey());
        assertThat(info.getKeyFingerprint()).isEqualTo("ab");
    }

    @Test
    void keyHistory_missingEnvelopesAffected_staysNull() {
        server.on("/api/account/key/history", StubServer.json(200,
                "{\"keyHistory\":[{\"keyFingerprint\":\"a\",\"rotatedAt\":\"t\",\"rotatedBy\":\"p\","
                        + "\"envelopesAffected\":0},{\"keyFingerprint\":\"b\",\"rotatedAt\":\"t\","
                        + "\"rotatedBy\":\"p\"}]}"));

        com.capsara.sdk.models.KeyHistoryEntry[] history =
                accountService(server.baseUrl(), null).getKeyHistoryAsync().join();

        assertThat(history[0].getEnvelopesAffected()).isZero();
        assertThat(history[1].getEnvelopesAffected()).isNull();
    }

    @Test
    void addPublicKey_sendsReasonOnlyWhenNonEmpty() {
        server.on("/api/account/key", StubServer.json(200,
                "{\"publicKeyBundle\":" + bundleJson() + ",\"publicKeyFingerprint\":\"f\"}"));

        accountService(server.baseUrl(), null).addPublicKeyAsync(BUNDLE, "f", "compromised").join();
        accountService(server.baseUrl(), null).addPublicKeyAsync(BUNDLE, "f", "").join();

        assertThat(server.requestsTo("/api/account/key").get(0).body).contains("\"reason\":\"compromised\"");
        assertThat(server.requestsTo("/api/account/key").get(1).body).doesNotContain("reason");
    }

    @Test
    void rotateKey_sendsTheReason() {
        server.on("/api/account/key", StubServer.json(200,
                "{\"publicKeyBundle\":" + bundleJson() + ",\"publicKeyFingerprint\":\"f\"}"));

        accountService(server.baseUrl(), null).rotateKeyAsync(null, "scheduled").join();

        assertThat(server.requestsTo("/api/account/key").get(0).body).contains("\"reason\":\"scheduled\"");
    }

    @ParameterizedTest
    @ValueSource(strings = {"<html>", "", "null", "[1]", "\"x\""})
    void getCapsa_nonObjectBody_isInvalidResponseWithCapsaId(String body) {
        server.on("/api/capsas/" + CAPSA_ID, StubServer.text(200, body));

        CapsaraException ex = failure(capsaService(server.baseUrl(), null).getCapsaAsync(CAPSA_ID));

        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getDetails()).isEqualTo(Map.of("capsaId", CAPSA_ID));
    }

    @Test
    void getCapsa_fractionalTotalSize_isInvalidResponseNamingTotalSize() {
        // A complete capsa whose total size is not a whole number is refused; nothing is read as zero
        Object capsa = Pq1VectorSupport.obj(Pq1VectorSupport.list(
                Pq1VectorSupport.obj(Pq1VectorSupport.vectors("capsa.json", "capsa").get(0)).get("responses")).get(0))
                .get("capsa");
        ObjectNode body = (ObjectNode) StrictJson.toJsonNode(capsa);
        body.put("id", CAPSA_ID);
        body.put("totalSize", 5.5);
        server.on("/api/capsas/" + CAPSA_ID, StubServer.json(200, body.toString()));

        CapsaraException ex = failure(capsaService(server.baseUrl(), null).getCapsaAsync(CAPSA_ID));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getDetails()).isEqualTo(
                Map.of("capsaId", CAPSA_ID, "reason", "MALFORMED_CAPSA", "member", "totalSize"));
    }

    @Test
    void getCapsa_objectThatIsNotACapsaOfThisVersion_isUnsupportedSuite() {
        // An object with no version is refused as getCapsa refuses it; nothing is filled in for it
        server.on("/api/capsas/" + CAPSA_ID, StubServer.json(200, "{\"totalSize\":5.5}"));

        CapsaraException ex = failure(capsaService(server.baseUrl(), null).getCapsaAsync(CAPSA_ID));

        assertThat(ex.getCode()).isEqualTo("UNSUPPORTED_SUITE");
        assertThat(ex.getDetails()).isEqualTo(Map.of("capsaId", CAPSA_ID));
    }

    @Test
    void listCapsas_nonJsonBody_isInvalidResponse() {
        // Nothing is defaulted silently: the same rule in every SDK
        server.on("/api/capsas", StubServer.text(200, "<html>"));
        CapsaListFilters filters = new CapsaListFilters();
        filters.setLimit(7);

        CapsaraException ex = failure(capsaService(server.baseUrl(), null).listCapsasAsync(filters));

        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getStatusCode()).isZero();
    }

    @Test
    void listCapsas_paginationWithoutLimit_usesTheFilterLimit() {
        server.on("/api/capsas", StubServer.json(200, "{\"capsas\":[],\"pagination\":{\"hasMore\":true}}"));
        CapsaListFilters filters = new CapsaListFilters();
        filters.setLimit(7);

        CapsaListResponse page = capsaService(server.baseUrl(), null).listCapsasAsync(filters).join();

        assertThat(page.getPagination().getLimit()).isEqualTo(7);
        assertThat(page.getPagination().isHasMore()).isTrue();
    }

    @Test
    void listCapsas_noLimitAnywhere_defaultsTo20() {
        server.on("/api/capsas", StubServer.json(200, "{\"capsas\":[]}"));

        assertThat(capsaService(server.baseUrl(), null).listCapsasAsync(null).join().getPagination().getLimit())
                .isEqualTo(20);
    }

    @Test
    void emptyStringFilters_areSent() {
        server.on("/api/capsas", StubServer.json(200, "{\"capsas\":[]}"));
        server.on(AUDIT_PATH, StubServer.json(200, "{\"auditEntries\":[]}"));
        CapsaListFilters filters = new CapsaListFilters();
        filters.setAfter("");
        filters.setCreatedBy(null);
        GetAuditEntriesFilters auditFilters = new GetAuditEntriesFilters();
        auditFilters.setAction("");

        capsaService(server.baseUrl(), null).listCapsasAsync(filters).join();
        auditService(server.baseUrl(), null).getAuditEntriesAsync(CAPSA_ID, auditFilters).join();

        assertThat(server.requestsTo("/api/capsas").get(0).query).isEqualTo("after=");
        assertThat(server.requestsTo(AUDIT_PATH).get(0).query).isEqualTo("action=");
    }

    @Test
    void auditEntries_nonJsonBody_isInvalidResponse() {
        server.on(AUDIT_PATH, StubServer.text(200, "<html>"));

        CapsaraException ex = failure(audit(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getMessage()).isEqualTo("The server returned an unexpected audit response body.");
    }

    @ParameterizedTest
    @ValueSource(strings = {"5", "\"x\"", "[1,2]", "true"})
    void auditEntries_nonObjectPagination_isAMalformedResponse(String pagination) {
        server.on(AUDIT_PATH, StubServer.json(200,
                "{\"auditEntries\":[" + ENTRY + "],\"pagination\":" + pagination + "}"));

        CapsaraException ex = failure(audit(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getDetails()).isEqualTo(com.capsara.sdk.internal.utils.ResponseShapes.malformed("pagination"));
    }

    @Test
    void auditEntries_nullPagination_isAllNullAndKeepsEntries() {
        server.on(AUDIT_PATH, StubServer.json(200,
                "{\"auditEntries\":[" + ENTRY + "],\"pagination\":null}"));

        GetAuditEntriesResponse page = audit(server.baseUrl()).join();

        assertThat(page.getAuditEntries()).hasSize(1);
        assertThat(page.getAuditEntries()[0].getAction()).isEqualTo("created");
        assertThat(page.getPagination()).isNotNull();
        assertThat(page.getPagination().getPage()).isNull();
        assertThat(page.getPagination().getLimit()).isNull();
        assertThat(page.getPagination().getTotal()).isNull();
        assertThat(page.getPagination().getTotalPages()).isNull();
    }

    @Test
    void auditEntries_missingPagination_isAllNull() {
        server.on(AUDIT_PATH, StubServer.json(200, "{\"auditEntries\":[]}"));

        GetAuditEntriesResponse page = audit(server.baseUrl()).join();

        assertThat(page.getPagination()).isNotNull();
        assertThat(page.getPagination().getPage()).isNull();
    }

    @Test
    void auditEntries_objectPagination_keepsValuesIncludingZero() {
        server.on(AUDIT_PATH, StubServer.json(200,
                "{\"auditEntries\":[],\"pagination\":{\"page\":2,\"limit\":0,\"totalPages\":null}}"));

        GetAuditEntriesResponse page = audit(server.baseUrl()).join();

        assertThat(page.getPagination().getPage()).isEqualTo(2);
        assertThat(page.getPagination().getLimit()).isZero();
        assertThat(page.getPagination().getTotal()).isNull();
        assertThat(page.getPagination().getTotalPages()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "\"text\"", "42"})
    void auditEntries_nonObjectBody_isInvalidResponse(String body) {
        server.on(AUDIT_PATH, StubServer.json(200, body));

        CapsaraException ex = failure(audit(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
    }

    @Test
    void auditEntries_userAgentIsRead() {
        server.on(AUDIT_PATH, StubServer.json(200,
                "{\"auditEntries\":[{\"timestamp\":\"2030-01-01T00:00:00.000Z\",\"party\":\"party_a\","
                        + "\"action\":\"soft_deleted\",\"userAgent\":\"ua/1\"}]}"));

        GetAuditEntriesResponse page = audit(server.baseUrl()).join();

        assertThat(page.getAuditEntries()[0].getUserAgent()).isEqualTo("ua/1");
        assertThat(page.getAuditEntries()[0].getAction()).isEqualTo("soft_deleted");
    }

    @Test
    void missingDetails_failsBeforeAnyRequestWithStatusZero() {
        CapsaraException ex = failure(auditService(server.baseUrl(), null)
                .createAuditEntryAsync(CAPSA_ID, new CreateAuditEntryRequest("log", Map.of())));

        assertThat(ex).isInstanceOf(CapsaraAuditException.class);
        assertThat(ex.getCode()).isEqualTo("MISSING_DETAILS");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(server.requests()).isEmpty();
    }

    /** A bean Jackson walks into forever when it is linked to itself through another. */
    public static final class Linked {
        private Object next;

        public Object getNext() {
            return next;
        }
    }

    private static java.util.stream.Stream<Map<String, Object>> detailsWithNoJsonForm() {
        Map<String, Object> cycle = new java.util.HashMap<>();
        cycle.put("self", cycle);
        java.util.List<Object> list = new java.util.ArrayList<>();
        list.add(java.util.Collections.singletonMap("list", list));
        Linked first = new Linked();
        Linked second = new Linked();
        first.next = second;
        second.next = first;
        Linked throughAMap = new Linked();
        throughAMap.next = new java.util.HashMap<>(Map.of("back", throughAMap));
        return java.util.stream.Stream.of(Map.of("value", new Object()), cycle, Map.of("list", list),
                Map.of("bean", first), Map.of("bean", throughAMap));
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.MethodSource("detailsWithNoJsonForm")
    void detailsThatCannotBeSerialized_areRefusedBeforeAnyRequest(
            Map<String, Object> details) {
        CreateAuditEntryRequest entry = new CreateAuditEntryRequest("processed", details);

        CapsaraException ex = failure(auditService(server.baseUrl(), null).createAuditEntryAsync(CAPSA_ID, entry));

        assertThat(ex.getClass()).isEqualTo(CapsaraException.class);
        assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getDetails()).isNull();
        assertThat(ex.getMessage()).isEqualTo("Cannot serialize audit details.");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void detailsTooDeepToSerialize_areRefusedForTheirDepth() {
        Map<String, Object> details = Map.of();
        for (int level = 0; level < 5_000; level++) {
            details = Map.of("n", details);
        }

        CapsaraException ex = failure(auditService(server.baseUrl(), null)
                .createAuditEntryAsync(CAPSA_ID, new CreateAuditEntryRequest("processed", details)));

        assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(ex.getMessage()).isEqualTo("details must not nest deeper than 8 levels");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void partyKeys_serverCodePassesThrough() {
        server.on("/api/party/keys", StubServer.json(403, "{\"error\":{\"code\":\"FORBIDDEN\",\"message\":\"no\"}}"));

        CapsaraException ex = failure(keyService(server.baseUrl()).fetchPartyKeysAsync(new String[]{"p"}));

        assertThat(ex.getCode()).isEqualTo("FORBIDDEN");
        assertThat(ex.getStatusCode()).isEqualTo(403);
    }

    @ParameterizedTest
    @ValueSource(strings = {"<html>", "null", "[]"})
    void partyKeys_nonObjectBody_isInvalidResponse(String body) {
        server.on("/api/party/keys", StubServer.text(200, body));

        CapsaraException ex = failure(keyService(server.baseUrl()).fetchPartyKeysAsync(new String[]{"p"}));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getStatusCode()).isZero();
    }

    @Test
    void partyKeys_missingParties_isInvalidResponse() {
        // The server always sends `parties` as an array; anything else is not its shape and fails the call,
        // in every SDK alike
        server.on("/api/party/keys", StubServer.json(200, "{\"parties\":null}"));

        CapsaraException ex = failure(keyService(server.baseUrl()).fetchPartyKeysAsync(new String[]{"p"}));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getStatusCode()).isZero();
    }

    private static String party(String id, String fingerprint, String isDelegate) {
        return "{\"id\":\"" + id + "\",\"publicKeyBundle\":{\"suite\":\"CAPSARA-PQ1\"},\"fingerprint\":\""
                + fingerprint + "\"" + (isDelegate != null ? ",\"isDelegate\":" + isDelegate : "") + "}";
    }

    @Test
    void partyKeys_sameIdInTwoSplits_isMergedWithDelegateLinksUnited() {
        String[] ids = new String[KeyService.MAX_IDS_PER_REQUEST + 1];
        for (int i = 0; i < ids.length; i++) {
            ids[i] = "party_" + i;
        }
        server.on("/api/party/keys",
                StubServer.json(200, "{\"parties\":[" + party("party_0", "F", "[\"a\"]") + ","
                        + party("party_1", "F1", null) + "]}"),
                StubServer.json(200, "{\"parties\":[" + party("party_0", "F", "[\"a\",\"b\"]") + ","
                        + party("party_1", "F1", "[\"c\"]") + "]}"));

        PartyKey[] keys = keyService(server.baseUrl()).fetchPartyKeysAsync(ids).join();

        assertThat(keys).extracting(PartyKey::getId).containsExactly("party_0", "party_1");
        assertThat(keys[0].getIsDelegate()).containsExactly("a", "b");
        assertThat(keys[1].getIsDelegate()).containsExactly("c");
        assertThat(server.requestsTo("/api/party/keys")).hasSize(2);
    }

    private void stubDownloadUrl(String blobPath) {
        server.on(DOWNLOAD_PATH, StubServer.json(200,
                "{\"downloadUrl\":\"" + server.baseUrl() + blobPath + "\",\"expiresAt\":\"x\"}"));
    }

    @Test
    void downloadUrl_expiresAbove60_isClampedTo60() {
        stubDownloadUrl("/blob/f");

        downloadService(server.baseUrl(), null).getFileDownloadUrlAsync(CAPSA_ID, FILE_ID, 120).join();

        assertThat(server.requestsTo(DOWNLOAD_PATH).get(0).query).isEqualTo("expires=60");
    }

    @Test
    void downloadUrl_expiresBelow1_isClampedTo1() {
        stubDownloadUrl("/blob/f");

        downloadService(server.baseUrl(), null).getFileDownloadUrlAsync(CAPSA_ID, FILE_ID, 0).join();

        assertThat(server.requestsTo(DOWNLOAD_PATH).get(0).query).isEqualTo("expires=1");
    }

    @Test
    void download_blob403_isDownloadFailedStatusZeroWithStatusInOriginalError() {
        stubDownloadUrl("/blob/f");
        server.on("/blob/f", StubServer.text(403, "AuthenticationFailed"));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertThat(ex.getCode()).isEqualTo("DOWNLOAD_FAILED");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(details(ex)).containsEntry("capsaId", CAPSA_ID).containsEntry("fileId", FILE_ID);
        assertThat(details(ex)).containsEntry("originalError", "Request failed with status code 403");
    }

    @Test
    void download_blob500_originalErrorMatchesTsText() {
        stubDownloadUrl("/blob/f");
        server.on("/blob/f", StubServer.text(500, "oops"));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("DOWNLOAD_FAILED");
        assertThat(details(ex)).containsEntry("originalError", "Request failed with status code 500");
    }

    @Test
    void download_blobConnectionDropped_isDownloadFailed() {
        stubDownloadUrl("/blob/f");
        server.on("/blob/f", StubServer.dropConnection());

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("DOWNLOAD_FAILED");
        assertThat(details(ex)).containsKey("originalError");
    }

    @ParameterizedTest
    @ValueSource(strings = {"<html>", "", "null", "[]"})
    void download_urlNonObjectBody_isInvalidResponseWithCapsaAndFileId(String body) {
        server.on(DOWNLOAD_PATH, StubServer.text(200, body));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getDetails()).isEqualTo(Map.of("capsaId", CAPSA_ID, "fileId", FILE_ID));
    }

    @Test
    void download_urlAnswerWithoutDownloadUrl_isInvalidResponseWithCapsaAndFileId() {
        server.on(DOWNLOAD_PATH, StubServer.json(200, "{}"));

        assertInvalidDownloadUrlAnswer(failure(download(server.baseUrl())));
    }

    @Test
    void download_urlAnswerWithEmptyDownloadUrl_isInvalidResponseWithCapsaAndFileId() {
        server.on(DOWNLOAD_PATH, StubServer.json(200, "{\"downloadUrl\":\"\",\"expiresAt\":\"x\"}"));

        assertInvalidDownloadUrlAnswer(failure(download(server.baseUrl())));
    }

    private static void assertInvalidDownloadUrlAnswer(CapsaraException ex) {
        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getStatusCode()).isZero();
        // An object with the URL missing names the member; the reason is MALFORMED_RESPONSE
        assertThat(ex.getDetails()).isEqualTo(Map.of("capsaId", CAPSA_ID, "fileId", FILE_ID,
                "reason", "MALFORMED_RESPONSE", "member", "downloadUrl"));
    }

    @Test
    void download_blobRedirect_isNotFollowedAndFailsLikeAnyOtherStatus() {
        stubDownloadUrl("/blob/old");
        server.on("/blob/old", StubServer.redirect(server.baseUrl() + "/blob/new"));
        server.on("/blob/new", StubServer.text(200, "data"));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("DOWNLOAD_FAILED");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(details(ex)).containsEntry("originalError", "Request failed with status code 302");
        assertThat(server.requestsTo("/blob/new")).isEmpty();
    }

    @Test
    void apiRedirect_isNotFollowedAndGivesTheHttpStatusCode() {
        server.on(DOWNLOAD_PATH, StubServer.redirect(server.baseUrl() + "/elsewhere"));
        server.on("/elsewhere", StubServer.json(200, "{\"downloadUrl\":\"" + server.baseUrl() + "/blob/f\"}"));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("HTTP_302");
        assertThat(ex.getStatusCode()).isEqualTo(302);
        assertThat(server.requestsTo("/elsewhere")).isEmpty();
    }

    @Test
    void apiAnswerPastTheBodyLimit_isInvalidResponseOnThatType() {
        server.on(DOWNLOAD_PATH, StubServer.json(200, "{\"downloadUrl\":\"" + "a".repeat(4194304) + "\"}"));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getMessage()).isEqualTo("The server's response is larger than 4194304 bytes.");
        assertThat(ex.getDetails()).isNull();
    }

    @Test
    void apiErrorAnswerPastTheBodyLimit_isInvalidResponseToo() {
        server.on(DOWNLOAD_PATH, StubServer.json(500, "{\"error\":{\"code\":\"X\",\"message\":\""
                + "a".repeat(4194304) + "\"}}"));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
        assertThat(ex.getMessage()).isEqualTo("The server's response is larger than 4194304 bytes.");
    }

    @Test
    void apiAnswerOfExactlyTheBodyLimit_isRead() {
        String prefix = "{\"downloadUrl\":\"" + server.baseUrl() + "/blob/f\",\"expiresAt\":\"x\"}";
        server.on(DOWNLOAD_PATH, StubServer.json(200, prefix + " ".repeat(4194304 - prefix.length())));
        server.on("/blob/f", StubServer.text(200, "data"));

        byte[] data = downloadService(server.baseUrl(), null).downloadEncryptedFileAsync(CAPSA_ID, FILE_ID).join();

        assertThat(new String(data, StandardCharsets.UTF_8)).isEqualTo("data");
    }

    @Test
    void apiAnswerWithTrailingData_isInvalidResponse() {
        server.on(DOWNLOAD_PATH, StubServer.json(200, "{\"downloadUrl\":\"" + server.baseUrl()
                + "/blob/f\",\"expiresAt\":\"x\"} trailing"));

        CapsaraException ex = failure(download(server.baseUrl()));

        assertThat(ex.getCode()).isEqualTo("INVALID_RESPONSE");
    }

    @Test
    void download_withASignedLength_acceptsABodyOfExactlyThatLength() {
        stubDownloadUrl("/blob/f");
        server.on("/blob/f", StubServer.bytes(200, new byte[]{1, 2, 3, 4}));

        byte[] data = downloadService(server.baseUrl(), null)
                .downloadEncryptedFileAsync(CAPSA_ID, FILE_ID, 4).join();

        assertThat(data).containsExactly(1, 2, 3, 4);
    }

    @Test
    void download_withASignedLength_refusesALongerBodyWithFileHashMismatch() {
        stubDownloadUrl("/blob/f");
        server.on("/blob/f", StubServer.bytes(200, new byte[]{1, 2, 3, 4, 5}));

        CapsaraException ex = failure(downloadService(server.baseUrl(), null)
                .downloadEncryptedFileAsync(CAPSA_ID, FILE_ID, 4));

        assertThat(ex).isInstanceOf(CapsaraCapsaException.class);
        assertThat(ex.getCode()).isEqualTo("FILE_HASH_MISMATCH");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(details(ex)).containsEntry("capsaId", CAPSA_ID).containsEntry("fileId", FILE_ID);
    }

    @Test
    void badCapsaOrFileId_isValidationErrorBeforeAnyRequest() {
        String[] badCapsaIds = {"capsa_x", "c", "", null, "capsa_" + "a".repeat(21), "capsa_" + "a".repeat(23),
            "capsa_aaaaaaaaaaaaaaaaaaaaa/", "capsa_aaaaaaaaaaaaaaaaaaaa..", "capsa_aaaaaaaaaaaaaaaaaaaa?x"};
        for (String bad : badCapsaIds) {
            assertValidationError(failure(capsaService(server.baseUrl(), null).getCapsaAsync(bad)));
            assertValidationError(failure(capsaService(server.baseUrl(), null).deleteCapsaAsync(bad)));
            assertValidationError(failure(auditService(server.baseUrl(), null).getAuditEntriesAsync(bad, null)));
            assertValidationError(failure(downloadService(server.baseUrl(), null)
                    .getFileDownloadUrlAsync(bad, FILE_ID, 60)));
        }
        for (String bad : new String[]{"f", "file_x", "file_.enc/", "file_a/b.enc", "", null}) {
            assertValidationError(failure(downloadService(server.baseUrl(), null)
                    .getFileDownloadUrlAsync(CAPSA_ID, bad, 60)));
        }
        assertThat(server.requests()).isEmpty();
    }

    private static void assertValidationError(CapsaraException ex) {
        assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(ex.getStatusCode()).isZero();
        assertThat(ex.getMessage()).startsWith("Invalid ");
    }

    @Test
    void defaultTimeouts_matchTheOtherSdks() {
        HttpTimeoutConfig defaults = HttpTimeoutConfig.defaults();

        assertThat(defaults.getApiTimeout()).isEqualTo(Duration.ofMinutes(12));
        assertThat(defaults.getDownloadTimeout()).isEqualTo(Duration.ofSeconds(60));
        assertThat(defaults.getConnectTimeout()).isEqualTo(Duration.ofSeconds(30));
        assertThat(defaults.getUploadTimeout()).isEqualTo(Duration.ofMinutes(15));
        assertThat(HttpClientFactory.create(null).connectTimeout()).contains(Duration.ofSeconds(30));
    }
}
