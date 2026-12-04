package com.capsara.sdk.internal.services;

import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.models.CapsaListResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.CompletionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * A list body or item that is not what the server sends fails the whole call with INVALID_RESPONSE,
 * the same rule in every SDK; nothing is dropped or defaulted silently.
 */
class CapsaServiceListShapeTest {

    private static final String LIST = "/api/capsas";
    private static final String GOOD_ITEM = "{\"id\":\"capsa_1\",\"createdAt\":\"2025-01-01T00:00:00.000Z\",\"creator\":\"p\"}";

    private StubServer server;
    private ConcurrencyConfig concurrency;
    private CapsaService service;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        concurrency = new ConcurrencyConfig();
        service = new CapsaService(HttpClientFactory.create(null), server.baseUrl(), () -> "t", null,
                new RetryConfig(1, Duration.ZERO, 1.0, Duration.ZERO), null, concurrency);
    }

    @AfterEach
    void stop() {
        server.close();
        concurrency.shutdown();
    }

    private CapsaraCapsaException listFailure(String body) {
        server.on(LIST, StubServer.json(200, body));
        Throwable thrown = catchThrowable(() -> service.listCapsasAsync(null).join());
        assertThat(thrown).as(body).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).as(body).isInstanceOf(CapsaraCapsaException.class);
        return (CapsaraCapsaException) thrown.getCause();
    }

    @Test
    void bodyThatIsNotTheListShape_failsWithInvalidResponse() {
        for (String body : new String[]{
            "null", "[1]", "<html>gateway</html>", "{\"pagination\":{\"limit\":5}}", "{\"capsas\":\"capsa_1\"}"}) {
            CapsaraCapsaException error = listFailure(body);

            assertThat(error.getCode()).as(body).isEqualTo("INVALID_RESPONSE");
            assertThat(error.getStatusCode()).as(body).isZero();
            assertThat(error.getMessage()).as(body).isEqualTo(CapsaraCapsaException.INVALID_LIST_RESPONSE_MESSAGE);
        }
    }

    @Test
    void malformedItem_failsTheWholeCallWithInvalidResponse() {
        for (String item : new String[]{
            "\"capsa_2\"",
            "{\"createdAt\":\"t\",\"creator\":\"p\"}",
            "{\"id\":\"\",\"createdAt\":\"t\",\"creator\":\"p\"}",
            "{\"id\":\"capsa_2\",\"creator\":\"p\"}",
            "{\"id\":\"capsa_2\",\"createdAt\":\"t\"}",
            "{\"id\":\"capsa_2\",\"createdAt\":\"t\",\"creator\":\"p\",\"status\":1}",
            "{\"id\":\"capsa_2\",\"createdAt\":\"t\",\"creator\":\"p\",\"expiresAt\":5}"}) {
            CapsaraCapsaException error = listFailure(
                    "{\"capsas\":[" + GOOD_ITEM + "," + item + "],\"pagination\":{\"limit\":20,\"hasMore\":false}}");

            assertThat(error.getCode()).as(item).isEqualTo("INVALID_RESPONSE");
            assertThat(error.getMessage()).as(item).isEqualTo(CapsaraCapsaException.INVALID_LIST_RESPONSE_MESSAGE);
        }
    }

    @Test
    void malformedPagination_failsWithInvalidResponse() {
        for (String page : new String[]{"[]", "{\"limit\":\"20\"}", "{\"hasMore\":\"yes\"}"}) {
            assertThat(listFailure("{\"capsas\":[],\"pagination\":" + page + "}").getCode()).as(page)
                    .isEqualTo("INVALID_RESPONSE");
        }
    }

    @Test
    void paginationRule_appliesToTheSharedVectors() throws Exception {
        // A missing or null pagination, or a null field inside it, counts as absent (defaults, the
        // caller's limit kept); a limit that is not a non-negative integer, or a field of the wrong type,
        // is INVALID_RESPONSE
        com.fasterxml.jackson.databind.JsonNode vectors = com.capsara.sdk.helpers.ParityVectors.load().get("listPagination");
        com.capsara.sdk.models.CapsaListFilters filters = new com.capsara.sdk.models.CapsaListFilters();
        filters.setLimit(vectors.get("callerLimit").asInt());
        for (com.fasterxml.jackson.databind.JsonNode accepted : vectors.get("accepted")) {
            String name = accepted.get("name").asText();
            server.on(LIST, StubServer.json(200, accepted.get("body").toString()));

            CapsaListResponse result = service.listCapsasAsync(filters).join();

            assertThat(result.getPagination().getLimit()).as(name).isEqualTo(accepted.get("limit").asInt());
            assertThat(result.getPagination().isHasMore()).as(name).isEqualTo(accepted.get("hasMore").asBoolean());
            assertThat(result.getPagination().getNextCursor()).as(name)
                    .isEqualTo(accepted.get("nextCursor").isNull() ? null : accepted.get("nextCursor").asText());
            assertThat(result.getPagination().getPrevCursor()).as(name)
                    .isEqualTo(accepted.get("prevCursor").isNull() ? null : accepted.get("prevCursor").asText());
        }
        for (com.fasterxml.jackson.databind.JsonNode rejected : vectors.get("rejected")) {
            String name = rejected.get("name").asText();
            CapsaraCapsaException error = listFailure(rejected.get("body").toString());

            assertThat(error.getCode()).as(name).isEqualTo("INVALID_RESPONSE");
            assertThat(error.getMessage()).as(name).isEqualTo(vectors.get("message").asText());
        }
    }

    @Test
    void dateFilterThatIsNotRfc3339_isValidationErrorBeforeAnyRequest() throws Exception {
        // The same rule and vectors as a capsa's expiration; VALIDATION_ERROR, status 0, no request
        com.fasterxml.jackson.databind.JsonNode dates = com.capsara.sdk.helpers.ParityVectors.load().get("dates");
        String rule = dates.get("rule").asText();
        for (String name : new String[]{"startDate", "endDate", "expiringBefore"}) {
            for (com.fasterxml.jackson.databind.JsonNode rejected : dates.get("rejected")) {
                String text = rejected.asText();
                com.capsara.sdk.models.CapsaListFilters filters = new com.capsara.sdk.models.CapsaListFilters();
                if ("startDate".equals(name)) {
                    filters.setStartDate(text);
                } else if ("endDate".equals(name)) {
                    filters.setEndDate(text);
                } else {
                    filters.setExpiringBefore(text);
                }

                Throwable thrown = catchThrowable(() -> service.listCapsasAsync(filters).join());

                assertThat(thrown).as(name + " " + text).isInstanceOf(CompletionException.class);
                CapsaraException error = (CapsaraException) thrown.getCause();
                assertThat(error.getCode()).as(name + " " + text).isEqualTo("VALIDATION_ERROR");
                assertThat(error.getStatusCode()).as(name + " " + text).isZero();
                assertThat(error.getMessage()).as(name + " " + text).isEqualTo("Invalid " + name + ": " + text + ". " + rule);
            }
        }
        assertThat(server.requestsTo(LIST)).isEmpty();
    }

    @Test
    void nullStatusAndMissingPagination_areAcceptedAsTheServerMaySendThem() {
        server.on(LIST, StubServer.json(200,
                "{\"capsas\":[{\"id\":\"capsa_1\",\"createdAt\":\"t\",\"creator\":\"p\",\"status\":null}]}"));

        CapsaListResponse result = service.listCapsasAsync(null).join();

        assertThat(result.getCapsas()).hasSize(1);
        assertThat(result.getCapsas()[0].getStatus()).isNull();
        assertThat(result.getPagination().isHasMore()).isFalse();
    }
}
