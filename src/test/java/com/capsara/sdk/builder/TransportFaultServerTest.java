package com.capsara.sdk.builder;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The script entries of the transport fault server that the shared rows rely on. */
@Timeout(30)
class TransportFaultServerTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static HttpResponse<String> get(TransportFaultServer server) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(server.scriptOrigin() + "/r")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void aStatusEntrySendsItsHeaders_withTheBlobUrlFilledIn() throws Exception {
        JsonNode script = MAPPER.readTree("[{\"status\":302,\"headers\":{\"Location\":\"$blobUrl\","
                + "\"X-Extra\":\"one\"}}]");
        try (TransportFaultServer server = new TransportFaultServer(script)) {
            HttpResponse<String> response = get(server);

            assertThat(response.statusCode()).isEqualTo(302);
            assertThat(response.headers().firstValue("Location")).hasValue(server.blobUrl());
            assertThat(response.headers().firstValue("X-Extra")).hasValue("one");
        }
    }

    @Test
    void aTextEntrySendsItsBodyVerbatimAsHtml() throws Exception {
        JsonNode script = MAPPER.readTree("[{\"status\":502,\"text\":\"<html>Bad gateway</html>\","
                + "\"headers\":{\"Retry-After\":\"1\"}}]");
        try (TransportFaultServer server = new TransportFaultServer(script)) {
            HttpResponse<String> response = get(server);

            assertThat(response.statusCode()).isEqualTo(502);
            assertThat(response.body()).isEqualTo("<html>Bad gateway</html>");
            assertThat(response.headers().firstValue("Content-Type")).hasValue("text/html");
            assertThat(response.headers().firstValue("Retry-After")).hasValue("1");
        }
    }

    @Test
    void headersSitAlongsideAJsonBody() throws Exception {
        JsonNode script = MAPPER.readTree("[{\"status\":503,\"body\":{\"error\":{\"code\":\"X\"}},"
                + "\"headers\":{\"Retry-After\":\"0\"}}]");
        try (TransportFaultServer server = new TransportFaultServer(script)) {
            HttpResponse<String> response = get(server);

            assertThat(response.body()).isEqualTo("{\"error\":{\"code\":\"X\"}}");
            assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json");
            assertThat(response.headers().firstValue("Retry-After")).hasValue("0");
        }
    }

    private static HttpResponse<String> post(TransportFaultServer server, int bodyBytes) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(server.scriptOrigin() + "/api/capsas"))
                        .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[bodyBytes])).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void anEarlyEntryAnswersAfterTheHeaders_andStillReadsTheWholeBody() throws Exception {
        JsonNode script = MAPPER.readTree("[{\"status\":409,\"early\":true,"
                + "\"body\":{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\"}}}]");
        try (TransportFaultServer server = new TransportFaultServer(script)) {
            // Far more body than the connection buffers: it can only all be written if the server reads it
            HttpResponse<String> response = post(server, 32 * 1024 * 1024);

            assertThat(response.statusCode()).isEqualTo(409);
            assertThat(response.body()).contains("KEYCHAIN_KEY_OUTDATED");
            assertThat(server.servedRequests()).containsExactly("POST /api/capsas");
        }
    }

    @Test
    void aTwoEntryScript_answersTheFirstRequestThenTheSecond_andTheLastRepeats() throws Exception {
        JsonNode script = MAPPER.readTree("[{\"status\":409,\"body\":{}},{\"status\":201,\"body\":{}}]");
        try (TransportFaultServer server = new TransportFaultServer(script)) {
            assertThat(post(server, 10).statusCode()).isEqualTo(409);
            assertThat(post(server, 10).statusCode()).isEqualTo(201);
            assertThat(post(server, 10).statusCode()).isEqualTo(201);
        }
    }

    @Test
    void malformedHeadersOrText_areRefused() throws Exception {
        assertThatThrownBy(() -> new TransportFaultServer(MAPPER.readTree("[{\"status\":200,\"headers\":[1]}]")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new TransportFaultServer(MAPPER.readTree("[{\"status\":200,\"text\":1}]")))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
