package com.capsara.sdk.internal.services;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.models.AuthCredentials;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * The JWT issuer/audience check against the shared parity vectors: a mismatch is reported through
 * the logger, never fails the call, and a malformed token never throws.
 */
class AuthServiceJwtClaimsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String BASE_URL = "https://api.test.local";

    private HttpServer server;
    private final AtomicReference<String> loginBody = new AtomicReference<>("{}");
    private final AtomicReference<String> refreshBody = new AtomicReference<>("{}");

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/auth/login", exchange -> respond(exchange, loginBody.get()));
        server.createContext("/api/auth/refresh", exchange -> respond(exchange, refreshBody.get()));
        server.start();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private String serverUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static JsonNode jwtVectors() throws IOException {
        return ParityVectors.load().get("jwt");
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String jwt(JsonNode payload) {
        try {
            ObjectNode header = MAPPER.createObjectNode().put("alg", "none").put("typ", "JWT");
            return base64Url(MAPPER.writeValueAsBytes(header)) + "." + base64Url(MAPPER.writeValueAsBytes(payload))
                    + ".sig";
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String json(JsonNode value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The payload segment as JSON text; raw fields are spliced in verbatim so parsers cannot mangle them. */
    private static String payloadText(JsonNode vectorCase) {
        if (vectorCase.has("payload")) {
            return json(vectorCase.get("payload"));
        }
        List<String> members = new ArrayList<>();
        if (vectorCase.has("expRaw")) {
            members.add("\"exp\":" + vectorCase.get("expRaw").asText());
        } else if (!vectorCase.has("exp")) {
            members.add("\"exp\":" + (System.currentTimeMillis() / 1000 + 3600));
        } else if (!vectorCase.get("exp").path("omit").asBoolean(false)) {
            members.add("\"exp\":" + json(vectorCase.get("exp").get("value")));
        }
        if (vectorCase.has("issRaw")) {
            members.add("\"iss\":" + vectorCase.get("issRaw").asText());
        } else if (vectorCase.has("iss")) {
            members.add("\"iss\":" + json(vectorCase.get("iss")));
        }
        if (vectorCase.has("audRaw")) {
            members.add("\"aud\":" + vectorCase.get("audRaw").asText());
        } else if (vectorCase.has("aud")) {
            members.add("\"aud\":" + json(vectorCase.get("aud")));
        }
        return "{" + String.join(",", members) + "}";
    }

    private static String tokenFor(JsonNode vectorCase) {
        String header = json(MAPPER.createObjectNode().put("alg", "none").put("typ", "JWT"));
        String signature = vectorCase.has("signature") ? vectorCase.get("signature").asText() : "sig";
        return base64Url(header.getBytes(StandardCharsets.UTF_8)) + "."
                + base64Url(payloadText(vectorCase).getBytes(StandardCharsets.UTF_8)) + "." + signature;
    }

    private static String tokenWith(String iss, String aud) {
        ObjectNode claims = MAPPER.createObjectNode();
        claims.put("exp", System.currentTimeMillis() / 1000 + 3600);
        claims.put("iss", iss);
        claims.put("aud", aud);
        return jwt(claims);
    }

    /** Whether the case carries the standard one-hour expiry, so the token must not read as expired. */
    private static boolean hasStandardExpiry(JsonNode vectorCase) {
        return !vectorCase.has("payload") && !vectorCase.has("exp") && !vectorCase.has("expRaw");
    }

    /** When the case pins an expiry, the service must hold exactly it (or none when the vector says null). */
    private static void assertExpiry(AuthService service, JsonNode vectorCase) throws ReflectiveOperationException {
        if (!vectorCase.has("expectedExpiresAtMs")) {
            return;
        }
        Field field = AuthService.class.getDeclaredField("tokenExpiresAt");
        field.setAccessible(true);
        Long actual = (Long) field.get(service);
        JsonNode expected = vectorCase.get("expectedExpiresAtMs");
        if (expected.isNull()) {
            assertThat(actual).isNull();
        } else {
            assertThat(actual).isEqualTo(expected.asLong());
        }
    }

    private static List<String> expectedMessages(JsonNode vectorCase) {
        List<String> messages = new ArrayList<>();
        for (JsonNode message : vectorCase.get("messages")) {
            messages.add(message.asText());
        }
        return messages;
    }

    private static Stream<JsonNode> cases(JsonNode vectors) {
        return StreamSupport.stream(vectors.get("cases").spliterator(), false);
    }

    private static Stream<DynamicTest> perCase(JsonNode vectors, String path, CaseCheck check) {
        return cases(vectors).map(vectorCase -> DynamicTest.dynamicTest(
                path + ", jwt: " + vectorCase.get("name").asText(), () -> check.run(vectorCase)));
    }

    @FunctionalInterface
    private interface CaseCheck {
        void run(JsonNode vectorCase) throws Exception;
    }

    private static AuthService serviceLoggingTo(String baseUrl, List<String> messages) {
        return new AuthService(baseUrl, null, null, null, SdkLogger.of(messages::add));
    }

    private static String loginResponse(String accessToken) throws IOException {
        ObjectNode body = MAPPER.createObjectNode();
        body.putObject("party").put("id", "party_1").put("email", "p@example.com").put("name", "P")
                .put("kind", "user");
        body.put("accessToken", accessToken).put("refreshToken", "refresh-1").put("expiresIn", 900);
        return MAPPER.writeValueAsString(body);
    }

    private static String refreshResponse(String accessToken) throws IOException {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("accessToken", accessToken).put("refreshToken", "refresh-2").put("expiresIn", 900);
        return MAPPER.writeValueAsString(body);
    }

    @Test
    void theSharedExpectedValuesAreTheDefaults() throws IOException {
        JsonNode vectors = jwtVectors();
        assertThat(vectors.get("expectedIssuer").asText()).isEqualTo("capsara.api");
        assertThat(vectors.get("expectedAudience").asText()).isEqualTo("capsara.api:app");
    }

    @TestFactory
    Stream<DynamicTest> setToken_reportsExactlyTheFixtureMessages() throws IOException {
        return perCase(jwtVectors(), "setToken", vectorCase -> {
            List<String> messages = new ArrayList<>();
            AuthService service = serviceLoggingTo(BASE_URL, messages);

            service.setToken(tokenFor(vectorCase));

            assertThat(messages).isEqualTo(expectedMessages(vectorCase));
            assertThat(service.isAuthenticated()).isTrue();
            if (hasStandardExpiry(vectorCase)) {
                assertThat(service.isTokenExpired(30)).isFalse();
            }
            assertExpiry(service, vectorCase);
        });
    }

    @TestFactory
    Stream<DynamicTest> setTokens_reportsExactlyTheFixtureMessages() throws IOException {
        return perCase(jwtVectors(), "setTokens", vectorCase -> {
            List<String> messages = new ArrayList<>();
            AuthService service = serviceLoggingTo(BASE_URL, messages);

            service.setTokens(tokenFor(vectorCase), "refresh-1");

            assertThat(messages).isEqualTo(expectedMessages(vectorCase));
            assertThat(service.isAuthenticated()).isTrue();
            assertThat(service.canRefresh()).isTrue();
            if (hasStandardExpiry(vectorCase)) {
                assertThat(service.isTokenExpired(30)).isFalse();
            }
            assertExpiry(service, vectorCase);
        });
    }

    @TestFactory
    Stream<DynamicTest> login_withExpiresIn_reportsExactlyTheFixtureMessages() throws IOException {
        return perCase(jwtVectors(), "login", vectorCase -> {
            String token = tokenFor(vectorCase);
            loginBody.set(loginResponse(token));
            List<String> messages = new ArrayList<>();
            AuthService service = serviceLoggingTo(serverUrl(), messages);

            service.loginAsync(new AuthCredentials("party_1", "pw")).join();

            assertThat(messages).isEqualTo(expectedMessages(vectorCase));
            assertThat(service.getToken()).isEqualTo(token);
            assertThat(service.isTokenExpired(30)).isFalse();
        });
    }

    @TestFactory
    Stream<DynamicTest> refresh_withExpiresIn_reportsExactlyTheFixtureMessages() throws IOException {
        JsonNode vectors = jwtVectors();
        String clean = tokenWith(vectors.get("expectedIssuer").asText(), vectors.get("expectedAudience").asText());
        return perCase(vectors, "refresh", vectorCase -> {
            String token = tokenFor(vectorCase);
            refreshBody.set(refreshResponse(token));
            List<String> messages = new ArrayList<>();
            AuthService service = serviceLoggingTo(serverUrl(), messages);
            service.setTokens(clean, "refresh-1");

            assertThat(service.refreshAsync().join()).isTrue();

            assertThat(messages).isEqualTo(expectedMessages(vectorCase));
            assertThat(service.getToken()).isEqualTo(token);
            assertThat(service.isTokenExpired(30)).isFalse();
        });
    }

    @Test
    void clientOptions_compareAgainstTheConfiguredIssuer() throws IOException {
        JsonNode vectors = jwtVectors();
        List<String> messages = new ArrayList<>();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setExpectedIssuer("custom");
        options.setAccessToken(tokenWith(vectors.get("expectedIssuer").asText(),
                vectors.get("expectedAudience").asText()));
        options.setLogger(messages::add);

        CapsaraClient client = new CapsaraClient(BASE_URL, options);

        assertThat(messages).containsExactly("JWT issuer mismatch: expected 'custom', got 'capsara.api'");
        assertThat(client.isAuthenticated()).isTrue();
    }

    @Test
    void clientOptions_compareAgainstTheConfiguredAudience() throws IOException {
        JsonNode vectors = jwtVectors();
        List<String> messages = new ArrayList<>();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setExpectedAudience("custom:aud");
        options.setAccessToken(tokenWith(vectors.get("expectedIssuer").asText(),
                vectors.get("expectedAudience").asText()));
        options.setLogger(messages::add);

        new CapsaraClient(BASE_URL, options);

        assertThat(messages).containsExactly("JWT audience mismatch: expected 'custom:aud', got 'capsara.api:app'");
    }

    @Test
    void login_decodesTheTokenWhenTheResponseCarriesNoExpiresIn() throws Exception {
        JsonNode vectors = jwtVectors();
        String issued = tokenWith("other", vectors.get("expectedAudience").asText());
        loginBody.set("{\"party\":{\"id\":\"party_1\",\"email\":\"p@example.com\",\"name\":\"P\",\"kind\":\"user\"},"
                + "\"accessToken\":\"" + issued + "\",\"refreshToken\":\"refresh-1\"}");
        List<String> messages = new ArrayList<>();
        AuthService service = serviceLoggingTo(serverUrl(), messages);

        service.loginAsync(new AuthCredentials("party_1", "pw")).join();

        assertThat(messages).containsExactly("JWT issuer mismatch: expected 'capsara.api', got 'other'");
        assertThat(service.getToken()).isEqualTo(issued);
        assertThat(service.isTokenExpired(30)).isFalse();
    }

    @Test
    void noLogger_staysSilentAndNeverThrows() {
        AuthService service = new AuthService(BASE_URL, null, null, null);

        assertThatCode(() -> service.setToken(tokenWith("other", "other"))).doesNotThrowAnyException();
        assertThat(service.isAuthenticated()).isTrue();
    }
}
