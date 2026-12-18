package com.capsara.sdk;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.GetAuditEntriesFilters;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Timeouts, retry values and party IDs no request could use are refused before any request, always as a
 * CapsaraException and never as an exception of the JDK.
 */
class CapsaraClientInputChecksTest {

    // Nothing listens here, so a request that was made would fail as a network error instead
    private static final String BASE_URL = "http://127.0.0.1:1";
    private static final String CAPSA_ID = "capsa_xxxxxxxxxxxxxxxxxxxxxx";

    private static void assertRefused(Consumer<CapsaraClientOptions> setup, String reason, String message) {
        CapsaraClientOptions options = new CapsaraClientOptions();
        setup.accept(options);

        Throwable thrown = catchThrowable(() -> new CapsaraClient(BASE_URL, options));

        assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown;
        assertThat(error.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getMessage()).isEqualTo(message);
        assertThat(error.getDetails()).isEqualTo(Map.of("reason", reason));
    }

    private static HttpTimeoutConfig timeouts(Consumer<HttpTimeoutConfig> change) {
        HttpTimeoutConfig timeout = new HttpTimeoutConfig();
        change.accept(timeout);
        return timeout;
    }

    @Test
    void timeoutThatIsNotAboveZero_isRefusedAtConstruction() {
        assertRefused(o -> o.setTimeout(timeouts(t -> t.setConnectTimeout(Duration.ZERO))),
                "INVALID_TIMEOUT", "The connect timeout must be above zero.");
        assertRefused(o -> o.setTimeout(timeouts(t -> t.setConnectTimeout(Duration.ofMillis(-1)))),
                "INVALID_TIMEOUT", "The connect timeout must be above zero.");
        assertRefused(o -> o.setTimeout(timeouts(t -> t.setApiTimeout(Duration.ZERO))),
                "INVALID_TIMEOUT", "The API timeout must be above zero.");
        assertRefused(o -> o.setTimeout(timeouts(t -> t.setDownloadTimeout(Duration.ofSeconds(-5)))),
                "INVALID_TIMEOUT", "The download timeout must be above zero.");
        assertRefused(o -> o.setTimeout(timeouts(t -> t.setUploadTimeout(Duration.ZERO))),
                "INVALID_TIMEOUT", "The upload timeout must be above zero.");
        assertRefused(o -> o.setTimeout(timeouts(t -> t.setUploadTimeout(null))),
                "INVALID_TIMEOUT", "The upload timeout must be above zero.");
    }

    @Test
    void everyTimeoutZero_isRefusedForTheConnectTimeoutFirst() {
        assertRefused(o -> o.setTimeout(new HttpTimeoutConfig(Duration.ZERO, Duration.ZERO, Duration.ZERO)),
                "INVALID_TIMEOUT", "The connect timeout must be above zero.");
    }

    @Test
    void retryValuesOutOfRange_areRefusedAtConstruction() {
        assertRefused(o -> o.setRetry(new RetryConfig(-1, Duration.ofMillis(1))),
                "INVALID_RETRY_COUNT", "The retry count must not be negative.");
        assertRefused(o -> o.setRetry(new RetryConfig(1, Duration.ZERO)),
                "INVALID_RETRY_DELAY", "The base retry delay must be above zero.");
        RetryConfig withoutBaseDelay = new RetryConfig();
        withoutBaseDelay.setBaseDelay(null);
        assertRefused(o -> o.setRetry(withoutBaseDelay),
                "INVALID_RETRY_DELAY", "The base retry delay must be above zero.");
        assertRefused(o -> o.setRetry(new RetryConfig(1, Duration.ofMillis(1), Duration.ofMillis(-1))),
                "INVALID_RETRY_DELAY", "The maximum retry delay must be above zero.");
        assertRefused(o -> o.setRetry(new RetryConfig(1, Duration.ofSeconds(2), Duration.ofSeconds(1))),
                "RETRY_DELAY_RANGE", "The maximum retry delay must not be below the base retry delay.");
        assertRefused(o -> o.setRetry(new RetryConfig(1, Duration.ofSeconds(31))),
                "RETRY_DELAY_RANGE", "The maximum retry delay must not be below the base retry delay.");
    }

    @Test
    void noRetriesAndAMaximumDelayEqualToTheBaseDelay_areAccepted() {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setRetry(new RetryConfig(0, Duration.ofMillis(500), Duration.ofMillis(500)));
        options.setTimeout(new HttpTimeoutConfig(Duration.ofMillis(1), Duration.ofMillis(1), Duration.ofMillis(1)));

        try (CapsaraClient client = new CapsaraClient(BASE_URL, options)) {
            assertThat(client.getBaseUrl()).isEqualTo(BASE_URL);
        }
    }

    private static final String EMPTY_MESSAGE = "Party ID cannot be empty.";
    private static final String CHARACTERS_MESSAGE =
            "Party ID must contain only the characters A-Z, a-z, 0-9, \"_\" and \"-\".";

    private static final String LOGIN_OK = "{\"party\":{\"id\":\"party_me\",\"email\":\"a@b.c\",\"name\":\"Me\","
            + "\"kind\":\"user\"},\"accessToken\":\"access-1\",\"refreshToken\":\"refresh-1\",\"expiresIn\":900}";

    private static void assertRefusedWith(Throwable thrown, String code, String reason, String message) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown.getCause();
        assertThat(error.getCode()).isEqualTo(code);
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getDetails()).isEqualTo(Map.of("reason", reason));
        assertThat(error.getMessage()).isEqualTo(message);
    }

    private static void assertPartyIdRefused(CompletableFuture<?> future, String message) {
        assertRefusedWith(catchThrowable(future::join), "VALIDATION_ERROR", "INVALID_PARTY_ID", message);
    }

    private static void assertLoginRefuses(String partyId, String message) {
        try (CapsaraClient client = new CapsaraClient(BASE_URL)) {
            assertPartyIdRefused(client.loginAsync(new AuthCredentials(partyId, "password")), message);
        }
    }

    private static void assertFiltersRefuse(String partyId, String message) {
        try (CapsaraClient client = new CapsaraClient(BASE_URL)) {
            CapsaListFilters listFilters = new CapsaListFilters();
            listFilters.setCreatedBy(partyId);
            assertPartyIdRefused(client.listCapsasAsync(listFilters), message);

            GetAuditEntriesFilters auditFilters = new GetAuditEntriesFilters();
            auditFilters.setParty(partyId);
            assertPartyIdRefused(client.getAuditEntriesAsync(CAPSA_ID, auditFilters), message);
        }
    }

    private static void assertEveryPartyIdCallRefuses(String partyId, String message) {
        assertLoginRefuses(partyId, message);
        assertFiltersRefuse(partyId, message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", " \t", "\r\n", "\u00a0", "\u3000"})
    void blankPartyId_isRefusedBeforeAnyRequest(String partyId) {
        assertEveryPartyIdCallRefuses(partyId, EMPTY_MESSAGE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"party 1", " party_1 ", "party.1", "party@example", "part\u00e9", "party/1", "a\nb"})
    void loginPartyIdWithAnotherCharacter_isRefusedBeforeAnyRequest(String partyId) {
        assertLoginRefuses(partyId, CHARACTERS_MESSAGE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"party 1", " party_1 ", "party.1", "party@example", "part\u00e9", "party/1", "a\nb"})
    void filterPartyIdWithAnotherCharacter_isRefusedBeforeAnyRequest(String partyId) {
        assertFiltersRefuse(partyId, CHARACTERS_MESSAGE);
    }

    @Test
    void loginPartyIdOver100Characters_isRefusedBeforeAnyRequest() {
        assertLoginRefuses("a".repeat(101), "Party ID (101 chars) exceeds server limit of 100 chars.");
        assertLoginRefuses("a".repeat(250), "Party ID (250 chars) exceeds server limit of 100 chars.");
    }

    @Test
    void filterPartyIdOver100Characters_isRefusedBeforeAnyRequest() {
        assertFiltersRefuse("a".repeat(101), "Party ID (101 chars) exceeds server limit of 100 chars.");
        assertFiltersRefuse("a".repeat(250), "Party ID (250 chars) exceeds server limit of 100 chars.");
    }

    @Test
    void loginWithoutAPartyId_isRefusedBeforeAnyRequest() {
        try (CapsaraClient client = new CapsaraClient(BASE_URL)) {
            AuthCredentials withoutPartyId = new AuthCredentials();
            withoutPartyId.setPassword("password");
            assertPartyIdRefused(client.loginAsync(withoutPartyId), EMPTY_MESSAGE);
        }
    }

    @Test
    void partyIdOfExactly100AllowedCharacters_isNotRefused() throws Exception {
        String partyId = "Az09_-".repeat(16) + "Az09";
        assertThat(partyId).hasSize(100);
        try (StubServer server = new StubServer()) {
            server.on("/api/auth/login", StubServer.json(200, LOGIN_OK));
            try (CapsaraClient client = new CapsaraClient(server.baseUrl())) {
                client.loginAsync(new AuthCredentials(partyId, "password")).join();
            }
            assertThat(server.requestsTo("/api/auth/login")).hasSize(1);
        }
    }

    @Test
    void filtersThatAreNotSet_areNotChecked() throws Exception {
        try (StubServer server = new StubServer()) {
            server.on("/api/capsas", StubServer.json(200, "{\"capsas\":[],\"pagination\":{\"hasMore\":false}}"));
            server.on("/api/capsas/" + CAPSA_ID + "/audit", StubServer.json(200, "{\"auditEntries\":[]}"));
            CapsaraClientOptions options = new CapsaraClientOptions();
            options.setAccessToken("token");
            try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
                client.listCapsasAsync(new CapsaListFilters()).join();
                client.getAuditEntriesAsync(CAPSA_ID, new GetAuditEntriesFilters()).join();
            }
            assertThat(server.requestsTo("/api/capsas")).hasSize(1);
        }
    }

    @Test
    void loginWithAnEmptyPassword_isRefusedBeforeAnyRequest() throws Exception {
        try (StubServer server = new StubServer()) {
            server.on("/api/auth/login", StubServer.json(200, LOGIN_OK));
            try (CapsaraClient client = new CapsaraClient(server.baseUrl())) {
                assertRefusedWith(catchThrowable(() -> client.loginAsync(new AuthCredentials("party_me", "")).join()),
                        "VALIDATION_ERROR", "EMPTY_PASSWORD", "Password cannot be empty.");
                AuthCredentials withoutPassword = new AuthCredentials();
                withoutPassword.setPartyId("party_me");
                assertRefusedWith(catchThrowable(() -> client.loginAsync(withoutPassword).join()),
                        "VALIDATION_ERROR", "EMPTY_PASSWORD", "Password cannot be empty.");
                // The party ID is checked first
                assertPartyIdRefused(client.loginAsync(new AuthCredentials("bad id", "")), CHARACTERS_MESSAGE);
            }
            assertThat(server.requestsTo("/api/auth/login")).isEmpty();
        }
    }

    @Test
    void loginWithASpacesOnlyPassword_isSent() throws Exception {
        try (StubServer server = new StubServer()) {
            server.on("/api/auth/login", StubServer.json(200, LOGIN_OK));
            try (CapsaraClient client = new CapsaraClient(server.baseUrl())) {
                client.loginAsync(new AuthCredentials("party_me", "   ")).join();
            }
            assertThat(server.requestsTo("/api/auth/login")).hasSize(1);
            assertThat(server.requestsTo("/api/auth/login").get(0).body).contains("\"password\":\"   \"");
        }
    }
}
