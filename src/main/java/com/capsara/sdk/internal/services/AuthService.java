package com.capsara.sdk.internal.services;

import com.capsara.sdk.HttpTimeoutConfig;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraAuthException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.SdkVersion;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.http.ApiError;
import com.capsara.sdk.internal.http.ApiErrorParser;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.HttpRetry;
import com.capsara.sdk.internal.http.IdempotencyKey;
import com.capsara.sdk.internal.http.LimitedBodyHandler;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.utils.PartyIds;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.AuthResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/** Service for authentication operations. */
public final class AuthService {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();
    private static final long EXPIRY_BUFFER_MS = 30_000L;
    /** 2^63: a millisecond expiry at or beyond this does not fit in 64 bits, so it reads as no expiry. */
    private static final double MAX_EXPIRY_MS = 0x1p63;
    private static final String DEFAULT_EXPECTED_ISSUER = "capsara.api";
    private static final String DEFAULT_EXPECTED_AUDIENCE = "capsara.api:app";
    /** Rendered claim values longer than this are cut, so a hostile token cannot inflate the log. */
    private static final int MAX_RENDERED_CLAIM_LENGTH = 200;

    private final String baseUrl;
    private final HttpClient httpClient;
    private final HttpTimeoutConfig timeout;
    private final String userAgent;
    private final RetryConfig retryConfig;
    private final SdkLogger logger;
    private final String expectedIssuer;
    private final String expectedAudience;

    private volatile String accessToken;
    private volatile String refreshToken;
    private volatile Throwable lastRefreshError;
    private volatile Long tokenExpiresAt;

    private final AtomicReference<CompletableFuture<RefreshOutcome>> inFlightRefresh = new AtomicReference<>();
    private final AtomicLong generation = new AtomicLong();
    private final Object tokenLock = new Object();

    /**
     * Constructs an AuthService with the specified configuration.
     *
     * @param baseUrl   base URL for the API
     * @param timeout   timeout configuration
     * @param retry     retry configuration
     * @param userAgent user agent string
     */
    public AuthService(String baseUrl, HttpTimeoutConfig timeout, RetryConfig retry, String userAgent) {
        this(baseUrl, timeout, retry, userAgent, SdkLogger.silent());
    }

    /**
     * Constructs an AuthService that reports refresh failures and retries through a logger.
     *
     * @param baseUrl   base URL for the API
     * @param timeout   timeout configuration
     * @param retry     retry configuration
     * @param userAgent user agent string
     * @param logger    receives refresh failures, JWT issuer/audience mismatches and, when enabled, retry messages
     */
    public AuthService(String baseUrl, HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
            SdkLogger logger) {
        this(baseUrl, timeout, retry, userAgent, logger, null, null);
    }

    /**
     * Constructs an AuthService that compares each decoded access token's issuer and audience with the
     * expected values. A mismatch is reported through the logger and never fails the call.
     *
     * @param baseUrl          base URL for the API
     * @param timeout          timeout configuration
     * @param retry            retry configuration
     * @param userAgent        user agent string
     * @param logger           receives refresh failures, JWT issuer/audience mismatches and, when enabled,
     *                         retry messages
     * @param expectedIssuer   expected JWT issuer, or null for {@code capsara.api}
     * @param expectedAudience expected JWT audience, or null for {@code capsara.api:app}
     */
    public AuthService(String baseUrl, HttpTimeoutConfig timeout, RetryConfig retry, String userAgent,
            SdkLogger logger, String expectedIssuer, String expectedAudience) {
        this.logger = logger != null ? logger : SdkLogger.silent();
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.httpClient = HttpClientFactory.create(timeout);
        this.timeout = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        this.retryConfig = retry != null ? retry : RetryConfig.defaults();
        this.userAgent = userAgent;
        this.expectedIssuer = expectedIssuer != null ? expectedIssuer : DEFAULT_EXPECTED_ISSUER;
        this.expectedAudience = expectedAudience != null ? expectedAudience : DEFAULT_EXPECTED_AUDIENCE;
    }

    private CompletableFuture<HttpResponse<String>> send(HttpRequest request) {
        return HttpRetry.send(httpClient, request, LimitedBodyHandler.forApiText(), retryConfig, null, logger)
                .handle((response, error) -> {
                    if (error == null) {
                        return CompletableFuture.completedFuture(response);
                    }
                    Throwable cause = HttpRetry.unwrap(error);
                    if (LimitedBodyHandler.isApiBodyTooLarge(cause)) {
                        return CompletableFuture.<HttpResponse<String>>failedFuture(new CapsaraAuthException(
                                LimitedBodyHandler.API_BODY_TOO_LARGE_MESSAGE, "INVALID_RESPONSE", 0, null, null));
                    }
                    return CompletableFuture.<HttpResponse<String>>failedFuture(
                            cause instanceof CapsaraException || cause instanceof CancellationException
                                    ? cause
                                    : CapsaraAuthException.networkError(cause));
                })
                .thenCompose(next -> next);
    }

    /**
     * Login with credentials.
     *
     * @param credentials authentication credentials
     * @return auth response
     */
    public CompletableFuture<AuthResponse> loginAsync(AuthCredentials credentials) {
        // A party ID the server would refuse, and an empty password, are refused before any request
        CapsaraException partyIdProblem = PartyIds.problem(credentials == null ? null : credentials.getPartyId());
        if (partyIdProblem != null) {
            return CompletableFuture.failedFuture(partyIdProblem);
        }
        if (credentials.getPassword() == null || credentials.getPassword().isEmpty()) {
            return CompletableFuture.failedFuture(CapsaraException.validationError(
                    EMPTY_PASSWORD_MESSAGE, Map.of("reason", "EMPTY_PASSWORD")));
        }
        HttpRequest request = HttpClientFactory.buildPostRequest(
                baseUrl + "/api/auth/login",
                credentials,
                null,
                userAgent,
                timeout.getApiTimeout()
        );

        return send(request)
                .thenApply(raw -> {
                    if (raw.statusCode() < 200 || raw.statusCode() >= 300) {
                        throw loginError(raw);
                    }
                    AuthResponse response = parseTokenBody(raw.body());
                    // A login answer names the party that logged in, by an ID the SDK takes, with any email,
                    // name and kind as text
                    if (!isLoginParty(raw.body())) {
                        throw new CapsaraAuthException(INVALID_AUTH_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0, null,
                                null);
                    }
                    synchronized (tokenLock) {
                        generation.incrementAndGet();
                        this.accessToken = response.getAccessToken();
                        this.refreshToken = response.getRefreshToken();
                        this.tokenExpiresAt = expiresAt(response);
                    }
                    return response;
                });
    }

    /**
     * Send one refresh. Its Idempotency-Key is made here, once, and every resend of this refresh by the retry
     * policy carries the same request, so the server can answer a resend whose first answer was lost.
     */
    private CompletableFuture<AuthResponse> requestRefresh(String currentRefreshToken,
            Function<HttpResponse<String>, CapsaraException> errorFactory) {
        HttpRequest request;
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + HttpRetry.REFRESH_PATH))
                    .POST(HttpRequest.BodyPublishers.ofString(
                            OBJECT_MAPPER.writeValueAsString(Map.of("refreshToken", currentRefreshToken))))
                    .header("Content-Type", "application/json")
                    .header(IdempotencyKey.HEADER, IdempotencyKey.newKey());
            if (timeout.getApiTimeout() != null) {
                builder.timeout(timeout.getApiTimeout());
            }
            request = HttpClientFactory.addStandardHeaders(builder, userAgent, null).build();
        } catch (Exception e) {
            return CompletableFuture.failedFuture(new CapsaraException("Failed to serialize request body", e));
        }

        return send(request)
                .thenApply(raw -> {
                    if (raw.statusCode() < 200 || raw.statusCode() >= 300) {
                        throw errorFactory.apply(raw);
                    }
                    return parseTokenBody(raw.body());
                });
    }

    /** Message of the VALIDATION_ERROR for a login with no password. */
    public static final String EMPTY_PASSWORD_MESSAGE = "Password cannot be empty.";

    /** Message of the INVALID_RESPONSE for a token body that is not what the server sends; same text in every SDK. */
    public static final String INVALID_AUTH_RESPONSE_MESSAGE =
            "The server returned an unexpected authentication response body.";

    /**
     * The login or refresh body as the server sends it:
     * a JSON object with non-empty {@code accessToken} and {@code refreshToken} strings, the access token one
     * that can go in a header. Anything else is a malformed server response and fails the call with
     * INVALID_RESPONSE (status 0), in every SDK alike.
     */
    private static AuthResponse parseTokenBody(String body) {
        AuthResponse response;
        try {
            // Each member has the JSON type the server sends: Jackson would read the number 5 as the text "5"
            // and the text "900" as a number
            JsonNode node = OBJECT_MAPPER.readTree(body);
            if (node == null || !node.isObject() || !node.path("accessToken").isTextual()
                    || !node.path("refreshToken").isTextual() || !numberOrAbsent(node.get("expiresIn"))) {
                throw new CapsaraAuthException(INVALID_AUTH_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0, null, null);
            }
            response = OBJECT_MAPPER.readValue(body, AuthResponse.class);
        } catch (CapsaraAuthException e) {
            throw e;
        } catch (Exception e) {
            throw new CapsaraAuthException(INVALID_AUTH_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0, null, null);
        }
        if (response == null
                || response.getAccessToken() == null || response.getAccessToken().isEmpty()
                || !SdkVersion.isSendableHeaderText(response.getAccessToken())
                || response.getRefreshToken() == null || response.getRefreshToken().isEmpty()) {
            throw new CapsaraAuthException(INVALID_AUTH_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0, null, null);
        }
        return response;
    }

    private static boolean numberOrAbsent(JsonNode node) {
        return node == null || node.isNull() || node.isNumber();
    }

    private static boolean textOrAbsent(JsonNode node) {
        return node == null || node.isNull() || node.isTextual();
    }

    /**
     * Whether a login body, already read as a token body, names its party as the server does: an object whose ID
     * is one the SDK takes, and whose email, name and kind are text when they are there.
     */
    private static boolean isLoginParty(String body) {
        JsonNode party;
        try {
            party = OBJECT_MAPPER.readTree(body).get("party");
        } catch (Exception e) {
            return false;
        }
        return party != null && party.isObject() && party.path("id").isTextual()
                && PartyIds.problem(party.get("id").textValue()) == null
                && textOrAbsent(party.get("email")) && textOrAbsent(party.get("name"))
                && textOrAbsent(party.get("kind"));
    }

    /** Every received token has its claims checked; expiresIn still decides the expiry when present. */
    private Long expiresAt(AuthResponse response) {
        Long jwtExpiry = response.getAccessToken() != null ? validateAndExtractExpiry(response.getAccessToken()) : null;
        if (response.getExpiresIn() > 0) {
            return System.currentTimeMillis() + response.getExpiresIn() * 1000L;
        }
        return jwtExpiry;
    }

    private static JsonNode decodeJwt(String token) {
        if (token == null) {
            return null;
        }
        // The limit of -1 keeps a trailing empty segment, so "h.p." (an unsigned compact token) still decodes.
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            return null;
        }
        try {
            JsonNode payload = OBJECT_MAPPER.readTree(Base64.getUrlDecoder().decode(parts[1]));
            return payload != null && payload.isObject() ? payload : null;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Compare the token's issuer and audience with the expected values, then read its expiry.
     * A mismatch is reported through the logger only; it never fails the call or changes the token state.
     * A malformed payload or {@code exp} never throws: it reads as "no expiry". {@code exp} is used when it is a
     * finite, nonzero number whose millisecond value is also finite and fits in 64 bits.
     */
    private Long validateAndExtractExpiry(String token) {
        JsonNode payload = decodeJwt(token);
        if (payload == null) {
            return null;
        }
        checkClaims(payload);

        JsonNode exp = payload.get("exp");
        if (exp == null || !exp.isNumber() || !Double.isFinite(exp.asDouble()) || exp.asDouble() == 0) {
            return null;
        }
        double millis = exp.asDouble() * 1000;
        if (!Double.isFinite(millis) || Math.abs(millis) >= MAX_EXPIRY_MS) {
            return null;
        }
        return (long) millis;
    }

    private void checkClaims(JsonNode payload) {
        String issuer = stringClaim(payload.get("iss"));
        if (issuer != null && !issuer.equals(expectedIssuer)) {
            logger.log("JWT issuer mismatch: expected '" + expectedIssuer + "', got '"
                    + renderClaimValue(issuer) + "'");
        }
        List<String> audiences = audienceClaims(payload.get("aud"));
        if (audiences != null && !audiences.contains(expectedAudience)) {
            List<String> rendered = new ArrayList<>(audiences.size());
            for (String audience : audiences) {
                rendered.add(renderClaimValue(audience));
            }
            logger.log("JWT audience mismatch: expected '" + expectedAudience + "', got '"
                    + String.join(", ", rendered) + "'");
        }
    }

    /**
     * A claim usable for comparison: a non-empty, well-formed string.
     * Anything else, including a string with a lone surrogate, counts as a missing claim.
     */
    private static String stringClaim(JsonNode value) {
        if (value == null || !value.isTextual() || value.asText().isEmpty()) {
            return null;
        }
        String text = value.asText();
        return isWellFormed(text) ? text : null;
    }

    /** Whether every surrogate code unit is part of a pair, so the value is a usable Unicode string. */
    private static boolean isWellFormed(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return false;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return false;
            }
        }
        return true;
    }

    /**
     * The usable audiences: a non-empty string, or the non-empty string members of an array.
     * None usable counts as a missing claim.
     */
    private static List<String> audienceClaims(JsonNode value) {
        if (value == null) {
            return null;
        }
        List<String> audiences = new ArrayList<>();
        if (value.isArray()) {
            for (JsonNode item : value) {
                String member = stringClaim(item);
                if (member != null) {
                    audiences.add(member);
                }
            }
        } else {
            String single = stringClaim(value);
            if (single != null) {
                audiences.add(single);
            }
        }
        return audiences.isEmpty() ? null : audiences;
    }

    /**
     * Make a claim value safe for a log line: control characters become '?', and values longer than the limit
     * are cut to that many code points plus "...", so a surrogate pair is never split.
     */
    private static String renderClaimValue(String value) {
        int total = value.codePointCount(0, value.length());
        int kept = Math.min(total, MAX_RENDERED_CLAIM_LENGTH);
        StringBuilder cleaned = new StringBuilder(value.length());
        int index = 0;
        for (int n = 0; n < kept; n++) {
            int codePoint = value.codePointAt(index);
            index += Character.charCount(codePoint);
            cleaned.appendCodePoint(codePoint < 0x20 || codePoint == 0x7F ? '?' : codePoint);
        }
        if (total > MAX_RENDERED_CLAIM_LENGTH) {
            cleaned.append("...");
        }
        return cleaned.toString();
    }

    /**
     * Whether the access token is missing an expiry or expires within the buffer.
     *
     * @param bufferSeconds seconds before expiry that already count as expired
     * @return true when the token has no known expiry or is (nearly) expired
     */
    public boolean isTokenExpired(int bufferSeconds) {
        Long expires = tokenExpiresAt;
        return expires == null || System.currentTimeMillis() >= expires - bufferSeconds * 1000L;
    }

    /**
     * Exchange the refresh token for a new access token.
     * Concurrent calls share one in-flight request. On failure the error is
     * recorded for {@link #getLastRefreshError()} and the future completes with false.
     *
     * @return true if new tokens were obtained
     */
    public CompletableFuture<Boolean> refreshAsync() {
        return refreshAfterUnauthorized(accessToken).thenApply(RefreshOutcome::isRefreshed);
    }

    /**
     * The refresh for a request that was answered 401 after it was sent with {@code sentToken}.
     * Concurrent calls share one in-flight refresh, and each of them gets the outcome of that refresh,
     * its error included, whatever a later refresh does. When no refresh is in flight and the access
     * token held now is not the one the request carried, another refresh has already replaced it: the
     * outcome is refreshed and no new refresh starts.
     *
     * @param sentToken the access token the rejected request carried, or null
     * @return the outcome of the refresh the caller waited on
     */
    public CompletableFuture<RefreshOutcome> refreshAfterUnauthorized(String sentToken) {
        if (!canRefresh()) {
            return CompletableFuture.completedFuture(RefreshOutcome.NOT_REFRESHED);
        }

        CompletableFuture<RefreshOutcome> created = new CompletableFuture<>();
        CompletableFuture<RefreshOutcome> existing = inFlightRefresh.compareAndExchange(null, created);
        if (existing != null) {
            return existing;
        }

        // The tokens are read only once this refresh holds the slot: a read before could see a refresh
        // token that the refresh finishing in between has just rotated, which the server refuses
        String currentRefreshToken;
        String currentAccessToken;
        long startedIn;
        synchronized (tokenLock) {
            currentRefreshToken = refreshToken;
            currentAccessToken = accessToken;
            startedIn = generation.get();
        }
        if (currentRefreshToken == null || currentRefreshToken.isEmpty()) {
            inFlightRefresh.set(null);
            created.complete(RefreshOutcome.NOT_REFRESHED);
            return created;
        }
        // Another refresh finished after the request was sent: its token is the answer, and the refresh
        // token is not spent a second time
        if (currentAccessToken != null && !currentAccessToken.isEmpty() && !currentAccessToken.equals(sentToken)) {
            inFlightRefresh.set(null);
            created.complete(RefreshOutcome.REFRESHED);
            return created;
        }

        requestRefresh(currentRefreshToken, AuthService::authError)
                .whenComplete((response, error) -> {
                    boolean refreshed = false;
                    Throwable failed = null;
                    synchronized (tokenLock) {
                        if (generation.get() != startedIn) {
                            this.lastRefreshError = null;
                        } else if (error == null && response != null) {
                            String issued = response.getAccessToken();
                            if (issued != null && !issued.isEmpty()) {
                                this.accessToken = issued;
                                this.tokenExpiresAt = expiresAt(response);
                            }
                            String rotated = response.getRefreshToken();
                            if (rotated != null && !rotated.isEmpty()) {
                                this.refreshToken = rotated;
                            }
                            this.lastRefreshError = null;
                            refreshed = true;
                        } else {
                            this.lastRefreshError = refreshFailure(error != null ? error
                                    : new CapsaraException("Failed to parse response"));
                            failed = this.lastRefreshError;
                        }
                    }
                    if (failed != null) {
                        logger.log("Token refresh failed: " + failed.getMessage());
                    }
                    inFlightRefresh.set(null);
                    created.complete(refreshed ? RefreshOutcome.REFRESHED
                            : failed != null ? RefreshOutcome.failed(failed) : RefreshOutcome.NOT_REFRESHED);
                });

        return created;
    }

    /** The outcome of one token refresh: whether it got a new access token, and why not when it failed. */
    public static final class RefreshOutcome {
        static final RefreshOutcome REFRESHED = new RefreshOutcome(true, null);
        static final RefreshOutcome NOT_REFRESHED = new RefreshOutcome(false, null);

        private final boolean refreshed;
        private final Throwable error;

        private RefreshOutcome(boolean refreshed, Throwable error) {
            this.refreshed = refreshed;
            this.error = error;
        }

        static RefreshOutcome failed(Throwable error) {
            return new RefreshOutcome(false, error);
        }

        /**
         * Whether a new access token is held.
         *
         * @return true when the refresh got a new access token, or another refresh already had
         */
        public boolean isRefreshed() {
            return refreshed;
        }

        /**
         * The error this refresh failed with.
         *
         * @return the error, or null
         */
        public Throwable getError() {
            return error;
        }
    }

    private static Throwable refreshFailure(Throwable error) {
        Throwable cause = HttpRetry.unwrap(error);
        if (cause instanceof CapsaraAuthException || cause instanceof CancellationException) {
            return cause;
        }
        return cause instanceof CapsaraException
                ? new CapsaraAuthException(cause.getMessage(), cause)
                : CapsaraAuthException.networkError(cause);
    }

    /**
     * Get the error from the most recent failed refresh, cleared on success.
     *
     * @return last refresh error, or null
     */
    public Throwable getLastRefreshError() {
        return lastRefreshError;
    }

    /**
     * Whether a refresh token is available.
     *
     * @return true if {@link #refreshAsync()} can be attempted
     */
    public boolean canRefresh() {
        String token = refreshToken;
        return token != null && !token.isEmpty();
    }

    private static CapsaraException loginError(HttpResponse<String> raw) {
        ApiError error = ApiErrorParser.parse(raw.statusCode(), raw.body(), raw.headers());
        if (error.getStatusCode() == 400 && "VALIDATION_ERROR".equals(error.getCode())) {
            return SdkAccess.errors().fromApiError(error);
        }
        return SdkAccess.errors().authFromApiError(error);
    }

    /**
     * Clear local tokens, then revoke the session server-side, refreshing once first if the access token is
     * missing or expired, or once after the server rejects it.
     *
     * @return true once the server confirms; fails with {@link CapsaraAuthException} carrying the server's error,
     *         the refresh error, or NETWORK_ERROR otherwise
     */
    public CompletableFuture<Boolean> logoutAsync() {
        String currentAccessToken;
        String currentRefreshToken;
        Long expiresAt;
        synchronized (tokenLock) {
            currentAccessToken = accessToken;
            currentRefreshToken = refreshToken;
            expiresAt = tokenExpiresAt;
            clearTokens();
        }

        boolean hasAccess = currentAccessToken != null && !currentAccessToken.isEmpty();
        boolean hasRefresh = currentRefreshToken != null && !currentRefreshToken.isEmpty();
        if (!hasAccess && !hasRefresh) {
            return CompletableFuture.completedFuture(true);
        }

        boolean accessExpired = expiresAt != null && System.currentTimeMillis() >= expiresAt - EXPIRY_BUFFER_MS;
        CompletableFuture<Boolean> outcome;
        if (hasRefresh && (!hasAccess || accessExpired)) {
            outcome = refreshThenLogout(currentRefreshToken);
        } else {
            outcome = postLogout(currentAccessToken, hasRefresh ? currentRefreshToken : null)
                    .thenCompose(raw -> {
                        if (isSuccess(raw)) {
                            return CompletableFuture.completedFuture(true);
                        }
                        if (raw.statusCode() == 401 && hasRefresh) {
                            return refreshThenLogout(currentRefreshToken);
                        }
                        return CompletableFuture.failedFuture(authError(raw));
                    });
        }

        return outcome.handle((result, error) -> {
            if (error == null) {
                return CompletableFuture.completedFuture(result);
            }
            Throwable cause = HttpRetry.unwrap(error);
            if (cause instanceof CapsaraAuthException || cause instanceof CancellationException) {
                return CompletableFuture.<Boolean>failedFuture(cause);
            }
            return CompletableFuture.<Boolean>failedFuture(cause instanceof CapsaraException
                    ? new CapsaraAuthException(cause.getMessage(), cause)
                    : CapsaraAuthException.networkError(cause));
        }).thenCompose(next -> next);
    }

    private CompletableFuture<Boolean> refreshThenLogout(String currentRefreshToken) {
        return requestRefresh(currentRefreshToken, AuthService::authError).thenCompose(response -> {
            String rotated = response.getRefreshToken();
            String newRefreshToken = rotated != null && !rotated.isEmpty() ? rotated : currentRefreshToken;
            return postLogout(response.getAccessToken(), newRefreshToken).thenApply(raw -> {
                if (!isSuccess(raw)) {
                    throw authError(raw);
                }
                return true;
            });
        });
    }

    private CompletableFuture<HttpResponse<String>> postLogout(String bearer, String revokedRefreshToken) {
        HttpRequest request = HttpClientFactory.buildPostRequest(
                baseUrl + "/api/auth/logout",
                revokedRefreshToken != null
                        ? Collections.singletonMap("refreshToken", revokedRefreshToken)
                        : Collections.emptyMap(),
                () -> bearer,
                userAgent,
                timeout.getApiTimeout()
        );
        return send(request);
    }

    private static boolean isSuccess(HttpResponse<String> raw) {
        return raw.statusCode() >= 200 && raw.statusCode() < 300;
    }

    private static CapsaraException authError(HttpResponse<String> raw) {
        return SdkAccess.errors().authFromApiError(ApiErrorParser.parse(raw.statusCode(), raw.body(), raw.headers()));
    }

    public String getToken() {
        return accessToken;
    }

    /**
     * Set the access token, superseding any refresh in flight.
     *
     * @param token access token
     */
    public void setToken(String token) {
        synchronized (tokenLock) {
            generation.incrementAndGet();
            this.accessToken = token;
            this.tokenExpiresAt = validateAndExtractExpiry(token);
        }
    }

    /**
     * Set both tokens, superseding any refresh in flight.
     *
     * @param newAccessToken  access token
     * @param newRefreshToken refresh token
     */
    public void setTokens(String newAccessToken, String newRefreshToken) {
        synchronized (tokenLock) {
            generation.incrementAndGet();
            this.accessToken = newAccessToken;
            this.refreshToken = newRefreshToken;
            this.tokenExpiresAt = validateAndExtractExpiry(newAccessToken);
        }
    }

    public boolean isAuthenticated() {
        return accessToken != null && !accessToken.isEmpty();
    }

    /** Clear both tokens; a refresh in flight will not restore them. */
    public void clearTokens() {
        synchronized (tokenLock) {
            generation.incrementAndGet();
            this.accessToken = null;
            this.refreshToken = null;
            this.tokenExpiresAt = null;
        }
    }
}
