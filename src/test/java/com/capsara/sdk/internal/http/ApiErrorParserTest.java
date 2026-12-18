package com.capsara.sdk.internal.http;

import org.junit.jupiter.api.Test;

import java.net.http.HttpHeaders;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ApiErrorParserTest {

    private static HttpHeaders headers(String name, String value) {
        return HttpHeaders.of(Map.of(name, List.of(value)), (a, b) -> true);
    }

    @Test
    void standardBody_passesCodeMessageAndDetailsThroughVerbatim() {
        ApiError error = ApiErrorParser.parse(409,
                "{\"error\":{\"code\":\"KEYCHAIN_KEY_OUTDATED\",\"message\":\"Rebuild and retry\","
                        + "\"details\":{\"party\":\"party_x\"}},\"requestId\":\"req_1\"}");

        assertThat(error.getStatusCode()).isEqualTo(409);
        assertThat(error.getCode()).isEqualTo("KEYCHAIN_KEY_OUTDATED");
        assertThat(error.getMessage()).isEqualTo("Rebuild and retry");
        assertThat(error.getDetails()).isEqualTo(Map.of("party", "party_x"));
        assertThat(error.getRetryAfter()).isNull();
    }

    @Test
    void arrayDetails_areKeptAsAList() {
        ApiError error = ApiErrorParser.parse(400,
                "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"Invalid\","
                        + "\"details\":[{\"path\":\"limit\",\"message\":\"Too big\"}]}}");

        assertThat(error.getDetails()).isEqualTo(List.of(Map.of("path", "limit", "message", "Too big")));
    }

    @Test
    void stringDetails_areKeptAsAString() {
        ApiError error = ApiErrorParser.parse(400,
                "{\"error\":{\"code\":\"FIELD_PARSE_ERROR\",\"message\":\"Bad field\",\"details\":\"capsa_0\"}}");

        assertThat(error.getDetails()).isEqualTo("capsa_0");
    }

    @Test
    void expiredCapsa410_keepsStatusAndExpiryDetails() {
        ApiError error = ApiErrorParser.parse(410,
                "{\"error\":{\"code\":\"ENVELOPE_EXPIRED\",\"message\":\"Capsa has expired\","
                        + "\"details\":{\"status\":\"expired\",\"expiredAt\":\"2026-11-01T00:00:00Z\"}}}");

        assertThat(error.getCode()).isEqualTo("ENVELOPE_EXPIRED");
        assertThat(error.getDetails())
                .isEqualTo(Map.of("status", "expired", "expiredAt", "2026-11-01T00:00:00Z"));
    }

    @Test
    void theHeaderWait_isExposedAheadOfTheBodys() {
        ApiError error = ApiErrorParser.parse(429,
                "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Slow down\",\"retryAfter\":30}}",
                headers("Retry-After", "99"));

        assertThat(error.getRetryAfter()).isEqualTo(99.0);
        assertThat(error.getDetails()).isEqualTo(Map.of("retryAfter", 99L));
    }

    @Test
    void bodyRetryAfter_isExposedInSeconds_whenThereIsNoHeader() {
        ApiError error = ApiErrorParser.parse(429,
                "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Slow down\",\"retryAfter\":30}}", null);

        assertThat(error.getRetryAfter()).isEqualTo(30.0);
    }

    @Test
    void retryAfterHeaderInSeconds_isUsedWhenBodyHasNone() {
        ApiError error = ApiErrorParser.parse(503,
                "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"Try later\"}}",
                headers("Retry-After", "2"));

        assertThat(error.getCode()).isEqualTo("SERVICE_UNAVAILABLE");
        assertThat(error.getRetryAfter()).isEqualTo(2.0);
    }

    @Test
    void fractionalBodyRetryAfter_isExposedRoundedUp() {
        ApiError error = ApiErrorParser.parse(429,
                "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":1.5}}", null);

        assertThat(error.getRetryAfter()).isEqualTo(2.0);
    }

    @Test
    void aBodyRetryAfterThatIsText_isNoWait() {
        ApiError error = ApiErrorParser.parse(429,
                "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":\"7\"}}", null);

        assertThat(error.getRetryAfter()).isNull();
        assertThat(error.getRetryDelay()).isNull();
    }

    @Test
    void retryAfterHeaderAsHttpDate_delays() {
        ZonedDateTime now = ZonedDateTime.parse("2030-01-01T00:00:00Z");
        String date = now.plusSeconds(120).format(DateTimeFormatter.RFC_1123_DATE_TIME);

        assertThat(ApiErrorParser.parseRetryAfterHeaderDelay(headers("Retry-After", date),
                Clock.fixed(now.toInstant(), ZoneOffset.UTC))).isEqualTo(Duration.ofSeconds(120));
    }

    @Test
    void fractionalRetryAfterHeader_isExposedRoundedUp() {
        ApiError error = ApiErrorParser.parse(503, null, headers("Retry-After", "1.5"));

        assertThat(error.getRetryAfter()).isEqualTo(2.0);
        assertThat(error.getDetails()).isEqualTo(Map.of("retryAfter", 2L));
    }

    @Test
    void fractionalBodyRetryAfter_isKeptExactlyForTheRetryDelay() {
        ApiError error = ApiErrorParser.parse(503,
                "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":1.25}}", null);

        assertThat(error.getRetryDelay()).isEqualTo(Duration.ofMillis(1250));
    }

    @Test
    void theRetryAfterHeader_isTheWaitAheadOfTheBody() {
        ApiError error = ApiErrorParser.parse(503,
                "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":1.25}}", headers("Retry-After", "9"));

        assertThat(error.getRetryDelay()).isEqualTo(Duration.ofSeconds(9));
    }

    @Test
    void anAnswerThatAsksForAWait_saysHowLongInItsDetails_roundedUp() {
        ApiError header = ApiErrorParser.parse(429, "{\"error\":{\"code\":\"RATE_LIMIT_EXCEEDED\","
                + "\"message\":\"Slow\",\"details\":{\"limit\":100}}}", headers("Retry-After", "60.2"));
        ApiError body = ApiErrorParser.parse(503, "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"x\","
                + "\"retryAfter\":2}}", null);
        ApiError none = ApiErrorParser.parse(503, "{\"error\":{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"x\"}}",
                null);
        ApiError notRetryable = ApiErrorParser.parse(400, "{\"error\":{\"code\":\"X\",\"message\":\"x\"}}",
                headers("Retry-After", "5"));

        assertThat(header.getDetails()).isEqualTo(Map.of("limit", 100, "retryAfter", 61L));
        assertThat(header.getCode()).isEqualTo("RATE_LIMIT_EXCEEDED");
        assertThat(body.getDetails()).isEqualTo(Map.of("retryAfter", 2L));
        assertThat(none.getDetails()).isNull();
        assertThat(notRetryable.getDetails()).isNull();
    }

    @Test
    void negativeOrNonNumericBodyRetryAfter_fallsBackToTheHeader() {
        ApiError negative = ApiErrorParser.parse(503,
                "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":-3}}", headers("Retry-After", "2"));
        ApiError text = ApiErrorParser.parse(503,
                "{\"error\":{\"code\":\"X\",\"message\":\"x\",\"retryAfter\":\"5\"}}", headers("Retry-After", "2"));

        assertThat(negative.getRetryAfter()).isEqualTo(2.0);
        assertThat(negative.getRetryDelay()).isEqualTo(Duration.ofSeconds(2));
        assertThat(text.getRetryDelay()).isEqualTo(Duration.ofSeconds(2));
    }

    @Test
    void fractionalRetryAfterHeader_isUsedExactlyForTheRetryDelay() {
        assertThat(ApiErrorParser.parse(503, null, headers("Retry-After", "1.5")).getRetryDelay())
                .isEqualTo(Duration.ofMillis(1500));
    }

    @Test
    void pastRetryAfterDate_isAZeroRetryDelay() {
        ZonedDateTime now = ZonedDateTime.parse("2030-01-01T00:00:00Z");
        String date = now.minusSeconds(60).format(DateTimeFormatter.RFC_1123_DATE_TIME);

        assertThat(ApiErrorParser.parseRetryAfterHeaderDelay(headers("Retry-After", date),
                Clock.fixed(now.toInstant(), ZoneOffset.UTC))).isEqualTo(Duration.ZERO);
    }

    @Test
    void unreadableRetryAfterHeader_hasNoRetryDelay_andANegativeOneIsNoWait() {
        assertThat(ApiErrorParser.parse(429, null, headers("Retry-After", "-1")).getRetryDelay())
                .isEqualTo(Duration.ZERO);
        assertThat(ApiErrorParser.parse(429, null, headers("Retry-After", "soon")).getRetryDelay()).isNull();
    }

    @Test
    void negativeRetryAfterHeader_isNoWait() {
        assertThat(ApiErrorParser.parse(503, null, headers("Retry-After", "-1")).getRetryAfter()).isEqualTo(0.0);
    }

    @Test
    void unreadableRetryAfterHeader_isIgnored() {
        ApiError error = ApiErrorParser.parse(429, null, headers("Retry-After", "soon"));

        assertThat(error.getRetryAfter()).isNull();
    }

    @Test
    void nonJsonBody_fallsBackToStatusCodeAndReasonPhrase() {
        ApiError error = ApiErrorParser.parse(502, "<html>Bad Gateway</html>");

        assertThat(error.getCode()).isEqualTo("HTTP_502");
        assertThat(error.getMessage()).isEqualTo("Bad Gateway");
        assertThat(error.getDetails()).isNull();
        assertThat(error.getResponseBody()).isEqualTo("<html>Bad Gateway</html>");
    }

    @Test
    void jsonThatIsNotAnErrorObject_fallsBack() {
        assertThat(ApiErrorParser.parse(500, "[1,2,3]").getCode()).isEqualTo("HTTP_500");
        assertThat(ApiErrorParser.parse(500, "\"text\"").getCode()).isEqualTo("HTTP_500");
        assertThat(ApiErrorParser.parse(401, "{\"error\":\"Unauthorized\"}").getCode()).isEqualTo("HTTP_401");
        assertThat(ApiErrorParser.parse(404, "{}").getMessage()).isEqualTo("Not Found");
    }

    @Test
    void emptyOrNonTextCode_fallsBack() {
        ApiError error = ApiErrorParser.parse(418, "{\"error\":{\"code\":\"\",\"message\":7}}");

        assertThat(error.getCode()).isEqualTo("HTTP_418");
        assertThat(error.getMessage()).isEqualTo("HTTP 418");
    }

    // SDK upgrade required

    @Test
    void status426WithoutABody_isSdkUpgradeRequiredWithTheDefaultMessage() {
        for (String body : new String[]{null, "", "not json", "{}", "[]"}) {
            ApiError error = ApiErrorParser.parse(426, body);

            assertThat(error.getStatusCode()).as(String.valueOf(body)).isEqualTo(426);
            assertThat(error.getCode()).as(String.valueOf(body)).isEqualTo("SDK_UPGRADE_REQUIRED");
            assertThat(error.getMessage()).as(String.valueOf(body))
                    .isEqualTo(ApiErrorParser.SDK_UPGRADE_REQUIRED_MESSAGE);
            assertThat(error.getDetails()).as(String.valueOf(body)).isNull();
        }
    }

    @Test
    void status426WithABody_takesTheMessageAndDetailsFromIt_butAlwaysTheUpgradeCode() {
        ApiError error = ApiErrorParser.parse(426,
                "{\"error\":{\"code\":\"SOMETHING_ELSE\",\"message\":\"Use 3.x\","
                        + "\"details\":{\"minimumVersion\":\"3.0.0\"}}}");

        assertThat(error.getCode()).isEqualTo("SDK_UPGRADE_REQUIRED");
        assertThat(error.getMessage()).isEqualTo("Use 3.x");
        assertThat(error.getDetails()).isEqualTo(Map.of("minimumVersion", "3.0.0"));
    }

    @Test
    void upgradeCodeInTheBody_isSdkUpgradeRequiredWhateverTheStatus() {
        for (int status : new int[]{400, 401, 403, 429, 500, 503}) {
            ApiError error = ApiErrorParser.parse(status,
                    "{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\",\"message\":\"Upgrade the SDK\","
                            + "\"details\":{\"minimumVersion\":\"3.0.0\"}}}");

            assertThat(error.getStatusCode()).as("status " + status).isEqualTo(status);
            assertThat(error.getCode()).as("status " + status).isEqualTo("SDK_UPGRADE_REQUIRED");
            assertThat(error.getMessage()).as("status " + status).isEqualTo("Upgrade the SDK");
            assertThat(error.getDetails()).as("status " + status).isEqualTo(Map.of("minimumVersion", "3.0.0"));
        }
    }

    @Test
    void upgradeCodeInTheBodyWithoutAMessage_usesTheDefaultMessage() {
        ApiError error = ApiErrorParser.parse(503, "{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\"}}");

        assertThat(error.getCode()).isEqualTo("SDK_UPGRADE_REQUIRED");
        assertThat(error.getMessage()).isEqualTo(ApiErrorParser.SDK_UPGRADE_REQUIRED_MESSAGE);
    }

    @Test
    void otherCodes_keepTheirOwnCodeAtTheStatusesTheUpgradeCodeCanArriveWith() {
        assertThat(ApiErrorParser.parse(401, "{\"error\":{\"code\":\"TOKEN_EXPIRED\",\"message\":\"m\"}}")
                .getCode()).isEqualTo("TOKEN_EXPIRED");
        assertThat(ApiErrorParser.parse(503, "{\"error\":{\"code\":\"sdk_upgrade_required\"}}").getCode())
                .isEqualTo("sdk_upgrade_required");
    }

    @Test
    void isSdkUpgradeRequired_readsStatusAndBodyAsTextOrBytes() {
        String upgrade = "{\"error\":{\"code\":\"SDK_UPGRADE_REQUIRED\"}}";
        byte[] upgradeBytes = upgrade.getBytes(java.nio.charset.StandardCharsets.UTF_8);

        assertThat(ApiErrorParser.isSdkUpgradeRequired(426, null)).isTrue();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(426, "")).isTrue();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(426, new byte[0])).isTrue();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(401, upgrade)).isTrue();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(503, upgradeBytes)).isTrue();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(429, upgrade)).isTrue();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(401,
                "{\"error\":{\"code\":\"TOKEN_EXPIRED\"}}")).isFalse();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(503, "not json")).isFalse();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(503, new byte[]{(byte) 0xff, 1})).isFalse();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(500, null)).isFalse();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(500, 42)).isFalse();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(401,
                "{\"error\":\"SDK_UPGRADE_REQUIRED\"}")).isFalse();
        assertThat(ApiErrorParser.isSdkUpgradeRequired(401,
                "{\"code\":\"SDK_UPGRADE_REQUIRED\"}")).isFalse();
    }

    @Test
    void reasonPhrases_coverCommonStatuses() {
        assertThat(ApiErrorParser.reasonPhrase(400)).isEqualTo("Bad Request");
        assertThat(ApiErrorParser.reasonPhrase(403)).isEqualTo("Forbidden");
        assertThat(ApiErrorParser.reasonPhrase(405)).isEqualTo("Method Not Allowed");
        assertThat(ApiErrorParser.reasonPhrase(408)).isEqualTo("Request Timeout");
        assertThat(ApiErrorParser.reasonPhrase(409)).isEqualTo("Conflict");
        assertThat(ApiErrorParser.reasonPhrase(410)).isEqualTo("Gone");
        assertThat(ApiErrorParser.reasonPhrase(413)).isEqualTo("Payload Too Large");
        assertThat(ApiErrorParser.reasonPhrase(415)).isEqualTo("Unsupported Media Type");
        assertThat(ApiErrorParser.reasonPhrase(422)).isEqualTo("Unprocessable Entity");
        assertThat(ApiErrorParser.reasonPhrase(429)).isEqualTo("Too Many Requests");
        assertThat(ApiErrorParser.reasonPhrase(501)).isEqualTo("Not Implemented");
        assertThat(ApiErrorParser.reasonPhrase(503)).isEqualTo("Service Unavailable");
        assertThat(ApiErrorParser.reasonPhrase(504)).isEqualTo("Gateway Timeout");
    }
}
