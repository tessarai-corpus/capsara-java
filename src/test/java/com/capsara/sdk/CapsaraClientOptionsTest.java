package com.capsara.sdk;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.internal.crypto.Suite;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Client options carry only settings the client acts on; login stays an explicit call. */
class CapsaraClientOptionsTest {

    @Test
    void options_haveNoCredentialsSetting() {
        assertThat(Arrays.stream(CapsaraClientOptions.class.getMethods()).map(Method::getName))
                .doesNotContain("getCredentials", "setCredentials");
    }

    @Test
    void accessTokenOption_authenticatesTheClientImmediately() {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new com.capsara.sdk.RetryConfig(0, java.time.Duration.ofMillis(1),
                java.time.Duration.ofMillis(1)));

        try (CapsaraClient client = new CapsaraClient("http://127.0.0.1:1", options)) {
            assertThat(client.isAuthenticated()).isTrue();
        }
    }

    @Test
    void noAccessToken_leavesTheClientUnauthenticated() {
        try (CapsaraClient client = new CapsaraClient("http://127.0.0.1:1", new CapsaraClientOptions())) {
            assertThat(client.isAuthenticated()).isFalse();
        }
    }

    @Test
    void maxDecompressedSize_defaultsToNullAndKeepsWhatIsSet() {
        CapsaraClientOptions options = new CapsaraClientOptions();
        assertThat(options.getMaxDecompressedSize()).isNull();

        options.setMaxDecompressedSize(1024L);

        assertThat(options.getMaxDecompressedSize()).isEqualTo(1024L);
    }

    @Test
    void previousPrivateKeys_withValidBundles_areAcceptedAtConstruction() {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setPreviousPrivateKeys(List.of(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle(),
                SharedKeyFixture.getTertiaryKeyBundle().getPrivateKeyBundle()));

        try (CapsaraClient client = new CapsaraClient("http://127.0.0.1:1", options)) {
            assertThat(client.isAuthenticated()).isFalse();
        }
    }

    @Test
    void previousPrivateKeys_withARsaPemOrAnEmptyString_areRefusedAtConstructionWithTheFixedMessage() {
        String rsaPem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----";
        for (String unusable : new String[]{"", rsaPem}) {
            CapsaraClientOptions options = new CapsaraClientOptions();
            options.setPreviousPrivateKeys(List.of(unusable));

            Throwable thrown = catchThrowable(() -> new CapsaraClient("http://127.0.0.1:1", options));

            assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
            CapsaraException ex = (CapsaraException) thrown;
            assertThat(ex.getCode()).isEqualTo("INVALID_PRIVATE_KEY");
            assertThat(ex.getStatusCode()).isZero();
            assertThat(ex.getMessage()).isEqualTo(Suite.messageFor("INVALID_PRIVATE_KEY"));
        }
    }

    @Test
    void baseUrl_isTheUrlGivenWithoutTrailingSlashes() {
        String[][] givenAndKept = {
            {"https://api.example.com/", "https://api.example.com"},
            {"https://api.example.com//", "https://api.example.com"},
            {"http://localhost:3000", "http://localhost:3000"},
            {"https://api.example.com/v1/", "https://api.example.com/v1"},
            {"HTTPS://api.example.com", "HTTPS://api.example.com"},
        };
        for (String[] pair : givenAndKept) {
            try (CapsaraClient client = new CapsaraClient(pair[0], new CapsaraClientOptions())) {
                assertThat(client.getBaseUrl()).as(pair[0]).isEqualTo(pair[1]);
            }
        }
    }

    @Test
    void baseUrl_thatIsEmptyOrNotAnAbsoluteHttpUrl_isRefusedAtConstruction() {
        for (String baseUrl : new String[] {"", "/", "not a url", "ftp://files.example.com", "https://",
            "api.example.com", "//api.example.com", "file:///tmp/api"}) {
            Throwable thrown = catchThrowable(() -> new CapsaraClient(baseUrl, new CapsaraClientOptions()));

            assertThat(thrown).as(String.valueOf(baseUrl)).isExactlyInstanceOf(CapsaraException.class);
            CapsaraException ex = (CapsaraException) thrown;
            assertThat(ex.getCode()).isEqualTo("VALIDATION_ERROR");
            assertThat(ex.getStatusCode()).isZero();
            assertThat(ex.getMessage()).isEqualTo("baseUrl must be an absolute http or https URL.");
        }
    }

    @Test
    void retryLogging_isSetOnTheRetryConfigOnly() {
        assertThat(Arrays.stream(CapsaraClientOptions.class.getMethods()).map(Method::getName))
                .doesNotContain("isEnableLogging", "setEnableLogging");
        assertThat(Arrays.stream(RetryConfig.class.getMethods()).map(Method::getName))
                .contains("isEnableLogging", "setEnableLogging", "getLogger", "setLogger")
                .doesNotContain("getBackoffMultiplier", "setBackoffMultiplier", "getInitialDelay", "setInitialDelay");
        assertThat(Arrays.stream(HttpTimeoutConfig.class.getMethods()).map(Method::getName))
                .contains("getApiTimeout", "setApiTimeout")
                .doesNotContain("getRequestTimeout", "setRequestTimeout");
    }
}
