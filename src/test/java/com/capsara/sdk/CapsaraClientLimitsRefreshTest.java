package com.capsara.sdk;

import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.services.UploadService;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.SystemLimits;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;

/** The send reads the limits again past the client's cache, and what it reads becomes the cached limits. */
class CapsaraClientLimitsRefreshTest {

    private static final String LOGIN_OK = "{\"party\":{\"id\":\"party_limits\",\"email\":\"a@b.c\","
            + "\"name\":\"Me\",\"kind\":\"user\"},\"accessToken\":\"access-1\",\"refreshToken\":\"refresh-1\","
            + "\"expiresIn\":900}";

    @Test
    @SuppressWarnings("unchecked")
    void limitsReadAgainComeFromTheServerPastTheCacheAndReplaceTheCachedLimits() throws Exception {
        try (StubServer server = new StubServer()) {
            server.on("/api/auth/login", StubServer.json(200, LOGIN_OK));
            server.on("/api/limits", StubServer.json(200, "{\"maxFilesPerRequest\":500}"),
                    StubServer.json(200, "{\"maxFilesPerRequest\":150}"));
            CapsaraClientOptions options = new CapsaraClientOptions();
            options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
            try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
                client.loginAsync(new AuthCredentials("party_limits", "pw")).join();
                assertThat(client.getLimitsAsync().join().getMaxFilesPerRequest()).isEqualTo(500);

                Field uploadField = CapsaraClient.class.getDeclaredField("uploadService");
                uploadField.setAccessible(true);
                Field refresherField = UploadService.class.getDeclaredField("limitsRefresher");
                refresherField.setAccessible(true);
                Supplier<SystemLimits> refresher =
                        (Supplier<SystemLimits>) refresherField.get(uploadField.get(client));

                assertThat(refresher.get().getMaxFilesPerRequest()).isEqualTo(150);
                assertThat(client.getLimitsAsync().join().getMaxFilesPerRequest()).isEqualTo(150);
                assertThat(server.requestsTo("/api/limits")).hasSize(2);
            }
        }
    }
}
