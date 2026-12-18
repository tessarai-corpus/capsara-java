package com.capsara.sdkoutside;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Code outside the SDK's packages, as an application is: it cannot have the SDK's result setters, which
 * hold the master key of a decrypted capsa, and the client still does its work for it. The package name
 * starts like the SDK's on purpose: only the SDK's own packages count.
 */
class SdkAccessOutsideCallerTest {

    private static final String CREATOR = "party_creator_outside";
    private static final String RECIPIENT = "party_recipient_outside";
    private static final byte[] CONTENT = "read by an application".getBytes(StandardCharsets.UTF_8);

    private static void assertRefused(Throwable thrown) {
        assertThat(thrown).isExactlyInstanceOf(IllegalStateException.class)
                .hasMessage("This call is for the Capsara SDK's own use.");
    }

    @Test
    void aCallerOutsideTheSdk_isRefusedTheResultSetters() {
        assertRefused(catchThrowable(SdkAccess::results));
        assertRefused(catchThrowable(() -> SdkAccess.results()));
    }

    @Test
    void aCallerOutsideTheSdk_isRefusedFromALambdaAndFromAnotherThread() throws Exception {
        Callable<Object> call = () -> SdkAccess.results();

        assertRefused(catchThrowable(call::call));
        assertRefused(CompletableFuture.supplyAsync(() -> catchThrowable(() -> SdkAccess.results())).get());
    }

    @Test
    void aCallerOutsideTheSdk_isRefusedThroughReflectionToo() throws Exception {
        Method results = SdkAccess.class.getMethod("results");

        Throwable thrown = catchThrowable(() -> results.invoke(null));

        assertThat(thrown).isInstanceOf(InvocationTargetException.class);
        assertRefused(thrown.getCause());
    }

    @Test
    void aCallerOutsideTheSdk_cannotRegisterItsOwnImplementations() {
        // Whether or not the SDK has registered its own yet, an outside caller is refused as an outside caller
        assertRefused(catchThrowable(() -> SdkAccess.register((SdkAccess.Results) null)));
        assertRefused(catchThrowable(() -> SdkAccess.register((SdkAccess.Builders) null)));
        assertRefused(catchThrowable(() -> SdkAccess.register((SdkAccess.Errors) null)));
        assertRefused(catchThrowable(() -> SdkAccess.register(new SdkAccess.Errors() {
            @Override
            public com.capsara.sdk.exceptions.CapsaraException fromApiError(
                    com.capsara.sdk.internal.http.ApiError error) {
                return null;
            }

            @Override
            public com.capsara.sdk.exceptions.CapsaraAuthException authFromApiError(
                    com.capsara.sdk.internal.http.ApiError error) {
                return null;
            }

            @Override
            public com.capsara.sdk.exceptions.CapsaraCapsaException capsaFromApiError(
                    com.capsara.sdk.internal.http.ApiError error) {
                return null;
            }

            @Override
            public com.capsara.sdk.exceptions.CapsaraAuditException auditFromApiError(
                    com.capsara.sdk.internal.http.ApiError error) {
                return null;
            }

            @Override
            public com.capsara.sdk.exceptions.CapsaraAccountException accountFromApiError(
                    com.capsara.sdk.internal.http.ApiError error) {
                return null;
            }

            @Override
            public com.capsara.sdk.exceptions.CapsaraException fromSuite(
                    com.capsara.sdk.internal.crypto.SuiteException error, String partyId) {
                return null;
            }

            @Override
            public com.capsara.sdk.exceptions.CapsaraCapsaException capsaFromSuite(
                    com.capsara.sdk.internal.crypto.SuiteException error, String capsaId, String fileId) {
                return null;
            }
        })));
        // The SDK's own are still the ones in use
        assertThat(SdkAccess.errors()).isNotNull();
        assertRefused(catchThrowable(() -> SdkAccess.results()));
    }

    @Test
    void theClient_stillOpensACapsaAndDownloadsItsFileForACallerOutsideTheSdk() throws Exception {
        GeneratedKeyBundle creator = SharedKeyFixture.getPrimaryKeyBundle();
        BuiltCapsa built;
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creator.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(7));
            builder.addRecipient(RECIPIENT).withSubject("For an application").addFile(CONTENT, "a.txt");
            built = BuilderVectorHooks.build(builder, new PartyKey[] {
                TestHelpers.createMockPartyKey(CREATOR, creator),
                TestHelpers.createMockPartyKey(RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle())});
        }
        String capsaId = built.getCapsa().getPackageId();
        String fileId = built.getFiles()[0].getMetadata().getFileId();
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));

        try (StubServer server = new StubServer()) {
            server.on("/api/capsas/" + capsaId, StubServer.jsonBytes(200,
                    TestHelpers.responseBody(built, CREATOR, creator, RECIPIENT)));
            server.on("/api/capsas/" + capsaId + "/files/" + fileId + "/download", StubServer.json(200,
                    "{\"downloadUrl\":\"" + server.baseUrl() + "/blob\",\"expiresAt\":\"2030-01-01T00:00:00Z\"}"));
            server.on("/blob", StubServer.bytes(200, built.getFiles()[0].getData()));
            try (CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
                client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());

                // Opening decrypts and caches the master key; both downloads then read it from the cache
                DecryptedCapsa capsa = client.getCapsaAsync(capsaId).join();
                DecryptedFileResult file = client.downloadFileAsync(capsaId, fileId).join();
                ByteArrayOutputStream written = new ByteArrayOutputStream();
                client.downloadFileToAsync(capsaId, fileId, written).join();

                assertThat(capsa.getSubject()).isEqualTo("For an application");
                assertThat(file.getData()).isEqualTo(CONTENT);
                assertThat(written.toByteArray()).isEqualTo(CONTENT);
                assertThat(server.requestsTo("/api/capsas/" + capsaId)).hasSize(1);
                capsa.close();
            }
        }
    }
}
