package com.capsara.sdk;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.models.DecryptedFileInfo;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.OnBehalfOf;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Downloads written to a stream, and whom the server recorded a delegate's download for on both forms of
 * the download.
 */
class CapsaraClientDownloadToTest {

    private static final String CREATOR = "party_creator_to";
    private static final String RECIPIENT = "party_recipient_to";
    private static final byte[] CONTENT = "written to a stream".getBytes(StandardCharsets.UTF_8);

    private StubServer server;
    private String capsaId;
    private String fileId;
    private String downloadPath;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        GeneratedKeyBundle creator = SharedKeyFixture.getPrimaryKeyBundle();
        BuiltCapsa built;
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creator.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(7));
            builder.addRecipient(RECIPIENT).addFile(CONTENT, "report.txt");
            built = BuilderVectorHooks.build(builder, new PartyKey[] {
                TestHelpers.createMockPartyKey(CREATOR, creator),
                TestHelpers.createMockPartyKey(RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle())});
        }
        capsaId = built.getCapsa().getPackageId();
        fileId = built.getFiles()[0].getMetadata().getFileId();
        downloadPath = "/api/capsas/" + capsaId + "/files/" + fileId + "/download";
        server.on("/api/capsas/" + capsaId, StubServer.jsonBytes(200,
                TestHelpers.responseBody(built, CREATOR, creator, RECIPIENT)));
        serveDownloadUrl(null);
        server.on("/blob", StubServer.bytes(200, built.getFiles()[0].getData()));
    }

    @AfterEach
    void stop() {
        server.close();
    }

    /** Serves the download URL, with an {@code onBehalfOf} member next to it when a JSON value is given. */
    private void serveDownloadUrl(String memberJson) {
        String member = memberJson == null ? "" : ",\"onBehalfOf\":" + memberJson;
        server.set(downloadPath, StubServer.json(200, "{\"downloadUrl\":\"" + server.baseUrl() + "/blob\","
                + "\"expiresAt\":\"2030-01-01T00:00:00Z\"" + member + "}"));
    }

    private CapsaraClient client() {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        CapsaraClient client = new CapsaraClient(server.baseUrl(), options);
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());
        return client;
    }

    private List<String> requestPaths() {
        List<String> paths = new ArrayList<>();
        for (StubServer.Recorded request : server.requests()) {
            // Closing the client logs it out; that is not a call under test
            if (!request.path.equals("/api/auth/logout")) {
                paths.add(request.method + " " + request.path);
            }
        }
        return paths;
    }

    private static CapsaraException validationError(Throwable thrown) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown.getCause();
        assertThat(error.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(error.getStatusCode()).isZero();
        return error;
    }

    /** A stream that records what it is given and whether it was flushed or closed. */
    private static final class RecordingStream extends OutputStream {
        private final ByteArrayOutputStream written = new ByteArrayOutputStream();
        private boolean flushed;
        private boolean closed;

        @Override
        public void write(int b) {
            written.write(b);
        }

        @Override
        public void write(byte[] bytes, int offset, int length) {
            written.write(bytes, offset, length);
        }

        @Override
        public void flush() {
            flushed = true;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    @Test
    void downloadFileTo_writesTheDecryptedFileAndReturnsEverythingButTheBytes() {
        RecordingStream destination = new RecordingStream();
        DecryptedFileInfo info;
        try (CapsaraClient client = client()) {
            info = client.downloadFileToAsync(capsaId, fileId, destination).join();
        }

        assertThat(destination.written.toByteArray()).isEqualTo(CONTENT);
        assertThat(info.getFilename()).isEqualTo("report.txt");
        assertThat(info.getSafeFilename()).isEqualTo(DecryptedFileResult.sanitizeFilename("report.txt"));
        assertThat(info.getSize()).isEqualTo(CONTENT.length);
        assertThat(info.getOnBehalfOf()).isNull();
    }

    @Test
    void downloadFileTo_flushesTheStreamAndLeavesItOpen() {
        RecordingStream destination = new RecordingStream();
        try (CapsaraClient client = client()) {
            client.downloadFileToAsync(capsaId, fileId, destination).join();
        }

        assertThat(destination.flushed).isTrue();
        assertThat(destination.closed).isFalse();
    }

    @Test
    void downloadFileTo_forADelegate_sendsTheValueAndReturnsWhomTheServerRecorded() {
        serveDownloadUrl("[\"party_a\",\"party_b\"]");
        RecordingStream destination = new RecordingStream();
        DecryptedFileInfo info;
        try (CapsaraClient client = client()) {
            info = client.downloadFileToAsync(capsaId, fileId, destination, OnBehalfOf.parties("party_a", "party_b"))
                    .join();
        }

        assertThat(info.getOnBehalfOf()).containsExactly("party_a", "party_b");
        assertThat(destination.written.toByteArray()).isEqualTo(CONTENT);
        assertThat(server.requestsTo(downloadPath).get(0).query)
                .isEqualTo("expires=60&onBehalfOf=party_a&onBehalfOf=party_b");
    }

    @Test
    void downloadFileTo_withoutADestination_isAValidationErrorAndMakesNoRequest() {
        try (CapsaraClient client = client()) {
            CapsaraException error = validationError(
                    catchThrowable(() -> client.downloadFileToAsync(capsaId, fileId, null).join()));

            assertThat(error.getMessage()).isEqualTo("Missing required argument: destination");
        }
        assertThat(requestPaths()).isEmpty();
    }

    @Test
    void downloadFileTo_checksTheIdsAndOnBehalfOfWhenTheDestinationIsGiven() {
        java.io.OutputStream sink = new java.io.ByteArrayOutputStream();
        try (CapsaraClient client = client()) {
            Throwable[] thrown = {
                catchThrowable(() -> client.downloadFileToAsync("capsa_short", fileId, sink).join()),
                catchThrowable(() -> client.downloadFileToAsync(capsaId, "file_abc", sink).join()),
            };

            for (Throwable one : thrown) {
                assertThat(validationError(one).getMessage()).doesNotStartWith("Missing required argument");
            }
            Throwable onBehalfOf = catchThrowable(
                    () -> client.downloadFileToAsync(capsaId, fileId, sink, OnBehalfOf.parties("a b")).join());
            assertThat(onBehalfOf).isInstanceOf(CompletionException.class);
            CapsaraException refusal = (CapsaraException) onBehalfOf.getCause();
            assertThat(refusal.getCode()).isEqualTo("INVALID_ON_BEHALF_OF");
            assertThat(refusal.getStatusCode()).isZero();
            assertThat(refusal.getDetails()).isEqualTo(java.util.Map.of("reason", "malformed"));
            assertThat(refusal.getMessage()).doesNotStartWith("Missing required argument");
        }
        assertThat(requestPaths()).isEmpty();
    }

    @Test
    void downloadFileTo_aStreamThatRefusesTheWrite_failsWithItsIoError() {
        IOException refusal = new IOException("disk full");
        OutputStream destination = new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw refusal;
            }
        };
        try (CapsaraClient client = client()) {
            Throwable thrown = catchThrowable(() -> client.downloadFileToAsync(capsaId, fileId, destination).join());

            assertThat(thrown).isInstanceOf(CompletionException.class);
            assertThat(thrown.getCause()).isInstanceOf(UncheckedIOException.class).hasCause(refusal);
        }
    }

    @Test
    void downloadFile_forADelegate_returnsWhomTheServerRecorded() {
        serveDownloadUrl("[\"party_a\"]");
        try (CapsaraClient client = client()) {
            DecryptedFileResult file = client.downloadFileAsync(capsaId, fileId, OnBehalfOf.parties("party_a"))
                    .join();

            assertThat(file.getOnBehalfOf()).containsExactly("party_a");
            assertThat(file.getData()).isEqualTo(CONTENT);
        }
    }

    @Test
    void downloadFile_anEmptyRecordedListIsAnEmptyList_andAnAbsentOneIsNull() {
        try (CapsaraClient client = client()) {
            assertThat(client.downloadFileAsync(capsaId, fileId).join().getOnBehalfOf()).isNull();

            serveDownloadUrl("[]");
            assertThat(client.downloadFileAsync(capsaId, fileId, OnBehalfOf.all()).join().getOnBehalfOf()).isEmpty();
        }
    }

    @Test
    void downloadFile_aRecordedMemberThatIsNotAListOfPartyIdsIsInvalidResponse() {
        try (CapsaraClient client = client()) {
            for (String member : new String[] {"\"party_a\"", "[1]", "[\"not a party\"]", "null", "{}"}) {
                serveDownloadUrl(member);

                Throwable thrown = catchThrowable(() -> client.downloadFileAsync(capsaId, fileId).join());

                assertThat(thrown).isInstanceOf(CompletionException.class);
                assertThat(thrown.getCause()).isInstanceOf(CapsaraException.class);
                assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("INVALID_RESPONSE");
            }
        }
    }
}
