package com.capsara.sdk;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.CompletionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Downloads through the client: the signed size and hash are checked before anything is decrypted. */
class CapsaraClientDownloadTest {

    private static final String CREATOR = "party_creator_download";
    private static final String RECIPIENT = "party_recipient_download";

    private final byte[] large = "capsara ".repeat(512).getBytes(StandardCharsets.UTF_8);
    private final byte[] small = "a small file".getBytes(StandardCharsets.UTF_8);

    private StubServer server;
    private BuiltCapsa built;
    private String capsaId;
    private String largeId;
    private String smallId;

    @BeforeEach
    void start() throws Exception {
        server = new StubServer();
        GeneratedKeyBundle creator = SharedKeyFixture.getPrimaryKeyBundle();
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(CREATOR, creator.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(7));
            builder.addRecipient(RECIPIENT).addFile(large, "large.txt").addFile(small, "small.txt");
            built = BuilderVectorHooks.build(builder, new PartyKey[]{
                TestHelpers.createMockPartyKey(CREATOR, creator),
                TestHelpers.createMockPartyKey(RECIPIENT, SharedKeyFixture.getSecondaryKeyBundle())});
        }
        capsaId = built.getCapsa().getPackageId();
        largeId = built.getCapsa().getFiles()[0].getFileId();
        smallId = built.getCapsa().getFiles()[1].getFileId();
        serve(capsaId, built);
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private void serve(String path, BuiltCapsa served) {
        server.on("/api/capsas/" + path, StubServer.jsonBytes(200,
                TestHelpers.responseBody(served, CREATOR, SharedKeyFixture.getPrimaryKeyBundle(), RECIPIENT)));
        for (int i = 0; i < built.getFiles().length; i++) {
            String fileId = built.getFiles()[i].getMetadata().getFileId();
            server.on("/api/capsas/" + path + "/files/" + fileId + "/download", StubServer.json(200,
                    "{\"downloadUrl\":\"" + server.baseUrl() + "/blob/" + fileId + "\","
                            + "\"expiresAt\":\"2030-01-01T00:00:00Z\"}"));
            server.on("/blob/" + fileId, StubServer.bytes(200, built.getFiles()[i].getData()));
        }
    }

    private CapsaraClient client(Long maxDecompressedSize) {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        options.setMaxDecompressedSize(maxDecompressedSize);
        CapsaraClient client = new CapsaraClient(server.baseUrl(), options);
        client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());
        return client;
    }

    private static CapsaraCapsaException failure(Throwable thrown) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isInstanceOf(CapsaraCapsaException.class);
        return (CapsaraCapsaException) thrown.getCause();
    }

    private int capsaFetches() {
        return server.requestsTo("/api/capsas/" + capsaId).size();
    }

    private static void assertValidationErrorWithoutRequest(Throwable thrown, StubServer server) {
        assertThat(thrown).isInstanceOf(CompletionException.class);
        assertThat(thrown.getCause()).isExactlyInstanceOf(CapsaraException.class);
        CapsaraException error = (CapsaraException) thrown.getCause();
        assertThat(error.getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(error.getStatusCode()).isZero();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void download_withAMalformedFileIdOnAnUncachedCapsa_makesNoRequest() {
        try (CapsaraClient client = client(null)) {
            for (String fileId : new String[] {"file_abc", "file_x.enc\n", "", "../file_x.enc",
                "file_" + "A".repeat(100) + ".enc"}) {
                Throwable thrown = catchThrowable(() -> client.downloadFileAsync(capsaId, fileId).join());

                assertValidationErrorWithoutRequest(thrown, server);
            }
        }
    }

    @Test
    void download_withAMalformedCapsaId_makesNoRequest() {
        try (CapsaraClient client = client(null)) {
            for (String badId : new String[] {"capsa_short", capsaId + "\n", "", "../" + capsaId}) {
                Throwable thrown = catchThrowable(() -> client.downloadFileAsync(badId, largeId).join());

                assertValidationErrorWithoutRequest(thrown, server);
            }
        }
    }

    @Test
    void everyCallThatTakesACapsaId_refusesAMalformedOneWithoutARequest() {
        try (CapsaraClient client = client(null)) {
            String badId = "capsa_short";
            Throwable[] thrown = {
                catchThrowable(() -> client.getCapsaRawAsync(badId).join()),
                catchThrowable(() -> client.getCapsaAsync(badId).join()),
                catchThrowable(() -> client.deleteCapsaAsync(badId).join()),
                catchThrowable(() -> client.getAuditEntriesAsync(badId, null).join()),
                catchThrowable(() -> client.createAuditEntryAsync(badId, null).join()),
            };

            for (Throwable one : thrown) {
                assertValidationErrorWithoutRequest(one, server);
            }
        }
    }

    @Test
    void download_checksAndDecryptsEachFile_andFetchesTheCapsaOnce() {
        try (CapsaraClient client = client(null)) {
            DecryptedFileResult first = client.downloadFileAsync(capsaId, largeId).join();
            DecryptedFileResult second = client.downloadFileAsync(capsaId, smallId).join();

            assertThat(first.getData()).isEqualTo(large);
            assertThat(first.getFilename()).isEqualTo("large.txt");
            // Each download carries the ID of the file asked for
            assertThat(first.getFileId()).isEqualTo(largeId);
            assertThat(second.getFileId()).isEqualTo(smallId);
            assertThat(second.getData()).isEqualTo(small);
            assertThat(second.getFilename()).isEqualTo("small.txt");
            assertThat(capsaFetches()).isEqualTo(1);
        }
    }

    @Test
    void download_takesTheFileMetadataFromTheVerifiedCapsa() {
        try (CapsaraClient client = client(null)) {
            client.getCapsaAsync(capsaId).join().close();

            client.downloadFileAsync(capsaId, smallId).join();

            // The capsa was verified once; the download used what that verification cached
            assertThat(capsaFetches()).isEqualTo(1);
        }
    }

    @Test
    void download_blobWithAFlippedByte_failsWithFileHashMismatch() {
        byte[] flipped = built.getFiles()[1].getData().clone();
        flipped[0] ^= 1;
        server.set("/blob/" + smallId, StubServer.bytes(200, flipped));
        try (CapsaraClient client = client(null)) {
            Throwable thrown = catchThrowable(() -> client.downloadFileAsync(capsaId, smallId).join());

            CapsaraCapsaException error = failure(thrown);
            assertThat(error.getCode()).isEqualTo("FILE_HASH_MISMATCH");
            assertThat(error.getStatusCode()).isZero();
            assertThat(error.getMessage()).isEqualTo(Suite.messageFor("FILE_HASH_MISMATCH"));
            assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", capsaId, "fileId", smallId));
            // The other file is untouched and still downloads
            assertThat(client.downloadFileAsync(capsaId, largeId).join().getData()).isEqualTo(large);
        }
    }

    @Test
    void download_blobLongerThanTheSignedSize_failsWithFileHashMismatch() {
        byte[] longer = Arrays.copyOf(built.getFiles()[1].getData(), built.getFiles()[1].getData().length + 1);
        server.set("/blob/" + smallId, StubServer.bytes(200, longer));
        try (CapsaraClient client = client(null)) {
            Throwable thrown = catchThrowable(() -> client.downloadFileAsync(capsaId, smallId).join());

            assertThat(failure(thrown).getCode()).isEqualTo("FILE_HASH_MISMATCH");
        }
    }

    @Test
    void download_blobOfTheOtherFileOfTheSameCapsa_failsWithFileHashMismatch() {
        server.set("/blob/" + smallId, StubServer.bytes(200, built.getFiles()[0].getData()));
        try (CapsaraClient client = client(null)) {
            Throwable thrown = catchThrowable(() -> client.downloadFileAsync(capsaId, smallId).join());

            assertThat(failure(thrown).getCode()).isEqualTo("FILE_HASH_MISMATCH");
        }
    }

    @Test
    void download_compressedFileOverTheMaxDecompressedSize_failsWithDownloadFailed() {
        assertThat(built.getCapsa().getFiles()[0].getCompressed()).isTrue();
        try (CapsaraClient client = client(large.length - 1L)) {
            Throwable thrown = catchThrowable(() -> client.downloadFileAsync(capsaId, largeId).join());

            CapsaraCapsaException error = failure(thrown);
            assertThat(error.getCode()).isEqualTo("DOWNLOAD_FAILED");
            assertThat(error.getStatusCode()).isZero();
            assertThat(error.getMessage()).isEqualTo(Suite.messageFor("DOWNLOAD_FAILED"));
            // The limit is on decompressed size: the file that is not compressed still downloads
            assertThat(client.downloadFileAsync(capsaId, smallId).join().getData()).isEqualTo(small);
        }
    }

    @Test
    void download_compressedFileAtTheMaxDecompressedSize_isDecompressed() {
        try (CapsaraClient client = client((long) large.length)) {
            assertThat(client.downloadFileAsync(capsaId, largeId).join().getData()).isEqualTo(large);
        }
    }

    @Test
    void download_fileThatIsNotInTheVerifiedCapsa_failsWithFileNotFoundWithoutAFileRequest() {
        String missing = TestHelpers.generateFileId();
        try (CapsaraClient client = client(null)) {
            Throwable thrown = catchThrowable(() -> client.downloadFileAsync(capsaId, missing).join());

            CapsaraCapsaException error = failure(thrown);
            assertThat(error.getCode()).isEqualTo("FILE_NOT_FOUND");
            assertThat(error.getDetails()).isEqualTo(Map.of("capsaId", capsaId, "fileId", missing));
            assertThat(server.requestsTo("/api/capsas/" + capsaId + "/files/" + missing + "/download")).isEmpty();
        }
    }

    @Test
    void download_capsaServedUnderAnotherId_isRefusedAndNothingIsCachedOrDownloaded() {
        String asked = TestHelpers.generateCapsaId();
        // The response for the asked-for ID is the capsa of another ID
        serve(asked, built);
        try (CapsaraClient client = client(null)) {
            Throwable first = catchThrowable(() -> client.downloadFileAsync(asked, smallId).join());
            Throwable second = catchThrowable(() -> client.downloadFileAsync(asked, smallId).join());

            assertThat(failure(first).getCode()).isEqualTo("SIGNATURE_VERIFICATION_FAILED");
            assertThat(failure(second).getCode()).isEqualTo("SIGNATURE_VERIFICATION_FAILED");
            // Nothing was cached by the first refusal: the second call fetched the capsa again
            assertThat(server.requestsTo("/api/capsas/" + asked)).hasSize(2);
            assertThat(server.requestsTo("/api/capsas/" + asked + "/files/" + smallId + "/download")).isEmpty();
        }
    }

    @Test
    void download_badCapsaId_failsWithValidationErrorAndSendsNothing() {
        try (CapsaraClient client = client(null)) {
            Throwable thrown = catchThrowable(() -> client.downloadFileAsync("capsa_x", smallId).join());

            assertThat(thrown).isInstanceOf(CompletionException.class);
            assertThat(((com.capsara.sdk.exceptions.CapsaraException) thrown.getCause()).getCode())
                    .isEqualTo("VALIDATION_ERROR");
            assertThat(server.requests()).isEmpty();
        }
    }
}
