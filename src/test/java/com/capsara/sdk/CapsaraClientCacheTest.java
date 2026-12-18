package com.capsara.sdk;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/** The client's master key cache is independent of the caller's DecryptedCapsa. */
class CapsaraClientCacheTest {

    private static final String CREATOR_ID = "party_creator_cache";
    private static final String RECIPIENT_ID = "party_recipient_cache";
    private static final String FILE_CONTENT = "cached file content";

    private HttpServer server;
    private CapsaraClient client;
    private String capsaId;
    private String fileId;
    private final AtomicInteger capsaFetches = new AtomicInteger();
    private final CountDownLatch fetchArrived = new CountDownLatch(1);
    private volatile CountDownLatch holdCapsa;

    @BeforeEach
    void setUp() throws Exception {
        GeneratedKeyBundle creatorKeys = SharedKeyFixture.getPrimaryKeyBundle();
        BuiltCapsa built;
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(
                CREATOR_ID, creatorKeys.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("note.txt", FILE_CONTENT);
            built = BuilderVectorHooks.build(builder, new PartyKey[]{
                    TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeys),
                    TestHelpers.createMockPartyKey(RECIPIENT_ID, SharedKeyFixture.getSecondaryKeyBundle())
            });
        }

        capsaId = built.getCapsa().getPackageId();
        fileId = built.getCapsa().getFiles()[0].getFileId();
        byte[] capsaJson = TestHelpers.responseBody(built, CREATOR_ID, creatorKeys, CREATOR_ID);
        byte[] blob = built.getFiles()[0].getData();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/api/capsas/" + capsaId, exchange -> {
            if (exchange.getRequestURI().getPath().endsWith("/download")) {
                respond(exchange, JsonMapper.getInstance().writeValueAsBytes(
                        Map.of("fileId", fileId, "downloadUrl", baseUrl + "/blob/" + fileId)));
            } else {
                capsaFetches.incrementAndGet();
                fetchArrived.countDown();
                CountDownLatch hold = holdCapsa;
                if (hold != null) {
                    try {
                        hold.await(10, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                respond(exchange, capsaJson);
            }
        });
        server.createContext("/blob/", exchange -> respond(exchange, blob));
        server.start();

        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        client = new CapsaraClient(baseUrl, options);
        client.setPrivateKey(creatorKeys.getPrivateKeyBundle());
    }

    @AfterEach
    void tearDown() {
        client.close();
        server.stop(0);
    }

    private static void respond(HttpExchange exchange, byte[] body) throws IOException {
        exchange.sendResponseHeaders(200, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    @Test
    void downloadFile_afterDecryptedCapsaClosed_stillDecrypts() {
        try (DecryptedCapsa decrypted = client.getCapsaAsync(capsaId).join()) {
            assertThat(SdkAccess.results().masterKey(decrypted)).isNotEmpty();
        }

        DecryptedFileResult file = client.downloadFileAsync(capsaId, fileId).join();

        assertThat(new String(file.getData(), StandardCharsets.UTF_8)).isEqualTo(FILE_CONTENT);
        assertThat(file.getFilename()).isEqualTo("note.txt");
    }

    @Test
    void fetchInFlightWhenTheCacheIsCleared_doesNotPutTheKeyBack() throws Exception {
        CountDownLatch hold = new CountDownLatch(1);
        holdCapsa = hold;
        CompletableFuture<DecryptedCapsa> pending = client.getCapsaAsync(capsaId);
        assertThat(fetchArrived.await(10, TimeUnit.SECONDS)).isTrue();

        client.clearCache();
        holdCapsa = null;
        hold.countDown();
        pending.join().close();
        client.downloadFileAsync(capsaId, fileId).join();

        // The download found no cached key, so it fetched the capsa again
        assertThat(capsaFetches.get()).isEqualTo(2);
    }

    @Test
    void clearingCache_doesNotZeroCallersMasterKey() {
        try (DecryptedCapsa decrypted = client.getCapsaAsync(capsaId).join()) {
            byte[] expected = SdkAccess.results().masterKey(decrypted).clone();

            client.clearCache();

            assertThat(SdkAccess.results().masterKey(decrypted)).isEqualTo(expected)
                    .isNotEqualTo(new byte[expected.length]);
        }
    }
}
