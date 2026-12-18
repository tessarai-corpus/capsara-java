package com.capsara.sdk;

import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.cache.CapsaCache;
import com.capsara.sdk.internal.crypto.AesGcmProvider;
import com.capsara.sdk.internal.crypto.Base64Url;
import com.capsara.sdk.internal.crypto.CompressionProvider;
import com.capsara.sdk.internal.crypto.HashProvider;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.models.DecryptedFileResult;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Downloads decrypt with their own master key copy and zero it whatever the outcome. */
class CapsaraClientMasterKeyTest {

    private static final String CAPSA_ID = "capsa_0123456789abcdefghijkl";
    private static final String FILE_ID = "file_abc123.enc";
    private static final long LIMIT = 1L << 30;

    private static byte[] lastCiphertext;

    private static byte[] key() {
        return SecureMemory.generateMasterKey();
    }

    private static CachedFileMetadata encryptedFile(byte[] key, byte[] content, String filename) {
        return encryptedFile(key, content, filename, false);
    }

    /** File metadata as the verified capsa states it: the size and hash of the encrypted blob are signed. */
    private static CachedFileMetadata encryptedFile(byte[] key, byte[] content, String filename,
            boolean compress) {
        byte[] iv = SecureMemory.generateIv();
        byte[] nameIv = SecureMemory.generateIv();
        byte[] plain = compress ? CompressionProvider.compress(content) : content;
        AesGcmProvider.EncryptionResult body = AesGcmProvider.encrypt(plain, key, iv);
        AesGcmProvider.EncryptionResult name = AesGcmProvider.encrypt(
                filename.getBytes(StandardCharsets.UTF_8), key, nameIv);
        CachedFileMetadata file = new CachedFileMetadata();
        file.setFileId(FILE_ID);
        file.setIv(Base64Url.encode(iv));
        file.setAuthTag(Base64Url.encode(body.getAuthTag()));
        file.setEncryptedFilename(Base64Url.encode(name.getCiphertext()));
        file.setFilenameIV(Base64Url.encode(nameIv));
        file.setFilenameAuthTag(Base64Url.encode(name.getAuthTag()));
        file.setCompressed(compress);
        if (compress) {
            file.setOriginalSize((long) content.length);
        }
        file.setSize(body.getCiphertext().length);
        file.setHash(HashProvider.computeHash(body.getCiphertext()));
        lastCiphertext = body.getCiphertext();
        return file;
    }

    @Test
    void successfulDownload_decryptsAndZeroesTheKeyCopy() {
        byte[] key = key();
        byte[] content = "hello".getBytes(StandardCharsets.UTF_8);
        CachedFileMetadata file = encryptedFile(key, content, "a.txt");
        byte[] ciphertext = lastCiphertext;

        DecryptedFileResult result = CapsaraClient.decryptDownload(
                CompletableFuture.completedFuture(ciphertext), CAPSA_ID, key, file, LIMIT).join();

        assertThat(result.getData()).isEqualTo(content);
        assertThat(result.getFilename()).isEqualTo("a.txt");
        assertThat(key).containsOnly(0);
    }

    @Test
    void failedDownload_zeroesTheKeyCopy() {
        byte[] key = key();
        CachedFileMetadata file = encryptedFile(key, new byte[]{1}, "a.txt");

        Throwable thrown = catchThrowable(() -> CapsaraClient.decryptDownload(
                CompletableFuture.failedFuture(new IOException("reset")), CAPSA_ID, key, file, LIMIT).join());

        assertThat(thrown).hasRootCauseInstanceOf(IOException.class);
        assertThat(key).containsOnly(0);
    }

    @Test
    void blobThatIsNotTheSignedOne_failsWithFileHashMismatchAndZeroesTheKeyCopy() {
        byte[] key = key();
        CachedFileMetadata file = encryptedFile(key, new byte[]{1}, "a.txt");

        Throwable thrown = catchThrowable(() -> CapsaraClient.decryptDownload(
                CompletableFuture.completedFuture(new byte[]{9, 9, 9}), CAPSA_ID, key, file, LIMIT).join());

        assertThat(thrown).hasCauseInstanceOf(CapsaraCapsaException.class);
        CapsaraCapsaException error = (CapsaraCapsaException) thrown.getCause();
        assertThat(error.getCode()).isEqualTo("FILE_HASH_MISMATCH");
        assertThat(error.getStatusCode()).isZero();
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> details = (java.util.Map<String, Object>) error.getDetails();
        assertThat(details).containsEntry("capsaId", CAPSA_ID).containsEntry("fileId", FILE_ID);
        assertThat(key).containsOnly(0);
    }

    @Test
    void blobWithAFlippedByte_failsWithFileHashMismatchBeforeDecrypting() {
        byte[] key = key();
        CachedFileMetadata file = encryptedFile(key, "hello".getBytes(StandardCharsets.UTF_8), "a.txt");
        byte[] flipped = lastCiphertext.clone();
        flipped[0] ^= 1;

        Throwable thrown = catchThrowable(() -> CapsaraClient.decryptDownload(
                CompletableFuture.completedFuture(flipped), CAPSA_ID, key, file, LIMIT).join());

        assertThat(((CapsaraCapsaException) thrown.getCause()).getCode()).isEqualTo("FILE_HASH_MISMATCH");
        assertThat(key).containsOnly(0);
    }

    @Test
    void blobLongerThanTheSignedSize_failsWithFileHashMismatch() {
        byte[] key = key();
        CachedFileMetadata file = encryptedFile(key, "hello".getBytes(StandardCharsets.UTF_8), "a.txt");
        byte[] longer = java.util.Arrays.copyOf(lastCiphertext, lastCiphertext.length + 1);

        Throwable thrown = catchThrowable(() -> CapsaraClient.decryptDownload(
                CompletableFuture.completedFuture(longer), CAPSA_ID, key, file, LIMIT).join());

        assertThat(((CapsaraCapsaException) thrown.getCause()).getCode()).isEqualTo("FILE_HASH_MISMATCH");
    }

    @Test
    void blobThatDoesNotOpenUnderTheKey_failsWithDownloadFailedEvenWhenItsHashMatches() {
        byte[] key = key();
        CachedFileMetadata file = encryptedFile(key, "hello".getBytes(StandardCharsets.UTF_8), "a.txt");
        byte[] other = lastCiphertext.clone();
        other[0] ^= 1;
        file.setHash(HashProvider.computeHash(other));

        Throwable thrown = catchThrowable(() -> CapsaraClient.decryptDownload(
                CompletableFuture.completedFuture(other), CAPSA_ID, key, file, LIMIT).join());

        CapsaraCapsaException error = (CapsaraCapsaException) thrown.getCause();
        assertThat(error.getCode()).isEqualTo("DOWNLOAD_FAILED");
        assertThat(error.getStatusCode()).isZero();
        assertThat(key).containsOnly(0);
    }

    @Test
    void compressedFileOverTheMaximum_failsWithDownloadFailed() {
        byte[] key = key();
        byte[] content = "capsara ".repeat(512).getBytes(StandardCharsets.UTF_8);
        CachedFileMetadata file = encryptedFile(key, content, "a.txt", true);
        byte[] blob = lastCiphertext;

        Throwable thrown = catchThrowable(() -> CapsaraClient.decryptDownload(
                CompletableFuture.completedFuture(blob), CAPSA_ID, key, file, content.length - 1L).join());

        assertThat(((CapsaraCapsaException) thrown.getCause()).getCode()).isEqualTo("DOWNLOAD_FAILED");
        assertThat(key).containsOnly(0);
    }

    @Test
    void compressedFileUnderTheMaximum_isDecompressed() {
        byte[] key = key();
        byte[] content = "capsara ".repeat(512).getBytes(StandardCharsets.UTF_8);
        CachedFileMetadata file = encryptedFile(key, content, "a.txt", true);
        byte[] blob = lastCiphertext;

        DecryptedFileResult result = CapsaraClient.decryptDownload(
                CompletableFuture.completedFuture(blob), CAPSA_ID, key, file, content.length).join();

        assertThat(result.getData()).isEqualTo(content);
    }

    @Test
    void cacheContains_doesNotHandOutTheKey() {
        try (CapsaCache cache = new CapsaCache()) {
            byte[] key = key();
            CachedFileMetadata file = new CachedFileMetadata();
            file.setFileId(FILE_ID);
            cache.set(CAPSA_ID, key, new CachedFileMetadata[]{file});

            assertThat(cache.contains(CAPSA_ID, FILE_ID)).isTrue();
            assertThat(cache.contains(CAPSA_ID, "file_other.enc")).isFalse();
            assertThat(cache.contains("capsa_other", FILE_ID)).isFalse();
            assertThat(cache.getMasterKey(CAPSA_ID)).isEqualTo(key).isNotSameAs(key);
        }
    }
}
