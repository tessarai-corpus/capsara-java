package com.capsara.sdk.golden;

import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.crypto.AesGcmProvider;
import com.capsara.sdk.internal.crypto.Base64Url;
import com.capsara.sdk.internal.crypto.CompressionProvider;
import com.capsara.sdk.internal.crypto.HashProvider;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Golden tests for the download path: file metadata, the signed size and hash checked before decryption,
 * decryption with correct and incorrect keys, decompression limits.
 */
class DownloadGoldenTest {

    private static final String CREATOR_ID = "party_creator_download";
    private static final String RECIPIENT_ID = "party_recipient_download";
    private static final String CAPSA_ID = "capsa_0123456789abcdefghijkl";
    private static final long LIMIT = 1L << 30;

    private static GeneratedKeyBundle creatorKeys;
    private static GeneratedKeyBundle recipientKeys;

    /** An encrypted file: the blob and the metadata a verified capsa states for it. */
    private static final class Sealed {
        private final byte[] blob;
        private final CachedFileMetadata file;

        private Sealed(byte[] blob, CachedFileMetadata file) {
            this.blob = blob;
            this.file = file;
        }
    }

    @BeforeAll
    static void setUp() {
        creatorKeys = SharedKeyFixture.getPrimaryKeyBundle();
        recipientKeys = SharedKeyFixture.getSecondaryKeyBundle();
    }

    private static Sealed seal(byte[] masterKey, byte[] content, boolean compress) {
        byte[] plain = compress ? CompressionProvider.compress(content) : content;
        byte[] iv = SecureMemory.generateIv();
        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(plain, masterKey, iv);
        CachedFileMetadata file = new CachedFileMetadata();
        file.setFileId(TestHelpers.generateFileId());
        file.setIv(Base64Url.encode(iv));
        file.setAuthTag(Base64Url.encode(encrypted.getAuthTag()));
        file.setSize(encrypted.getCiphertext().length);
        file.setHash(HashProvider.computeHash(encrypted.getCiphertext()));
        file.setCompressed(compress);
        if (compress) {
            file.setOriginalSize((long) content.length);
        }
        return new Sealed(encrypted.getCiphertext(), file);
    }

    private static byte[] compressible() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 50; i++) {
            sb.append("Repetitive compressible data line. ");
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void assertCapsaFailure(Throwable thrown, String code) {
        assertThat(thrown).isInstanceOf(CapsaraCapsaException.class);
        CapsaraCapsaException error = (CapsaraCapsaException) thrown;
        assertThat(error.getCode()).isEqualTo(code);
        assertThat(error.getStatusCode()).isZero();
        assertThat(error.getMessage()).isEqualTo(Suite.messageFor(code));
        assertThat(((Map<?, ?>) error.getDetails()).get("capsaId")).isEqualTo(CAPSA_ID);
    }

    // File Metadata Validation Tests

    @Test
    void build_setsFileMetadataCorrectly() {
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(
                CREATOR_ID, creatorKeys.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID)
                    .addTextFile("report.txt", "Hello World");

            BuiltCapsa result = BuilderVectorHooks.build(builder, createPartyKeys());
            EncryptedFile file = result.getCapsa().getFiles()[0];

            assertThat(file.getFileId()).startsWith("file_").endsWith(".enc");
            assertThat(file.getMimetype()).isEqualTo("text/plain");
            assertThat(file.getHashAlgorithm()).isEqualTo("SHA-256");
            assertThat(file.getHash()).isNotEmpty();
            assertThat(file.getHash()).hasSize(64); // SHA-256 hex = 64 chars
            assertThat(file.getIv()).isNotEmpty();
            assertThat(file.getAuthTag()).isNotEmpty();
            assertThat(file.getEncryptedFilename()).isNotEmpty();
            assertThat(file.getFilenameIV()).isNotEmpty();
            assertThat(file.getFilenameAuthTag()).isNotEmpty();
            assertThat(file.getSize()).isEqualTo(result.getFiles()[0].getData().length);
            assertThat(HashProvider.computeHash(result.getFiles()[0].getData())).isEqualTo(file.getHash());
        }
    }

    @Test
    void builtFile_decryptsWithTheMasterKeyOfTheDecryptedCapsa() {
        try (CapsaBuilder builder = BuilderVectorHooks.newBuilder(
                CREATOR_ID, creatorKeys.getPrivateKeyBundle(), null)) {
            builder.withExpiration(OffsetDateTime.now().plusDays(30));
            builder.addRecipient(RECIPIENT_ID).addTextFile("report.txt", "Hello World");
            BuiltCapsa built = BuilderVectorHooks.build(builder, createPartyKeys());

            try (DecryptedCapsa decrypted = CapsaDecryptor.decrypt(
                    TestHelpers.localTree(built, CREATOR_ID, creatorKeys), recipientKeys.getPrivateKeyBundle(), null,
                    built.getCapsa().getPackageId(), RECIPIENT_ID, true)) {
                CachedFileMetadata file = CachedFileMetadata.from(decrypted.getFiles()[0]);

                byte[] content = CapsaDecryptor.decryptFileBlob(SdkAccess.results().masterKey(decrypted), file,
                        built.getFiles()[0].getData(), built.getCapsa().getPackageId(), LIMIT);

                assertThat(new String(content, StandardCharsets.UTF_8)).isEqualTo("Hello World");
            }
        }
    }

    // Decryption With Correct Key Tests

    @Test
    void decryptFileBlob_withCorrectKey_recoversOriginalContent() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] plaintext = "Secret file content".getBytes(StandardCharsets.UTF_8);
        Sealed sealed = seal(masterKey, plaintext, false);

        byte[] decrypted = CapsaDecryptor.decryptFileBlob(masterKey, sealed.file, sealed.blob, CAPSA_ID, LIMIT);

        assertThat(decrypted).isEqualTo(plaintext);
    }

    @Test
    void decryptFileBlob_withIncorrectKey_failsWithDownloadFailed() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] wrongKey = SecureMemory.generateMasterKey();
        Sealed sealed = seal(masterKey, "Secret content".getBytes(StandardCharsets.UTF_8), false);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(wrongKey, sealed.file, sealed.blob, CAPSA_ID, LIMIT))
                .satisfies(thrown -> assertCapsaFailure(thrown, "DOWNLOAD_FAILED"));
    }

    // Signed size and hash

    @Test
    void decryptFileBlob_withAFlippedByte_failsWithFileHashMismatchBeforeDecrypting() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        Sealed sealed = seal(masterKey, "Secret content".getBytes(StandardCharsets.UTF_8), false);
        byte[] flipped = sealed.blob.clone();
        flipped[flipped.length - 1] ^= 1;

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(masterKey, sealed.file, flipped, CAPSA_ID, LIMIT))
                .satisfies(thrown -> assertCapsaFailure(thrown, "FILE_HASH_MISMATCH"));
    }

    @Test
    void decryptFileBlob_longerThanTheSignedSize_failsWithFileHashMismatch() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        Sealed sealed = seal(masterKey, "Secret content".getBytes(StandardCharsets.UTF_8), false);
        byte[] longer = Arrays.copyOf(sealed.blob, sealed.blob.length + 1);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(masterKey, sealed.file, longer, CAPSA_ID, LIMIT))
                .satisfies(thrown -> assertCapsaFailure(thrown, "FILE_HASH_MISMATCH"));
    }

    @Test
    void decryptFileBlob_shorterThanTheSignedSize_failsWithFileHashMismatch() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        Sealed sealed = seal(masterKey, "Secret content".getBytes(StandardCharsets.UTF_8), false);
        byte[] shorter = Arrays.copyOf(sealed.blob, sealed.blob.length - 1);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(masterKey, sealed.file, shorter, CAPSA_ID, LIMIT))
                .satisfies(thrown -> assertCapsaFailure(thrown, "FILE_HASH_MISMATCH"));
    }

    @Test
    void decryptFileBlob_errorCarriesTheFileId() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        Sealed sealed = seal(masterKey, "x".getBytes(StandardCharsets.UTF_8), false);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(masterKey, sealed.file, new byte[0], CAPSA_ID, LIMIT))
                .isInstanceOfSatisfying(CapsaraCapsaException.class, error ->
                        assertThat(error.getDetails()).isEqualTo(
                                Map.of("capsaId", CAPSA_ID, "fileId", sealed.file.getFileId())));
    }

    // Missing or malformed IV and tag in the metadata

    @Test
    void decryptFileBlob_withMissingOrEmptyAuthTag_failsWithDownloadFailed() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        Sealed sealed = seal(masterKey, "test data".getBytes(StandardCharsets.UTF_8), false);

        for (String tag : new String[]{null, ""}) {
            sealed.file.setAuthTag(tag);

            assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(
                    masterKey, sealed.file, sealed.blob, CAPSA_ID, LIMIT))
                    .satisfies(thrown -> assertCapsaFailure(thrown, "DOWNLOAD_FAILED"));
        }
    }

    // Filename Decryption Tests

    @Test
    void decryptFilename_withCorrectKey_recoversFilename() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] iv = SecureMemory.generateIv();
        byte[] filenameBytes = "secret_report.pdf".getBytes(StandardCharsets.UTF_8);

        AesGcmProvider.EncryptionResult encrypted = AesGcmProvider.encrypt(filenameBytes, masterKey, iv);

        String decryptedFilename = CapsaDecryptor.decryptFilename(
                Base64Url.encode(encrypted.getCiphertext()), masterKey,
                Base64Url.encode(iv), Base64Url.encode(encrypted.getAuthTag()));

        assertThat(decryptedFilename).isEqualTo("secret_report.pdf");
    }

    @Test
    void decryptFilename_withMissingAuthTag_fails() {
        byte[] masterKey = SecureMemory.generateMasterKey();

        assertThatThrownBy(() ->
                CapsaDecryptor.decryptFilename("encrypted_data", masterKey, "some_iv", null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Failed to decrypt filename");
    }

    // Compressed File Decryption Tests

    @Test
    void decryptFileBlob_withCompressedFlag_decompressesAfterDecryption() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] original = compressible();
        Sealed sealed = seal(masterKey, original, true);

        byte[] decrypted = CapsaDecryptor.decryptFileBlob(masterKey, sealed.file, sealed.blob, CAPSA_ID, LIMIT);

        assertThat(decrypted).isEqualTo(original);
    }

    @Test
    void decryptFileBlob_compressedFileOverTheMaximum_failsWithDownloadFailed() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] original = compressible();
        Sealed sealed = seal(masterKey, original, true);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(
                masterKey, sealed.file, sealed.blob, CAPSA_ID, original.length - 1L))
                .satisfies(thrown -> assertCapsaFailure(thrown, "DOWNLOAD_FAILED"));
        assertThat(CapsaDecryptor.decryptFileBlob(masterKey, sealed.file, sealed.blob, CAPSA_ID, original.length))
                .isEqualTo(original);
    }

    @Test
    void decryptFileBlob_compressedFileWithoutSignedOriginalSize_failsWithDownloadFailed() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        Sealed sealed = seal(masterKey, compressible(), true);
        sealed.file.setOriginalSize(null);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(
                masterKey, sealed.file, sealed.blob, CAPSA_ID, LIMIT))
                .satisfies(thrown -> assertCapsaFailure(thrown, "DOWNLOAD_FAILED"));
    }

    @Test
    void decryptFileBlob_compressedFileThatExpandsPastTheSignedSize_failsWithDownloadFailed() {
        byte[] masterKey = SecureMemory.generateMasterKey();
        byte[] original = compressible();
        Sealed sealed = seal(masterKey, original, true);
        sealed.file.setOriginalSize(original.length - 1L);

        assertThatThrownBy(() -> CapsaDecryptor.decryptFileBlob(
                masterKey, sealed.file, sealed.blob, CAPSA_ID, LIMIT))
                .satisfies(thrown -> assertCapsaFailure(thrown, "DOWNLOAD_FAILED"));
    }

    // Helper

    private PartyKey[] createPartyKeys() {
        return new PartyKey[]{
            TestHelpers.createMockPartyKey(CREATOR_ID, creatorKeys),
            TestHelpers.createMockPartyKey(RECIPIENT_ID, recipientKeys)};
    }
}
