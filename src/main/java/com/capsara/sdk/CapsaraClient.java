package com.capsara.sdk;

import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.cache.CapsaCache;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.PrivateKeyRing;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.http.ConcurrencyConfig;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.services.AccountService;
import com.capsara.sdk.internal.services.AuditService;
import com.capsara.sdk.internal.services.AuthService;
import com.capsara.sdk.internal.services.CapsaService;
import com.capsara.sdk.internal.services.DownloadService;
import com.capsara.sdk.internal.services.KeyService;
import com.capsara.sdk.internal.services.LimitsService;
import com.capsara.sdk.internal.services.TokenRefreshingHttpClient;
import com.capsara.sdk.internal.services.UploadService;
import com.capsara.sdk.internal.utils.CapsaIds;
import com.capsara.sdk.internal.utils.OnBehalfOfWire;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.SdkVersion;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.AuthResponse;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.CapsaListResponse;
import com.capsara.sdk.models.CreateAuditEntryRequest;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.GetAuditEntriesFilters;
import com.capsara.sdk.models.GetAuditEntriesResponse;
import com.capsara.sdk.models.KeyHistoryEntry;
import com.capsara.sdk.models.KeyRotationResult;
import com.capsara.sdk.models.OnBehalfOf;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.PublicKeyInfo;
import com.capsara.sdk.models.SendResult;
import com.capsara.sdk.models.SystemLimits;

import java.net.http.HttpClient;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Primary interface for zero-knowledge encrypted file sharing. */
public final class CapsaraClient implements AutoCloseable {

    private final String baseUrl;
    private final CapsaraClientOptions options;
    private final HttpClient apiHttpClient;
    private final HttpClient blobHttpClient;
    private final ConcurrencyConfig concurrencyConfig;
    private final AuthService authService;
    private final KeyService keyService;
    private final CapsaService capsaService;
    private final DownloadService downloadService;
    private final UploadService uploadService;
    private final AuditService auditService;
    private final AccountService accountService;
    private final LimitsService limitsService;
    private final CapsaCache capsaCache;
    private final SdkLogger logger;

    private final ConcurrentHashMap<String, CompletableFuture<DecryptedCapsa>> inFlightCapsaFetches =
            new ConcurrentHashMap<>();

    private volatile String creatorId;
    private volatile LoadedPrivateKeyBundle creatorPrivateKey;
    private final CopyOnWriteArrayList<LoadedPrivateKeyBundle> previousPrivateKeys = new CopyOnWriteArrayList<>();
    private final long maxDecompressedSize;
    private volatile boolean disposed;

    public String getBaseUrl() {
        return baseUrl;
    }

    public CapsaraClient(String baseUrl) {
        this(baseUrl, null);
    }

    /**
     * @param baseUrl API base URL
     * @param options client configuration options (nullable)
     */
    public CapsaraClient(String baseUrl, CapsaraClientOptions options) {
        if (baseUrl == null || baseUrl.isEmpty()) {
            throw new IllegalArgumentException("baseUrl cannot be null or empty");
        }

        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.options = options != null ? options : new CapsaraClientOptions();
        // A private key bundle is validated when it is given to the client, so a client never holds an
        // invalid one when a capsa arrives
        List<LoadedPrivateKeyBundle> earlierKeys = new ArrayList<>();
        if (this.options.getPreviousPrivateKeys() != null) {
            for (String key : this.options.getPreviousPrivateKeys()) {
                earlierKeys.add(loadUsablePrivateKey(key));
            }
        }
        this.maxDecompressedSize = this.options.getMaxDecompressedSize() != null
                ? this.options.getMaxDecompressedSize()
                : CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE;

        HttpTimeoutConfig timeout = this.options.getTimeout();
        RetryConfig retry = this.options.getRetry();
        SdkVersion.requireValidSuffix(this.options.getUserAgent());
        String userAgent = buildUserAgent(this.options.getUserAgent());
        this.logger = SdkLogger.of(this.options.getLogger(), this.options.isEnableLogging());
        this.authService = new AuthService(baseUrl, timeout, retry, userAgent, logger,
                this.options.getExpectedIssuer(), this.options.getExpectedAudience());

        this.apiHttpClient = new TokenRefreshingHttpClient(HttpClientFactory.create(timeout), authService);
        this.blobHttpClient = HttpClientFactory.createForBlob(timeout);
        this.concurrencyConfig = new ConcurrencyConfig();
        this.keyService = new KeyService(apiHttpClient, baseUrl, authService::getToken, timeout, retry,
                userAgent, concurrencyConfig, logger);
        this.capsaService = new CapsaService(apiHttpClient, baseUrl, authService::getToken, timeout, retry,
                userAgent, concurrencyConfig, logger);
        this.downloadService = new DownloadService(apiHttpClient, blobHttpClient, baseUrl, authService::getToken,
                timeout, retry, userAgent, concurrencyConfig, logger);
        this.uploadService = new UploadService(apiHttpClient, baseUrl, authService::getToken, keyService,
                this.options.getMaxBatchSize(), retry, timeout, userAgent, concurrencyConfig, logger);
        this.auditService = new AuditService(apiHttpClient, baseUrl, authService::getToken, timeout, retry,
                userAgent, concurrencyConfig, logger);
        this.accountService = new AccountService(apiHttpClient, baseUrl, authService::getToken, timeout, retry,
                userAgent, concurrencyConfig, logger);
        this.limitsService = new LimitsService(apiHttpClient, baseUrl, authService::getToken, timeout, retry,
                userAgent, concurrencyConfig, logger);

        this.uploadService.setLimitsSupplier(() -> limitsService.getLimitsAsync().join());

        this.capsaCache = this.options.getCacheTTL() != null
                ? new CapsaCache(this.options.getCacheTTL())
                : new CapsaCache();

        if (this.options.getAccessToken() != null && !this.options.getAccessToken().isEmpty()) {
            authService.setToken(this.options.getAccessToken());
        }

        for (LoadedPrivateKeyBundle key : earlierKeys) {
            rememberPreviousKey(key);
        }
    }

    private static LoadedPrivateKeyBundle loadUsablePrivateKey(String privateKey) {
        try {
            return KeyBundles.loadPrivateBundle(privateKey);
        } catch (SuiteException e) {
            throw CapsaraException.fromSuite(e, null);
        }
    }

    private void rememberPreviousKey(LoadedPrivateKeyBundle bundle) {
        for (LoadedPrivateKeyBundle known : previousPrivateKeys) {
            if (known.getFingerprint().equals(bundle.getFingerprint())) {
                return;
            }
        }
        previousPrivateKeys.add(bundle);
    }

    private String buildUserAgent(String customUserAgent) {
        return SdkVersion.buildUserAgent(customUserAgent);
    }


    /**
     * @param credentials authentication credentials
     * @return auth response
     */
    public CompletableFuture<AuthResponse> loginAsync(AuthCredentials credentials) {
        return authService.loginAsync(credentials).thenApply(response -> {
            this.creatorId = response.getParty().getId();
            return response;
        });
    }

    /**
     * Clear local tokens and cached keys, then revoke the session server-side.
     *
     * @return true once the server confirms; fails with the server's error or a network error otherwise
     */
    public CompletableFuture<Boolean> logoutAsync() {
        clearCache();
        return authService.logoutAsync();
    }

    /** @return true if access token is set */
    public boolean isAuthenticated() {
        return authService.isAuthenticated();
    }

    /**
     * Set this party's private key bundle.
     *
     * <p>A bundle this replaces is not overwritten at that moment, because a decryption on another thread
     * may still be using it; every bundle the client holds is overwritten by {@link #close()}.
     *
     * @param privateKey the private key bundle text, as key bundle generation returns it
     * @throws com.capsara.sdk.exceptions.CapsaraException INVALID_PRIVATE_KEY if it is not a valid private
     *         key bundle; the current key is then unchanged
     */
    public void setPrivateKey(String privateKey) {
        this.creatorPrivateKey = loadUsablePrivateKey(privateKey);
    }

    /**
     * Add an earlier private key bundle, kept to open capsas wrapped to a key bundle this party has since
     * rotated. A capsa is never re-wrapped, so keep every earlier bundle you still need.
     *
     * @param privateKey the earlier private key bundle text
     * @throws com.capsara.sdk.exceptions.CapsaraException INVALID_PRIVATE_KEY if it is not a valid private
     *         key bundle; it is then not added
     */
    public void addPreviousPrivateKey(String privateKey) {
        rememberPreviousKey(loadUsablePrivateKey(privateKey));
    }


    /** @return new CapsaBuilder configured with current identity and server limits */
    public CompletableFuture<CapsaBuilder> createCapsaBuilderAsync() {
        if (creatorId == null) {
            return CompletableFuture.failedFuture(CapsaraException.notLoggedIn());
        }
        LoadedPrivateKeyBundle key = creatorPrivateKey;
        if (key == null) {
            return CompletableFuture.failedFuture(CapsaraException.missingPrivateKey());
        }

        String creator = creatorId;
        return getLimitsAsync()
                .thenApply(limits -> new CapsaBuilder(creator, key, limits));
    }

    /**
     * @param builders array of CapsaBuilder instances
     * @return send result with success/failure counts
     */
    public CompletableFuture<SendResult> sendCapsasAsync(CapsaBuilder[] builders) {
        if (creatorId == null) {
            return CompletableFuture.failedFuture(CapsaraException.notLoggedIn());
        }

        return uploadService.sendCapsasAsync(builders, creatorId);
    }

    /** Get capsa without verifying or decrypting it. */
    public CompletableFuture<Capsa> getCapsaAsync(String capsaId) {
        return capsaService.getCapsaAsync(capsaId);
    }

    /**
     * Get capsa without verifying or decrypting it, for a delegate that says whom it opens it for.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf one or more of the recipients the delegate acts for on this capsa, or all of them;
     *                   null leaves it to the server
     */
    public CompletableFuture<Capsa> getCapsaAsync(String capsaId, OnBehalfOf onBehalfOf) {
        return capsaService.getCapsaAsync(capsaId, onBehalfOf);
    }

    /**
     * Fetch, verify and decrypt a capsa; concurrent requests for one capsaId are deduplicated.
     *
     * @param capsaId capsa ID
     * @return decrypted capsa
     */
    public CompletableFuture<DecryptedCapsa> getDecryptedCapsaAsync(String capsaId) {
        return getDecryptedCapsaAsync(capsaId, null);
    }

    /**
     * Fetch, verify and decrypt a capsa. A delegate may say whom it opens the capsa for: one or more of the
     * recipients it acts for on this capsa, or all of them. The server records the open for them, and each
     * sees it in its audit trail. Left out, the open is recorded for the delegate's only recipient; a delegate
     * of several recipients that leaves it out is seen by none of them. Concurrent requests for one capsaId
     * and onBehalfOf are deduplicated.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf whom this open is for, or null; checked before any request
     * @return decrypted capsa, with {@link DecryptedCapsa#getOnBehalfOf()} set to whom the server recorded
     */
    public CompletableFuture<DecryptedCapsa> getDecryptedCapsaAsync(String capsaId, OnBehalfOf onBehalfOf) {
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem == null) {
            idProblem = OnBehalfOfWire.problem(onBehalfOf);
        }
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        if (creatorPrivateKey == null) {
            return CompletableFuture.failedFuture(CapsaraException.missingPrivateKey());
        }

        return shareInFlight(inFlightCapsaFetches, capsaId + "|" + OnBehalfOfWire.key(onBehalfOf),
                () -> fetchAndDecryptCapsa(capsaId, onBehalfOf));
    }

    /**
     * Join the in-flight future for key, or start one; the entry is removed before the shared future completes,
     * so a fetch that completes synchronously never updates the map from inside its own registration.
     */
    static <T> CompletableFuture<T> shareInFlight(ConcurrentHashMap<String, CompletableFuture<T>> inFlight,
                                                  String key, Supplier<CompletableFuture<T>> start) {
        CompletableFuture<T> shared = new CompletableFuture<>();
        CompletableFuture<T> existing = inFlight.putIfAbsent(key, shared);
        if (existing != null) {
            return existing;
        }
        CompletableFuture<T> fetch;
        try {
            fetch = start.get();
        } catch (RuntimeException e) {
            inFlight.remove(key, shared);
            shared.completeExceptionally(e);
            throw e;
        }
        fetch.whenComplete((result, error) -> {
            inFlight.remove(key, shared);
            if (error != null) {
                shared.completeExceptionally(error);
            } else {
                shared.complete(result);
            }
        });
        return shared;
    }

    private CompletableFuture<DecryptedCapsa> fetchAndDecryptCapsa(String capsaId, OnBehalfOf onBehalfOf) {
        PrivateKeyRing keys = new PrivateKeyRing(creatorPrivateKey, previousPrivateKeys);
        String partyId = creatorId;
        // A fetched capsa is never treated as a local one: it must carry its keychain digests, and it
        // must be the capsa that was asked for
        return capsaService.fetchCapsaAsync(capsaId, onBehalfOf)
                .thenApply(fetched -> {
                    DecryptedCapsa decrypted = CapsaDecryptor.decrypt(fetched.getCapsa(), keys, capsaId, partyId,
                            false);
                    decrypted.setOnBehalfOf(fetched.getRecordedFor());
                    cacheDecryptedCapsa(capsaId, decrypted);
                    return decrypted;
                });
    }

    private void cacheDecryptedCapsa(String capsaId, DecryptedCapsa decrypted) {
        byte[] masterKey = decrypted.getMasterKey();
        CachedFileMetadata[] cachedFiles = new CachedFileMetadata[decrypted.getFiles().length];

        for (int i = 0; i < decrypted.getFiles().length; i++) {
            cachedFiles[i] = CachedFileMetadata.from(decrypted.getFiles()[i]);
        }

        capsaCache.set(capsaId, masterKey, cachedFiles);
    }

    /** @param filters query filters */
    public CompletableFuture<CapsaListResponse> listCapsasAsync(CapsaListFilters filters) {
        return capsaService.listCapsasAsync(filters);
    }

    /** Soft delete a capsa. */
    public CompletableFuture<Void> deleteCapsaAsync(String capsaId) {
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        capsaCache.clear(capsaId);
        return capsaService.deleteCapsaAsync(capsaId);
    }

    /**
     * Download and decrypt a single file from a capsa. The file's metadata is taken from the capsa as this
     * client verified it, and the download is checked against its signed hash before it is decrypted.
     *
     * @param capsaId capsa ID
     * @param fileId  file ID
     * @return the decrypted file; FILE_HASH_MISMATCH when the bytes are not the signed ones
     */
    public CompletableFuture<DecryptedFileResult> downloadFileAsync(String capsaId, String fileId) {
        return downloadFileAsync(capsaId, fileId, null);
    }

    /**
     * Download and decrypt a single file from a capsa. A delegate may say whom it downloads the file for with
     * {@code onBehalfOf}, as for {@link #getDecryptedCapsaAsync(String, OnBehalfOf)}; the same value is used when
     * the capsa has to be fetched first.
     *
     * @param capsaId    capsa ID
     * @param fileId     file ID
     * @param onBehalfOf whom this download is for, or null; checked before any request
     * @return the decrypted file; FILE_HASH_MISMATCH when the bytes are not the signed ones
     */
    public CompletableFuture<DecryptedFileResult> downloadFileAsync(String capsaId, String fileId,
            OnBehalfOf onBehalfOf) {
        // Both IDs and onBehalfOf are checked before the cache is read and before any request is made
        CapsaraException idProblem = CapsaIds.capsaIdProblem(capsaId);
        if (idProblem == null) {
            idProblem = CapsaIds.fileIdProblem(fileId);
        }
        if (idProblem == null) {
            idProblem = OnBehalfOfWire.problem(onBehalfOf);
        }
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        if (!capsaCache.contains(capsaId, fileId)) {
            return getDecryptedCapsaAsync(capsaId, onBehalfOf)
                    .thenCompose(decrypted -> downloadFileWithCache(capsaId, fileId, onBehalfOf));
        }

        return downloadFileWithCache(capsaId, fileId, onBehalfOf);
    }

    private CompletableFuture<DecryptedFileResult> downloadFileWithCache(String capsaId, String fileId,
            OnBehalfOf onBehalfOf) {
        CachedFileMetadata cachedFile = capsaCache.getFileMetadata(capsaId, fileId);
        byte[] masterKey = cachedFile != null ? capsaCache.getMasterKey(capsaId) : null;

        if (masterKey == null || cachedFile == null) {
            if (masterKey != null) {
                SecureMemory.clear(masterKey);
            }
            return CompletableFuture.failedFuture(CapsaraCapsaException.fileNotFound(capsaId, fileId));
        }

        // The transfer is bounded by the file's signed size: nothing longer is ever buffered
        return decryptDownload(downloadService.downloadEncryptedFileAsync(capsaId, fileId, cachedFile.getSize(),
                onBehalfOf),
                capsaId, masterKey, cachedFile, maxDecompressedSize);
    }

    /**
     * Decrypt a downloaded file with a master key copy, zeroing the copy whether or not the download succeeds.
     *
     * @param download            the encrypted file download
     * @param capsaId             capsa the file belongs to
     * @param masterKey           a copy of the capsa's master key, owned by this call
     * @param file                cached file metadata, from the verified capsa
     * @param maxDecompressedSize the largest decompressed file accepted, in bytes
     * @return the decrypted file; FILE_HASH_MISMATCH when the bytes are not the signed ones, DOWNLOAD_FAILED
     *     when they do not decrypt or decompress
     */
    static CompletableFuture<DecryptedFileResult> decryptDownload(CompletableFuture<byte[]> download,
            String capsaId, byte[] masterKey, CachedFileMetadata file, long maxDecompressedSize) {
        return download
                .thenApply(encryptedData -> {
                    DecryptedFileResult result = new DecryptedFileResult();
                    // The whole blob is matched against its signed hash before a byte is decrypted
                    result.setData(CapsaDecryptor.decryptFileBlob(masterKey, file, encryptedData, capsaId,
                            maxDecompressedSize));
                    try {
                        result.setFilename(CapsaDecryptor.decryptFilename(file.getEncryptedFilename(), masterKey,
                                file.getFilenameIV(), file.getFilenameAuthTag()));
                    } catch (RuntimeException e) {
                        throw CapsaraCapsaException.downloadFailed(capsaId, file.getFileId(), e);
                    }
                    return result;
                })
                .whenComplete((result, error) -> SecureMemory.clear(masterKey));
    }


    /**
     * @param capsaId capsa ID
     * @param filters query filters
     */
    public CompletableFuture<GetAuditEntriesResponse> getAuditEntriesAsync(String capsaId,
            GetAuditEntriesFilters filters) {
        return auditService.getAuditEntriesAsync(capsaId, filters);
    }

    /**
     * @param capsaId capsa ID
     * @param entry   audit entry to create
     * @return true if successful
     */
    public CompletableFuture<Boolean> createAuditEntryAsync(String capsaId, CreateAuditEntryRequest entry) {
        return auditService.createAuditEntryAsync(capsaId, entry);
    }

    /**
     * Create an audit entry as a delegate that says whom the entry is for.
     *
     * @param capsaId    capsa ID
     * @param entry      audit entry to create
     * @param onBehalfOf one or more of the recipients the delegate acts for, or all of them; null leaves it to
     *                   the server; checked before any request
     * @return true if successful
     */
    public CompletableFuture<Boolean> createAuditEntryAsync(String capsaId, CreateAuditEntryRequest entry,
            OnBehalfOf onBehalfOf) {
        return auditService.createAuditEntryAsync(capsaId, entry, onBehalfOf);
    }


    /** @return current public key info, or null if not set */
    public CompletableFuture<PublicKeyInfo> getCurrentPublicKeyAsync() {
        return accountService.getCurrentPublicKeyAsync();
    }

    /**
     * Register a public key bundle as this party's key, replacing the current one.
     *
     * @param publicKeyBundle the public key bundle from {@link #generateKeyBundle()}
     * @param fingerprint     its fingerprint ({@code publicKeyFingerprint} from {@link #generateKeyBundle()})
     * @param reason          optional rotation reason
     */
    public CompletableFuture<PublicKeyInfo> addPublicKeyAsync(PublicKeyBundle publicKeyBundle, String fingerprint,
            String reason) {
        return accountService.addPublicKeyAsync(publicKeyBundle, fingerprint, reason);
    }

    /** @return keys this party rotated away from, newest first (the current key is not included) */
    public CompletableFuture<KeyHistoryEntry[]> getKeyHistoryAsync() {
        return accountService.getKeyHistoryAsync();
    }

    /**
     * Generate a new key bundle, register it, and switch to it. The whole bundle is replaced. The earlier
     * private key bundle is kept by this client for capsas already received; store the new private key
     * bundle and keep the earlier one, because no capsa is re-wrapped.
     *
     * @return new key bundle and updated server info
     */
    public CompletableFuture<KeyRotationResult> rotateKeyAsync() {
        return rotateKeyAsync(null);
    }

    /**
     * Rotate keys, handing the new key bundle to the caller to store before it is registered.
     *
     * @param onKeyBundleGenerated receives the new key bundle before the request; if it throws, nothing is sent
     * @return new key bundle and updated server info
     */
    public CompletableFuture<KeyRotationResult> rotateKeyAsync(Consumer<GeneratedKeyBundle> onKeyBundleGenerated) {
        return rotateKeyAsync(onKeyBundleGenerated, null);
    }

    /**
     * Rotate keys with a reason recorded in key history.
     *
     * @param onKeyBundleGenerated receives the new key bundle before the request, may be null
     * @param reason               rotation reason, may be null
     * @return new key bundle and updated server info
     */
    public CompletableFuture<KeyRotationResult> rotateKeyAsync(Consumer<GeneratedKeyBundle> onKeyBundleGenerated,
            String reason) {
        return accountService.rotateKeyAsync(onKeyBundleGenerated, reason).thenApply(result -> {
            LoadedPrivateKeyBundle newKey = loadUsablePrivateKey(result.getKeyBundle().getPrivateKeyBundle());
            // The earlier key stays in use as a previous key: received capsas are never re-wrapped
            LoadedPrivateKeyBundle oldKey = creatorPrivateKey;
            if (oldKey != null && !oldKey.getFingerprint().equals(newKey.getFingerprint())) {
                rememberPreviousKey(oldKey);
            }
            creatorPrivateKey = newKey;
            capsaCache.clearAll();
            return result;
        });
    }


    public CompletableFuture<SystemLimits> getLimitsAsync() {
        return limitsService.getLimitsAsync();
    }

    /**
     * Generate a key bundle for a party: the public key bundle to register with
     * {@link #addPublicKeyAsync} and the private key bundle text to store securely and pass to
     * {@link #setPrivateKey}. Every key in it is generated for this bundle; never assemble a bundle from
     * existing keys.
     *
     * @return the new key bundle
     */
    public static GeneratedKeyBundle generateKeyBundle() {
        return KeyGenerator.generateKeyBundle();
    }

    /**
     * Generate a key bundle on a separate thread.
     *
     * @return the new key bundle
     */
    public static CompletableFuture<GeneratedKeyBundle> generateKeyBundleAsync() {
        return KeyGenerator.generateKeyBundleAsync();
    }

    /** Securely clear all cached master keys. */
    public void clearCache() {
        capsaCache.clearAll();
        limitsService.clearCache();
    }

    /** Log out (blocking, errors ignored), clear tokens and keys, and release resources. */
    @Override
    public void close() {
        if (disposed) {
            return;
        }
        disposed = true;
        capsaCache.clearAll();
        inFlightCapsaFetches.clear();
        creatorId = null;
        // The seeds and scalars this client holds are overwritten, not only dropped
        LoadedPrivateKeyBundle current = creatorPrivateKey;
        if (current != null) {
            current.zero();
        }
        for (LoadedPrivateKeyBundle key : previousPrivateKeys) {
            key.zero();
        }
        creatorPrivateKey = null;
        previousPrivateKeys.clear();
        try {
            authService.logoutAsync().join();
        } catch (RuntimeException ignored) {
        }
        authService.clearTokens();
        capsaCache.close();
        concurrencyConfig.shutdown();
    }
}
