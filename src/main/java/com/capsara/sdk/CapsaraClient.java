package com.capsara.sdk;

import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.access.SdkAccess;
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
import com.capsara.sdk.internal.http.EnvironmentProxySelector;
import com.capsara.sdk.internal.http.HttpClientFactory;
import com.capsara.sdk.internal.http.HttpRetry;
import com.capsara.sdk.internal.services.AccountService;
import com.capsara.sdk.internal.services.AuditService;
import com.capsara.sdk.internal.services.AuthService;
import com.capsara.sdk.internal.services.CapsaService;
import com.capsara.sdk.internal.services.DownloadItem;
import com.capsara.sdk.internal.services.DownloadService;
import com.capsara.sdk.internal.services.KeyService;
import com.capsara.sdk.internal.services.LimitsService;
import com.capsara.sdk.internal.services.TokenRefreshingHttpClient;
import com.capsara.sdk.internal.services.UploadService;
import com.capsara.sdk.internal.utils.Arguments;
import com.capsara.sdk.internal.utils.CapsaIds;
import com.capsara.sdk.internal.utils.OnBehalfOfWire;
import com.capsara.sdk.internal.SdkLogger;
import com.capsara.sdk.internal.SdkVersion;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.AuthResponse;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.CapsaListResponse;
import com.capsara.sdk.models.CapsaVerification;
import com.capsara.sdk.models.CapsaWithFiles;
import com.capsara.sdk.models.CreateAuditEntryRequest;
import com.capsara.sdk.models.CreateAuditEntryResponse;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.DecryptedFileInfo;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.FailedFile;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.GetAuditEntriesFilters;
import com.capsara.sdk.models.GetAuditEntriesResponse;
import com.capsara.sdk.models.KeyHistoryEntry;
import com.capsara.sdk.models.KeyRotationResult;
import com.capsara.sdk.models.OnBehalfOf;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.PublicKeyInfo;
import com.capsara.sdk.models.RotateKeyOptions;
import com.capsara.sdk.models.SendResult;
import com.capsara.sdk.models.SystemLimits;
import com.capsara.sdk.models.VerifyCapsaOptions;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Primary interface for zero-knowledge encrypted file sharing. */
public final class CapsaraClient implements AutoCloseable {

    /** Message of the VALIDATION_ERROR for a base URL that cannot be used; the same text in every SDK. */
    private static final String INVALID_BASE_URL_MESSAGE = "baseUrl must be an absolute http or https URL.";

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
     * @throws CapsaraException VALIDATION_ERROR for an empty or invalid base URL; a user agent or an access
     *     token with a character outside printable ASCII; a proxy variable of the environment that is not an http URL
     *     with a host name (reason INVALID_PROXY); a connect, API, download or upload timeout that is not above
     *     zero; a negative retry count; a base or maximum retry delay that is not above zero; or a maximum
     *     retry delay below the base delay
     */
    public CapsaraClient(String baseUrl, CapsaraClientOptions options) {
        Arguments.require("baseUrl", baseUrl);
        baseUrl = checkedBaseUrl(baseUrl);
        this.baseUrl = baseUrl;
        this.options = options != null ? options : new CapsaraClientOptions();
        // Copies, checked once: the caller may change its own config objects later
        final HttpTimeoutConfig timeout = this.options.getTimeout() == null ? null : this.options.getTimeout().copy();
        final RetryConfig retry = this.options.getRetry() == null ? null : this.options.getRetry().copy();
        SdkVersion.requireValidSuffix(this.options.getUserAgent());
        SdkVersion.requireValidAccessToken(this.options.getAccessToken());
        // A proxy variable the SDK cannot use is refused now, not at the first request
        EnvironmentProxySelector.fromEnvironment();
        checkTimeoutsAndRetry(timeout, retry);
        checkSizes(this.options);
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
        String userAgent = buildUserAgent(this.options.getUserAgent());
        this.logger = SdkLogger.of(this.options.getLogger(), retry != null && retry.isEnableLogging(),
                retry == null ? null : retry.getLogger());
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
        this.uploadService.setLimitsRefresher(() -> {
            limitsService.clearCache();
            return limitsService.getLimitsAsync().join();
        });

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
            throw SdkAccess.errors().fromSuite(e, null);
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
        CapsaraException missing = Arguments.problem("credentials", credentials);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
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
        Arguments.require("privateKey", privateKey);
        LoadedPrivateKeyBundle replaced = this.creatorPrivateKey;
        this.creatorPrivateKey = loadUsablePrivateKey(privateKey);
        // Builders and calls in flight work on copies, so only the client's own copy is overwritten
        if (replaced != null) {
            replaced.zero();
        }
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
        Arguments.require("privateKey", privateKey);
        rememberPreviousKey(loadUsablePrivateKey(privateKey));
    }

    /**
     * Add several earlier private key bundles at once, as {@link #addPreviousPrivateKey(String)} does for one.
     * Every bundle is checked before any is kept.
     *
     * @param privateKeys the earlier private key bundle texts
     * @throws com.capsara.sdk.exceptions.CapsaraException INVALID_PRIVATE_KEY if any is not a valid private
     *         key bundle; none is then added
     */
    public void addPreviousPrivateKeys(String... privateKeys) {
        Arguments.require("privateKeys", privateKeys);
        List<LoadedPrivateKeyBundle> loaded = new ArrayList<>();
        for (String privateKey : privateKeys) {
            loaded.add(loadUsablePrivateKey(privateKey));
        }
        for (LoadedPrivateKeyBundle bundle : loaded) {
            rememberPreviousKey(bundle);
        }
    }

    /**
     * Refuses timeouts and retry values no request could run under, at construction, so the HTTP client
     * never meets them: a connect, API, download or upload timeout that is not above zero, a negative
     * retry count, a base or maximum retry delay that is not above zero, or a maximum delay below the
     * base delay.
     */
    /** Refuses a batch size, cache lifetime or decompressed size that is not above zero, when it is set. */
    private static void checkSizes(CapsaraClientOptions options) {
        if (options.getMaxBatchSize() <= 0) {
            throw invalidOption("INVALID_BATCH_SIZE", "The maximum batch size must be above zero.");
        }
        Duration cacheTtl = options.getCacheTTL();
        if (cacheTtl != null && (cacheTtl.isZero() || cacheTtl.isNegative())) {
            throw invalidOption("INVALID_CACHE_TTL", "The cache lifetime must be above zero.");
        }
        Long decompressed = options.getMaxDecompressedSize();
        if (decompressed != null && decompressed <= 0) {
            throw invalidOption("INVALID_DECOMPRESSED_SIZE", "The maximum decompressed size must be above zero.");
        }
    }

    private static void checkTimeoutsAndRetry(HttpTimeoutConfig timeout, RetryConfig retry) {
        HttpTimeoutConfig timeouts = timeout != null ? timeout : HttpTimeoutConfig.defaults();
        requireTimeout("connect", timeouts.getConnectTimeout());
        requireTimeout("API", timeouts.getApiTimeout());
        requireTimeout("download", timeouts.getDownloadTimeout());
        requireTimeout("upload", timeouts.getUploadTimeout());
        RetryConfig retries = retry != null ? retry : RetryConfig.defaults();
        if (retries.getMaxRetries() < 0) {
            throw invalidOption("INVALID_RETRY_COUNT", "The retry count must not be negative.");
        }
        if (!isAboveZero(retries.getBaseDelay())) {
            throw invalidOption("INVALID_RETRY_DELAY", "The base retry delay must be above zero.");
        }
        if (!isAboveZero(retries.getMaxDelay())) {
            throw invalidOption("INVALID_RETRY_DELAY", "The maximum retry delay must be above zero.");
        }
        if (retries.getMaxDelay().compareTo(retries.getBaseDelay()) < 0) {
            throw invalidOption("RETRY_DELAY_RANGE",
                    "The maximum retry delay must not be below the base retry delay.");
        }
    }

    private static void requireTimeout(String name, Duration value) {
        if (!isAboveZero(value)) {
            throw invalidOption("INVALID_TIMEOUT", "The " + name + " timeout must be above zero.");
        }
    }

    private static boolean isAboveZero(Duration value) {
        return value != null && !value.isZero() && !value.isNegative();
    }

    /** VALIDATION_ERROR, status 0, with the specific cause in {@code details.reason}. */
    private static CapsaraException invalidOption(String reason, String message) {
        return CapsaraException.validationError(message, Map.of("reason", reason));
    }

    /** The base URL every request is made against: an absolute http or https URL, without trailing slashes. */
    private static String checkedBaseUrl(String baseUrl) {
        String trimmed = baseUrl == null ? "" : baseUrl.replaceAll("/+$", "");
        boolean usable;
        try {
            URI uri = new URI(trimmed);
            usable = ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
                    // A host Java's HTTP client can reach: java.net.URI reads none from a name with an underscore,
                    // and the client refuses such a URI on every request
                    && uri.getHost() != null && !uri.getHost().isEmpty();
        } catch (URISyntaxException e) {
            usable = false;
        }
        if (!usable) {
            throw CapsaraException.validationError(INVALID_BASE_URL_MESSAGE, null);
        }
        return trimmed;
    }


    /** @return new CapsaBuilder configured with current identity and server limits */
    public CompletableFuture<CapsaBuilder> createCapsaBuilderAsync() {
        if (creatorId == null) {
            return CompletableFuture.failedFuture(CapsaraException.notLoggedIn());
        }
        LoadedPrivateKeyBundle held = creatorPrivateKey;
        if (held == null) {
            return CompletableFuture.failedFuture(CapsaraException.missingPrivateKey());
        }

        // A copy taken now, so that replacing the client's key before the limits arrive does not reach the
        // builder; the builder keeps a copy of its own, and this one is overwritten once it has it
        LoadedPrivateKeyBundle key = held.copy();
        String creator = creatorId;
        return getLimitsAsync().handle((limits, error) -> {
            try {
                if (error != null) {
                    throw error instanceof CompletionException ? (CompletionException) error
                            : new CompletionException(error);
                }
                return SdkAccess.builders().create(creator, key, limits);
            } finally {
                key.zero();
            }
        });
    }

    /**
     * @param builders array of CapsaBuilder instances
     * @return send result with success/failure counts
     */
    public CompletableFuture<SendResult> sendCapsasAsync(CapsaBuilder[] builders) {
        CapsaraException missing = Arguments.problem("builders", builders);
        if (missing == null) {
            missing = UploadService.missingBuilder(builders);
        }
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        if (creatorId == null) {
            return CompletableFuture.failedFuture(CapsaraException.notLoggedIn());
        }

        return uploadService.sendCapsasAsync(builders, creatorId);
    }

    /**
     * Get a capsa as the server stores it, encrypted, without verifying it. Use {@link #getCapsaAsync(String)}
     * to read a capsa.
     *
     * @param capsaId capsa ID
     * @return the capsa record
     */
    public CompletableFuture<Capsa> getCapsaRawAsync(String capsaId) {
        CapsaraException missing = Arguments.problem("capsaId", capsaId);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        return capsaService.getCapsaAsync(capsaId);
    }

    /**
     * Get a capsa as the server stores it, for a delegate that says whom it fetches it for.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf one or more of the recipients the delegate acts for on this capsa, or all of them;
     *                   null leaves it to the server
     * @return the capsa record
     */
    public CompletableFuture<Capsa> getCapsaRawAsync(String capsaId, OnBehalfOf onBehalfOf) {
        CapsaraException missing = Arguments.problem("capsaId", capsaId);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        return capsaService.getCapsaAsync(capsaId, onBehalfOf);
    }

    /**
     * Fetch, verify and decrypt a capsa; concurrent requests for one capsaId are deduplicated.
     *
     * @param capsaId capsa ID
     * @return decrypted capsa
     */
    public CompletableFuture<DecryptedCapsa> getCapsaAsync(String capsaId) {
        return getCapsaAsync(capsaId, null);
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
    public CompletableFuture<DecryptedCapsa> getCapsaAsync(String capsaId, OnBehalfOf onBehalfOf) {
        CapsaraException idProblem = Arguments.problem("capsaId", capsaId);
        if (idProblem == null) {
            idProblem = CapsaIds.capsaIdProblem(capsaId);
        }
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
     * Fetch, verify and decrypt a capsa. Kept for 3.1 code.
     *
     * @param capsaId capsa ID
     * @return decrypted capsa
     * @deprecated use {@link #getCapsaAsync(String)}, which returns the decrypted capsa in every SDK
     */
    @Deprecated
    public CompletableFuture<DecryptedCapsa> getDecryptedCapsaAsync(String capsaId) {
        CapsaraException missing = Arguments.problem("capsaId", capsaId);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        return getCapsaAsync(capsaId, null);
    }

    /**
     * Fetch, verify and decrypt a capsa for a delegate. Kept for 3.1 code.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf whom this open is for, or null
     * @return decrypted capsa
     * @deprecated use {@link #getCapsaAsync(String, OnBehalfOf)}, which returns the decrypted capsa in every SDK
     */
    @Deprecated
    public CompletableFuture<DecryptedCapsa> getDecryptedCapsaAsync(String capsaId, OnBehalfOf onBehalfOf) {
        CapsaraException missing = Arguments.problem("capsaId", capsaId);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        return getCapsaAsync(capsaId, onBehalfOf);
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
        // The call works on copies taken now, overwritten when it ends; the key is read once, since a close
        // on another thread may clear it after getCapsaAsync looked
        LoadedPrivateKeyBundle held = creatorPrivateKey;
        if (held == null) {
            return CompletableFuture.failedFuture(CapsaraException.missingPrivateKey());
        }
        LoadedPrivateKeyBundle current = held.copy();
        List<LoadedPrivateKeyBundle> previous = new ArrayList<>();
        for (LoadedPrivateKeyBundle key : previousPrivateKeys) {
            previous.add(key.copy());
        }
        PrivateKeyRing keys = new PrivateKeyRing(current, previous);
        String partyId = creatorId;
        // A clear, logout, key rotation or close while the fetch is in flight keeps its key out of the cache
        long generation = capsaCache.generation();
        // A fetched capsa is never treated as a local one: it must carry its keychain digests, and it
        // must be the capsa that was asked for
        return capsaService.fetchCapsaAsync(capsaId, onBehalfOf)
                .thenApply(fetched -> {
                    DecryptedCapsa decrypted = CapsaDecryptor.decrypt(fetched.getCapsa(), keys, capsaId, partyId,
                            false);
                    SdkAccess.results().setOnBehalfOf(decrypted, fetched.getRecordedFor());
                    cacheDecryptedCapsa(capsaId, decrypted, generation);
                    return decrypted;
                })
                .whenComplete((result, error) -> {
                    current.zero();
                    for (LoadedPrivateKeyBundle key : previous) {
                        key.zero();
                    }
                });
    }

    /**
     * Fetch, verify and decrypt a capsa, then download and decrypt every file, with one request for the capsa and
     * its download links. Every file of this one capsa is held in memory when the future completes.
     *
     * @param capsaId capsa ID
     * @return the capsa and its files; see {@link #getCapsaWithFilesAsync(String, OnBehalfOf)}
     */
    public CompletableFuture<CapsaWithFiles> getCapsaWithFilesAsync(String capsaId) {
        return getCapsaWithFilesAsync(capsaId, null);
    }

    /**
     * Fetch, verify and decrypt a capsa, then download and decrypt every file, with one request for the capsa and
     * its download links. Every file of this one capsa is held in memory when the future completes.
     *
     * <p>The server records the open and a download of every file it gives a link for, in the same write, whether
     * or not the download then succeeds. A file that cannot be had is listed in
     * {@link CapsaWithFiles#getFailedFiles()} with its code instead of failing the call: FILE_EXPIRED for a file
     * past its own expiry, FILE_HASH_MISMATCH or DOWNLOAD_FAILED for bytes that are not the signed ones or cannot
     * be fetched or decrypted. Fetch one again with {@link #downloadFileAsync(String, String, OnBehalfOf)}; the
     * capsa's keys are kept, so that needs no second open. A delegate may say whom it opens the capsa for, as for
     * {@link #getCapsaAsync(String, OnBehalfOf)}.
     *
     * @param capsaId    capsa ID
     * @param onBehalfOf whom this open is for, or null; checked before any request
     * @return the capsa and its files; fails as {@link #getCapsaAsync(String, OnBehalfOf)} does when the capsa
     *     itself cannot be opened
     */
    public CompletableFuture<CapsaWithFiles> getCapsaWithFilesAsync(String capsaId, OnBehalfOf onBehalfOf) {
        CapsaraException idProblem = Arguments.problem("capsaId", capsaId);
        if (idProblem == null) {
            idProblem = CapsaIds.capsaIdProblem(capsaId);
        }
        if (idProblem == null) {
            idProblem = OnBehalfOfWire.problem(onBehalfOf);
        }
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        LoadedPrivateKeyBundle held = creatorPrivateKey;
        if (held == null) {
            return CompletableFuture.failedFuture(CapsaraException.missingPrivateKey());
        }
        LoadedPrivateKeyBundle current = held.copy();
        List<LoadedPrivateKeyBundle> previous = new ArrayList<>();
        for (LoadedPrivateKeyBundle key : previousPrivateKeys) {
            previous.add(key.copy());
        }
        PrivateKeyRing keys = new PrivateKeyRing(current, previous);
        String partyId = creatorId;
        long generation = capsaCache.generation();
        return capsaService.fetchCapsaWithDownloadsAsync(capsaId, onBehalfOf)
                .thenApply(fetched -> {
                    DecryptedCapsa decrypted = CapsaDecryptor.decrypt(fetched.getCapsa(), keys, capsaId, partyId,
                            false);
                    SdkAccess.results().setOnBehalfOf(decrypted, fetched.getRecordedFor());
                    cacheDecryptedCapsa(capsaId, decrypted, generation);
                    return new Object[] {decrypted, fetched.getDownloads()};
                })
                .whenComplete((result, error) -> {
                    current.zero();
                    for (LoadedPrivateKeyBundle key : previous) {
                        key.zero();
                    }
                })
                .thenCompose(opened -> {
                    DecryptedCapsa decrypted = (DecryptedCapsa) opened[0];
                    @SuppressWarnings("unchecked")
                    List<DownloadItem> items = (List<DownloadItem>) opened[1];
                    return downloadEach(capsaId, decrypted, items);
                });
    }

    /** Download and decrypt the files of an opened capsa one at a time, listing each that fails. */
    private CompletableFuture<CapsaWithFiles> downloadEach(String capsaId, DecryptedCapsa decrypted,
            List<DownloadItem> items) {
        // The downloads work on their own copy of the master key
        byte[] masterKey = SdkAccess.results().masterKey(decrypted).clone();
        Map<String, CachedFileMetadata> metadataById = new java.util.HashMap<>();
        for (EncryptedFile file : decrypted.getFiles()) {
            metadataById.put(file.getFileId(), CachedFileMetadata.from(file));
        }
        List<DecryptedFileResult> files = new ArrayList<>();
        List<FailedFile> failedFiles = new ArrayList<>();
        CompletableFuture<Void> chain = CompletableFuture.completedFuture(null);
        for (DownloadItem item : items) {
            chain = chain.thenCompose(ignored -> {
                if (item.getErrorCode() != null) {
                    failedFiles.add(SdkAccess.results().failedFile(item.getFileId(), item.getErrorCode(),
                            item.getErrorMessage()));
                    return CompletableFuture.completedFuture(null);
                }
                CachedFileMetadata metadata = metadataById.get(item.getFileId());
                return decryptDownload(downloadService.downloadFromLinkAsync(capsaId, item.getFileId(),
                        item.getDownloadUrl(), metadata.getSize()), capsaId, masterKey.clone(), metadata,
                        maxDecompressedSize)
                        .handle((file, error) -> {
                            if (error == null) {
                                SdkAccess.results().setOnBehalfOf(file, decrypted.getOnBehalfOf());
                                files.add(file);
                                return null;
                            }
                            Throwable cause = HttpRetry.unwrap(error);
                            if (!(cause instanceof CapsaraException)) {
                                throw new CompletionException(cause);
                            }
                            CapsaraException failure = (CapsaraException) cause;
                            failedFiles.add(SdkAccess.results().failedFile(item.getFileId(), failure.getCode(),
                                    failure.getMessage()));
                            return null;
                        });
            });
        }
        return chain
                .whenComplete((ignored, error) -> SecureMemory.clear(masterKey))
                .thenApply(ignored -> SdkAccess.results().capsaWithFiles(decrypted, files, failedFiles));
    }

    private void cacheDecryptedCapsa(String capsaId, DecryptedCapsa decrypted, long generation) {
        byte[] masterKey = SdkAccess.results().masterKey(decrypted);
        CachedFileMetadata[] cachedFiles = new CachedFileMetadata[decrypted.getFiles().length];

        for (int i = 0; i < decrypted.getFiles().length; i++) {
            cachedFiles[i] = CachedFileMetadata.from(decrypted.getFiles()[i]);
        }

        capsaCache.setIfCurrent(capsaId, masterKey, cachedFiles, generation);
    }

    /** @param filters query filters */
    public CompletableFuture<CapsaListResponse> listCapsasAsync(CapsaListFilters filters) {
        return capsaService.listCapsasAsync(filters);
    }

    /** Soft delete a capsa. */
    public CompletableFuture<Void> deleteCapsaAsync(String capsaId) {
        CapsaraException idProblem = Arguments.problem("capsaId", capsaId);
        if (idProblem == null) {
            idProblem = CapsaIds.capsaIdProblem(capsaId);
        }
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
     * {@code onBehalfOf}, as for {@link #getCapsaAsync(String, OnBehalfOf)}; the same value is used when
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
        CapsaraException idProblem = downloadArgumentProblem(capsaId, fileId, onBehalfOf);
        if (idProblem != null) {
            return CompletableFuture.failedFuture(idProblem);
        }
        if (!capsaCache.contains(capsaId, fileId)) {
            return getCapsaAsync(capsaId, onBehalfOf)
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
        CompletableFuture<DownloadService.Downloaded> download = downloadService.downloadEncryptedFileRecordedAsync(
                capsaId, fileId, cachedFile.getSize(), onBehalfOf);
        return decryptDownload(download.thenApply(DownloadService.Downloaded::getData),
                capsaId, masterKey, cachedFile, maxDecompressedSize)
                .thenCombine(download, (file, downloaded) -> {
                    SdkAccess.results().setOnBehalfOf(file, downloaded.getRecordedFor());
                    return file;
                });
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
                    SdkAccess.results().setFileId(result, file.getFileId());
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
     * Download and decrypt a file and write it to a stream (left open). The whole file is checked against its
     * signed hash and decrypted before a byte is written.
     *
     * @param capsaId     capsa ID
     * @param fileId      file ID
     * @param destination the stream the file is written to
     * @return everything {@link #downloadFileAsync(String, String)} returns but the bytes
     */
    public CompletableFuture<DecryptedFileInfo> downloadFileToAsync(String capsaId, String fileId,
            OutputStream destination) {
        return downloadFileToAsync(capsaId, fileId, destination, null);
    }

    /**
     * Download a file to a stream, for a delegate that says whom it downloads the file for, as for
     * {@link #getCapsaAsync(String, OnBehalfOf)}.
     *
     * @param capsaId     capsa ID
     * @param fileId      file ID
     * @param destination the stream the file is written to
     * @param onBehalfOf  whom this download is for, or null; checked before any request
     * @return everything {@link #downloadFileAsync(String, String)} returns but the bytes; VALIDATION_ERROR for
     *     a null destination, and an {@link UncheckedIOException} when the stream refuses the write
     */
    public CompletableFuture<DecryptedFileInfo> downloadFileToAsync(String capsaId, String fileId,
            OutputStream destination, OnBehalfOf onBehalfOf) {
        // The IDs and onBehalfOf are checked first, then the destination, all before any request is made
        CapsaraException problem = Arguments.problem("capsaId", capsaId, "fileId", fileId,
                "destination", destination);
        if (problem == null) {
            problem = downloadArgumentProblem(capsaId, fileId, onBehalfOf);
        }
        if (problem != null) {
            return CompletableFuture.failedFuture(problem);
        }
        return downloadFileAsync(capsaId, fileId, onBehalfOf).thenApply(file -> {
            // The decrypted bytes are zeroed once written, whether or not the write succeeds
            byte[] data = file.getData();
            try {
                destination.write(data);
                destination.flush();
                return SdkAccess.results().fileInfo(file.getFilename(), file.getSafeFilename(),
                        data.length, file.getOnBehalfOf());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            } finally {
                SecureMemory.clear(data);
            }
        });
    }

    /** The first problem with a download's capsa ID, file ID or onBehalfOf, or null when all three are usable. */
    private static CapsaraException downloadArgumentProblem(String capsaId, String fileId, OnBehalfOf onBehalfOf) {
        CapsaraException problem = Arguments.problem("capsaId", capsaId, "fileId", fileId);
        if (problem == null) {
            problem = CapsaIds.capsaIdProblem(capsaId);
        }
        if (problem == null) {
            problem = CapsaIds.fileIdProblem(fileId);
        }
        if (problem == null) {
            problem = OnBehalfOfWire.problem(onBehalfOf);
        }
        return problem;
    }

    /**
     * @param capsaId capsa ID
     * @param filters query filters
     */
    public CompletableFuture<GetAuditEntriesResponse> getAuditEntriesAsync(String capsaId,
            GetAuditEntriesFilters filters) {
        CapsaraException missing = Arguments.problem("capsaId", capsaId);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        return auditService.getAuditEntriesAsync(capsaId, filters);
    }

    /**
     * Create an audit entry. A delegate says whom the entry is for with
     * {@link CreateAuditEntryRequest#setOnBehalfOf(OnBehalfOf)}; it is checked before any request.
     *
     * @param capsaId capsa ID
     * @param entry   audit entry to create
     * @return the server's answer: whether the entry was written
     */
    public CompletableFuture<CreateAuditEntryResponse> createAuditEntryAsync(String capsaId,
            CreateAuditEntryRequest entry) {
        CapsaraException missing = Arguments.problem("capsaId", capsaId, "entry", entry);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
        return auditService.createAuditEntryAsync(capsaId, entry, entry == null ? null : entry.getOnBehalfOf())
                .thenApply(success -> {
                    CreateAuditEntryResponse response = new CreateAuditEntryResponse();
                    response.setSuccess(Boolean.TRUE.equals(success));
                    return response;
                });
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
        CapsaraException missing = Arguments.problem("publicKeyBundle", publicKeyBundle,
                "fingerprint", fingerprint);
        if (missing != null) {
            return CompletableFuture.failedFuture(missing);
        }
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
     * Rotate keys. {@link RotateKeyOptions#setOnKeyBundleGenerated} receives the new key bundle to store before
     * it is registered (if it throws, nothing is sent), and {@link RotateKeyOptions#setReason} is recorded in
     * key history.
     *
     * @param options the rotation options, may be null
     * @return new key bundle and updated server info
     */
    public CompletableFuture<KeyRotationResult> rotateKeyAsync(RotateKeyOptions options) {
        Consumer<GeneratedKeyBundle> onKeyBundleGenerated = options == null ? null : options.getOnKeyBundleGenerated();
        String reason = options == null ? null : options.getReason();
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

    /**
     * Verify a capsa without decrypting it: that it is the capsa with this ID, and that both creator
     * signatures verify over everything the creator signed. It needs no private key, no login and no
     * connection, so an archived capsa can be checked long after it was received.
     *
     * <p>It takes the capsa as JSON text: keep {@link Capsa#getJson()} of the capsa
     * {@link #getCapsaRawAsync} returned, which is the text the server sent. The text is read as strictly
     * as a capsa from the server: a member name that appears twice is refused.
     *
     * <p>The signatures are checked against the signing keys the capsa carries. To know that those keys
     * are the creator's, pass an expected creator key, or compare the returned creator key fingerprint
     * with the server's attestation: {@code details.attestation.creatorKeyFingerprint} of the capsa's
     * {@code created} audit entry ({@link #getAuditEntriesAsync}).
     *
     * @param capsaJson the JSON text of the capsa
     * @param capsaId   the ID the capsa is expected to have
     * @return what the verification established
     * @throws CapsaraException      VALIDATION_ERROR for a capsa ID that is not one
     * @throws CapsaraCapsaException when the capsa does not verify, with the code of the check that failed;
     *                               INVALID_RESPONSE for text that is not JSON
     */
    public static CapsaVerification verifyCapsa(String capsaJson, String capsaId) {
        Arguments.require("capsaJson", capsaJson, "capsaId", capsaId);
        return CapsaDecryptor.verifyCapsaJson(capsaJson, capsaId, null);
    }

    /**
     * Verify a capsa without decrypting it, expecting a creator key.
     *
     * @param capsaJson the JSON text of the capsa
     * @param capsaId   the ID the capsa is expected to have
     * @param options   the creator key the capsa must have been signed with; may be null
     * @return what the verification established
     * @throws CapsaraException      VALIDATION_ERROR for a capsa ID or an expected fingerprint that is not one
     * @throws CapsaraCapsaException when the capsa does not verify, with the code of the check that failed;
     *                               FINGERPRINT_MISMATCH with the reason CREATOR_KEY_NOT_EXPECTED for a
     *                               capsa signed with another key than the expected one; INVALID_RESPONSE
     *                               for text that is not JSON
     */
    public static CapsaVerification verifyCapsa(String capsaJson, String capsaId, VerifyCapsaOptions options) {
        Arguments.require("capsaJson", capsaJson, "capsaId", capsaId);
        return CapsaDecryptor.verifyCapsaJson(capsaJson, capsaId,
                options == null ? null : options.getExpectedCreatorKey());
    }

    /** Securely clear the cached decrypted capsas (master keys) and the cached system limits. */
    public void clearCache() {
        capsaCache.clearAll();
        limitsService.clearCache();
    }

    /**
     * Log out (blocking, errors ignored), clear tokens and keys, and release resources. A client is not used after
     * close(); a call on it then is a programming error, and what it throws (such as IllegalStateException or
     * RejectedExecutionException) is not a CapsaraException.
     */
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
