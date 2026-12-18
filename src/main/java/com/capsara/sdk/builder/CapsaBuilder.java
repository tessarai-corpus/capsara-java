package com.capsara.sdk.builder;

import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.crypto.AesGcmProvider;
import com.capsara.sdk.internal.crypto.Base64Url;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.CompressionProvider;
import com.capsara.sdk.internal.crypto.Digests;
import com.capsara.sdk.internal.crypto.HashProvider;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyWrap;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.RawPublic;
import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.crypto.SignatureProvider;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.internal.services.KeyService;
import com.capsara.sdk.internal.utils.Arguments;
import com.capsara.sdk.internal.utils.FilenameCheck;
import com.capsara.sdk.internal.utils.IdGenerator;
import com.capsara.sdk.internal.utils.MimetypeLookup;
import com.capsara.sdk.internal.utils.PartyIds;
import com.capsara.sdk.models.CapsaAccessControl;
import com.capsara.sdk.models.CapsaKeychain;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.KeychainEntry;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.RecipientKeyFingerprint;
import com.capsara.sdk.models.SystemLimits;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/** Fluent builder for creating encrypted capsas. Implements AutoCloseable to securely clear the master key. */
public final class CapsaBuilder implements AutoCloseable {

    /** The server's rule for a file transform reference: {@code @partyId/id}; otherwise an http(s) URL. */
    /** Message of a file input with no source; the same text in every SDK. */
    private static final String FILE_SOURCE_MISSING_MESSAGE = "File input must have a path, data or a stream";

    /** Message of the VALIDATION_ERROR for structured data that cannot be serialized when the capsa is built. */
    static final String STRUCTURED_NOT_SERIALIZABLE_MESSAGE = "Cannot serialize structured data.";

    private static final java.util.regex.Pattern TRANSFORM_REFERENCE =
            java.util.regex.Pattern.compile("^@[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$");

    private static final String NO_CONTENT_MESSAGE =
            "This capsa has no content: it needs a file, a subject, a body or structured data.";

    private static final String CREATOR_IS_RECIPIENT_MESSAGE =
            "withoutCreatorAccess() cannot be used when the creator is a recipient: "
                    + "the creator's entry is the recipient's.";

    private static final String INVALID_PERMISSIONS_MESSAGE =
            "Keychain permissions do not match the role of the entry.";

    private static final String INVALID_FILE_EXPIRATION_CODE = "INVALID_FILE_EXPIRATION";

    private static final String NO_RECIPIENT_MESSAGE =
            "Capsa has no recipient. Call addRecipient() with the party this capsa is sent to.";

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    static {
        SdkAccess.register(new BuilderAccess());
    }

    /** The SDK's own access to the builder's constructor and build. */
    private static final class BuilderAccess implements SdkAccess.Builders {
        @Override
        public CapsaBuilder create(String creatorId, LoadedPrivateKeyBundle creatorKey, SystemLimits limits) {
            return new CapsaBuilder(creatorId, creatorKey, limits);
        }

        @Override
        public CompletableFuture<BuiltCapsa> buildAsync(CapsaBuilder builder, PartyKey[] partyKeys) {
            return builder.buildAsync(partyKeys);
        }

        @Override
        public void requireNotReleased(CapsaBuilder builder) {
            builder.throwIfReleased();
        }
    }

    private final String creatorId;
    private final String creatorPrivateKey;
    private final LoadedPrivateKeyBundle creatorKey;
    private final SystemLimits limits;
    private Clock clock = Clock.systemUTC();
    private Supplier<byte[]> ivSource = SecureMemory::generateIv;
    private final List<RecipientConfig> recipients = new ArrayList<>();
    private final List<FileInput> files = new ArrayList<>();
    /** The bytes of each stream input, read once at the first build so that a rebuild uses the same. */
    private final Map<FileInput, byte[]> streamed = new IdentityHashMap<>();
    private final Map<String, Object> structured = new LinkedHashMap<>();
    private CapsaMetadata metadata = new CapsaMetadata();

    private String subject;
    private String body;
    private OffsetDateTime expiresAt;
    private volatile boolean disposed;

    /** The message of any use of a builder after it was released. */
    static final String BUILDER_RELEASED_MESSAGE = "This builder was released and cannot be used: create a new one.";
    private boolean withoutCreatorAccess;

    /**
     * Create a new capsa builder.
     *
     * @param creatorId         creator party ID
     * @param creatorPrivateKey creator's private key bundle text; it is validated when the capsa is built
     * @param limits            system limits for validation (null for defaults)
     */
    CapsaBuilder(String creatorId, String creatorPrivateKey, SystemLimits limits) {
        if (creatorId == null || creatorId.isEmpty()) {
            throw new IllegalArgumentException("Creator ID cannot be null or empty");
        }
        if (creatorPrivateKey == null || creatorPrivateKey.isEmpty()) {
            throw new IllegalArgumentException("Creator private key cannot be null or empty");
        }
        if (creatorId.length() > ServerLimits.MAX_PARTY_ID_LENGTH) {
            throw CapsaraException.validationError(
                    String.format("Party ID (%d chars) exceeds server limit of %d chars.",
                            creatorId.length(), ServerLimits.MAX_PARTY_ID_LENGTH), null);
        }

        this.creatorId = creatorId;
        this.creatorPrivateKey = creatorPrivateKey;
        this.creatorKey = null;
        this.limits = limits != null ? limits : SystemLimits.DEFAULT;
    }

    /**
     * Create a new capsa builder for a creator whose private key bundle is already loaded.
     *
     * @param creatorId  creator party ID
     * @param creatorKey creator's loaded private key bundle; the builder keeps its own copy, which
     *                   {@link #close()} overwrites, and never overwrites this one
     * @param limits     system limits for validation (null for defaults)
     */
    CapsaBuilder(String creatorId, LoadedPrivateKeyBundle creatorKey, SystemLimits limits) {
        if (creatorId == null || creatorId.isEmpty()) {
            throw new IllegalArgumentException("Creator ID cannot be null or empty");
        }
        if (creatorKey == null) {
            throw new IllegalArgumentException("Creator private key cannot be null or empty");
        }
        if (creatorId.length() > ServerLimits.MAX_PARTY_ID_LENGTH) {
            throw CapsaraException.validationError(
                    String.format("Party ID (%d chars) exceeds server limit of %d chars.",
                            creatorId.length(), ServerLimits.MAX_PARTY_ID_LENGTH), null);
        }

        this.creatorId = creatorId;
        this.creatorPrivateKey = null;
        this.creatorKey = creatorKey.copy();
        this.limits = limits != null ? limits : SystemLimits.DEFAULT;
    }

    /** The subject set with {@link #withSubject} (encrypted, only visible to recipients). */
    public String getSubject() {
        return subject;
    }

    /** The body set with {@link #withBody} (encrypted, only visible to recipients). */
    public String getBody() {
        return body;
    }

    /** The structured data set with withStructured (encrypted, only visible to recipients), read-only. */
    public Map<String, Object> getStructured() {
        return Collections.unmodifiableMap(structured);
    }

    /** The unencrypted metadata set with {@link #withMetadata}: a copy, so changing it changes nothing. */
    public CapsaMetadata getMetadata() {
        return copyMetadata(metadata);
    }

    private static CapsaMetadata copyMetadata(CapsaMetadata source) {
        CapsaMetadata copy = new CapsaMetadata();
        copy.setLabel(source.getLabel());
        copy.setNotes(source.getNotes());
        copy.setTags(source.getTags() == null ? null : source.getTags().clone());
        copy.setRelatedPackages(source.getRelatedPackages() == null ? null : source.getRelatedPackages().clone());
        return copy;
    }

    /** The expiration set with {@link #withExpiration}, rounded down to the minute. */
    public OffsetDateTime getExpiresAt() {
        return expiresAt;
    }

    /**
     * Add a recipient to the capsa. Call it again for each further recipient.
     * <p>
     * A capsa is one matter and may go to several recipients. Each recipient's registered
     * delegates are added automatically at send time, so every party on the matter reaches
     * the capsa with its own key. A recipient added twice counts once.
     * <p>
     * The recipient may be the creator itself (a self-send); when the creator is the only
     * recipient, the creator's own delegates are added, acting for the creator.
     *
     * @param partyId recipient party ID
     * @return this builder for chaining
     * @throws CapsaraException VALIDATION_ERROR (reason INVALID_PARTY_ID) if the ID is not 1 to 100 of
     *     A-Z, a-z, 0-9, "_" and "-"
     */
    public CapsaBuilder addRecipient(String partyId) {
        throwIfReleased();
        Arguments.require("partyId", partyId);
        checkRecipientId(partyId);
        for (RecipientConfig existing : recipients) {
            if (existing.getPartyId().equals(partyId)) {
                return this;
            }
        }
        recipients.add(new RecipientConfig(partyId, "read"));
        return this;
    }

    /**
     * Add several recipients at once, in order. The same as calling {@link #addRecipient} for
     * each: a recipient given twice counts once. Nothing is added if any party ID is invalid.
     *
     * @param partyIds recipient party IDs
     * @return this builder for chaining
     * @throws CapsaraException VALIDATION_ERROR (reason INVALID_PARTY_ID) if an ID is not 1 to 100 of
     *     A-Z, a-z, 0-9, "_" and "-"
     */
    public CapsaBuilder addRecipients(String... partyIds) {
        throwIfReleased();
        Arguments.require("partyIds", partyIds);
        return addRecipients(Arrays.asList(partyIds));
    }

    /**
     * Add several recipients at once, in order. The same as calling {@link #addRecipient} for
     * each: a recipient given twice counts once. Nothing is added if any party ID is invalid.
     *
     * @param partyIds recipient party IDs
     * @return this builder for chaining
     * @throws CapsaraException VALIDATION_ERROR (reason INVALID_PARTY_ID) if an ID is not 1 to 100 of
     *     A-Z, a-z, 0-9, "_" and "-"
     */
    public CapsaBuilder addRecipients(Iterable<String> partyIds) {
        throwIfReleased();
        Arguments.require("partyIds", partyIds);
        for (String partyId : partyIds) {
            checkRecipientId(partyId);
        }
        for (String partyId : partyIds) {
            addRecipient(partyId);
        }
        return this;
    }

    /** A recipient's party ID is one the server accepts. */
    private static void checkRecipientId(String partyId) {
        CapsaraException problem = PartyIds.problem(partyId);
        if (problem != null) {
            throw problem;
        }
    }

    /**
     * Add a file.
     * @param input file input configuration
     * @return this builder for chaining
     * @throws CapsaraException VALIDATION_ERROR if the file name contains "/", "\" or control characters, is
     *     empty or only spaces, or is "." or "..", or if the file has no readable source; TOO_MANY_FILES if
     *     the capsa already has the maximum number of files; FILE_TOO_LARGE if the file is over the size limit
     */
    public CapsaBuilder addFile(FileInput input) {
        throwIfReleased();
        Arguments.require("input", input);
        String filenameProblem = FilenameCheck.sendProblem(input.getFilename());
        if (filenameProblem != null) {
            throw CapsaraException.validationError(filenameProblem, null);
        }
        requireWellFormed("The file name", input.getFilename());
        String fieldProblem = fileFieldProblem(input);
        if (fieldProblem != null) {
            throw CapsaraException.validationError(fieldProblem, null);
        }

        if (files.size() >= limits.getMaxFilesPerCapsa()) {
            throw refused("TOO_MANY_FILES", null,
                    String.format("Cannot add file: capsa already has %d files (max: %d)",
                            files.size(), limits.getMaxFilesPerCapsa()));
        }

        // A stream is read when the capsa is built, under the same limit
        if (input.getStream() == null || input.getData() != null || input.getPath() != null) {
            checkFileSize(input.getFilename(), getFileSize(input));
        }

        files.add(input);
        return this;
    }

    /**
     * Add a file from path.
     * @param path file path on disk
     * @return this builder for chaining
     */
    public CapsaBuilder addFile(String path) {
        throwIfReleased();
        return addFile(FileInput.fromPath(path));
    }

    /**
     * Add a file from path with overrides.
     * @param path     file path on disk
     * @param filename filename override (null uses basename)
     * @param mimetype MIME type (null for auto-detect)
     * @return this builder for chaining
     */
    public CapsaBuilder addFile(String path, String filename, String mimetype) {
        throwIfReleased();
        return addFile(FileInput.fromPath(path, filename, mimetype));
    }

    /**
     * Add a file from byte array.
     * @param data     file content
     * @param filename filename
     * @return this builder for chaining
     */
    public CapsaBuilder addFile(byte[] data, String filename) {
        throwIfReleased();
        return addFile(FileInput.fromBytes(data, filename));
    }

    /**
     * Add a file from byte array.
     * @param data     file content
     * @param filename filename
     * @param mimetype MIME type (null for auto-detect)
     * @return this builder for chaining
     */
    public CapsaBuilder addFile(byte[] data, String filename, String mimetype) {
        throwIfReleased();
        return addFile(FileInput.fromBytes(data, filename, mimetype));
    }

    /**
     * Add a file from stream. The stream is read once, to its end, when the capsa is built; it need not
     * support mark or report a length, and it is bounded by the maximum file size.
     * @param stream   input stream (consumed fully)
     * @param filename filename
     * @param mimetype MIME type (null for auto-detect)
     * @return this builder for chaining
     */
    public CapsaBuilder addFile(InputStream stream, String filename, String mimetype) {
        throwIfReleased();
        return addFile(FileInput.fromStream(stream, filename, mimetype));
    }

    /**
     * Add multiple files from paths.
     * @param paths file paths on disk
     * @return this builder for chaining
     */
    public CapsaBuilder addFiles(String... paths) {
        throwIfReleased();
        Arguments.require("paths", paths);
        for (String path : paths) {
            addFile(FileInput.fromPath(path));
        }
        return this;
    }

    /**
     * Add multiple files from paths.
     * @param paths file paths on disk
     * @return this builder for chaining
     */
    public CapsaBuilder addFiles(Iterable<String> paths) {
        throwIfReleased();
        Arguments.require("paths", paths);
        for (String path : paths) {
            addFile(FileInput.fromPath(path));
        }
        return this;
    }

    /**
     * Add multiple files.
     * @param files file inputs
     * @return this builder for chaining
     */
    public CapsaBuilder addFiles(FileInput... files) {
        throwIfReleased();
        Arguments.require("files", files);
        for (FileInput file : files) {
            addFile(file);
        }
        return this;
    }

    /**
     * Add a text file from string content (UTF-8).
     * @param filename filename (e.g., "notes.txt")
     * @param content  text content
     * @return this builder for chaining
     */
    public CapsaBuilder addTextFile(String filename, String content) {
        throwIfReleased();
        Arguments.require("filename", filename, "content", content);
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        return addFile(FileInput.fromBytes(bytes, filename, "text/plain"));
    }

    /**
     * Add a JSON file from an object.
     * @param filename filename (e.g., "data.json")
     * @param data     object to serialize
     * @return this builder for chaining
     */
    public CapsaBuilder addJsonFile(String filename, Object data) {
        throwIfReleased();
        Arguments.require("filename", filename);
        byte[] bytes;
        try {
            bytes = OBJECT_MAPPER.writeValueAsString(data).getBytes(StandardCharsets.UTF_8);
        } catch (JsonProcessingException | RuntimeException e) {
            throw CapsaraException.validationError("Cannot serialize JSON file \"" + filename + "\".", null);
        }
        return addFile(FileInput.fromBytes(bytes, filename, "application/json"));
    }

    /**
     * Set a structured data field (encrypted).
     * @param key   field key
     * @param value field value (must be JSON-serializable)
     * @return this builder for chaining
     */
    public CapsaBuilder withStructured(String key, Object value) {
        throwIfReleased();
        Arguments.require("key", key);
        requireStructuredWellFormed(key, 0);
        // The value sits one container down: the object that holds it is the first
        requireStructuredWellFormed(value, 1);
        structured.put(key, value);
        return this;
    }

    /**
     * Set structured data fields from an object.
     * <p>
     * Structured data is a JSON object on the wire and every receiver refuses anything else, so a
     * value that serializes to an array, string, number, boolean or null is refused here rather
     * than ignored.
     * @param data object with properties to add
     * @return this builder for chaining
     * @throws CapsaraException VALIDATION_ERROR if {@code data} does not serialize to a JSON object
     */
    public CapsaBuilder withStructured(Object data) {
        throwIfReleased();
        Arguments.require("data", data);
        // The depth is checked before anything serializes the value
        requireStructuredDepth(data, 0);
        try {
            String json = OBJECT_MAPPER.writeValueAsString(data);
            JsonNode node = OBJECT_MAPPER.readTree(json);
            if (!node.isObject()) {
                throw CapsaraException.validationError(
                        "Structured data must be a JSON object (not an array, string, number or null).", null);
            }
            requireStructuredWellFormed(node, 0);
            ObjectNode objNode = (ObjectNode) node;
            objNode.fields().forEachRemaining(entry -> {
                structured.put(entry.getKey(), convertJsonNode(entry.getValue()));
            });
        } catch (JsonProcessingException | IllegalArgumentException e) {
            // The cause is not passed on: its text can quote the caller's value
            throw CapsaraException.validationError(STRUCTURED_NOT_SERIALIZABLE_MESSAGE, null);
        }
        return this;
    }

    /**
     * Set structured data from a map.
     * @param data map of structured data
     * @return this builder for chaining
     */
    public CapsaBuilder withStructured(Map<String, Object> data) {
        throwIfReleased();
        Arguments.require("data", data);
        requireStructuredWellFormed(data, 0);
        structured.putAll(data);
        return this;
    }

    /**
     * Set the subject (encrypted).
     * @param subject subject text
     * @return this builder for chaining
     */
    public CapsaBuilder withSubject(String subject) {
        throwIfReleased();
        Arguments.require("subject", subject);
        requireWellFormed("The subject", subject);
        this.subject = subject;
        return this;
    }

    /**
     * Set the body (encrypted).
     * @param body body/message text
     * @return this builder for chaining
     */
    public CapsaBuilder withBody(String body) {
        throwIfReleased();
        Arguments.require("body", body);
        requireWellFormed("The body", body);
        this.body = body;
        return this;
    }

    /**
     * Set the unencrypted metadata (label, tags, notes, related packages). Replaces any metadata set before; the
     * value is copied, so changing it afterwards changes nothing. Its limits are checked when the capsa is built.
     *
     * @param metadata the metadata
     * @return this builder for chaining
     */
    public CapsaBuilder withMetadata(CapsaMetadata metadata) {
        throwIfReleased();
        Arguments.require("metadata", metadata);
        this.metadata = copyMetadata(metadata);
        return this;
    }

    /**
     * Set the expiration, rounded down to the minute. It is checked at once (after now, and no further ahead
     * than the server allows) and checked again when the capsa is sent.
     *
     * @param expiresAt expiration date/time
     * @return this builder for chaining
     * @throws CapsaraException INVALID_EXPIRATION (reason EXPIRATION_IN_PAST) for a date in the past;
     *     EXPIRATION_TOO_FAR for one further ahead than the server allows
     */
    public CapsaBuilder withExpiration(OffsetDateTime expiresAt) {
        throwIfReleased();
        Arguments.require("expiresAt", expiresAt);
        OffsetDateTime rounded = expiresAt.withSecond(0).withNano(0);
        checkCapsaExpiration(rounded);
        this.expiresAt = rounded;
        return this;
    }

    /**
     * Refuses a capsa expiration in the past (INVALID_EXPIRATION, reason EXPIRATION_IN_PAST) or further
     * ahead than the server allows (EXPIRATION_TOO_FAR), with the server's own codes, the same at
     * {@link #withExpiration} and when the capsa is built.
     */
    private void checkCapsaExpiration(OffsetDateTime expiration) {
        final Instant now = clock.instant();
        final double maxDays = maxExpirationDays();
        final Instant latest = latestExpiration(now, maxDays);
        final String days = formatDays(maxDays);
        if (!expiration.toInstant().isAfter(now)) {
            throw refused("INVALID_EXPIRATION", "EXPIRATION_IN_PAST", String.format(
                    "Expiration %s is in the past. Set an expiration after the current time.",
                    formatMillis(expiration)));
        }
        if (expiration.toInstant().isAfter(latest)) {
            throw refused("EXPIRATION_TOO_FAR", null, String.format(
                    "Expiration %s is more than %s days in the future. "
                            + "The latest allowed expiration is %s days from now.",
                    formatMillis(expiration), days, days));
        }
    }

    /** The days ahead a capsa may expire: the server's value, or the fallback when it is not usable. */
    private double maxExpirationDays() {
        double days = limits.getMaxExpirationDays();
        return Double.isFinite(days) && days > 0 ? days : 3650d;
    }

    /**
     * Leave the creator out of the keychain: the capsa still carries the creator's signature, but only the
     * recipient and its delegates can open it, and the creator cannot. The key service's record for the
     * creator is not used for the keychain. A capsa sent to oneself is refused with VALIDATION_ERROR and
     * reason CREATOR_IS_RECIPIENT when it is built.
     *
     * @return this builder for chaining
     */
    public CapsaBuilder withoutCreatorAccess() {
        throwIfReleased();
        this.withoutCreatorAccess = true;
        return this;
    }

    /**
     * Get recipient party IDs for key fetching.
     * @return array of recipient party IDs
     */
    public String[] getRecipientIds() {
        return recipients.stream()
                .map(RecipientConfig::getPartyId)
                .toArray(String[]::new);
    }

    /**
     * Get file count.
     * @return number of files added to this builder
     */
    public int getFileCount() {
        return files.size();
    }

    /**
     * Build the capsa asynchronously.
     * @param partyKeys public key bundles for the creator, the recipient and its delegates (from API)
     * @return CompletableFuture with built capsa ready for upload
     */
    CompletableFuture<BuiltCapsa> buildAsync(PartyKey[] partyKeys) {
        return CompletableFuture.supplyAsync(() -> build(partyKeys));
    }

    /**
     * Build the capsa synchronously.
     * <p>
     * Encrypts all files and text, wraps the master key for each keychain entry,
     * and signs with the creator's private key bundle. A build that could be refused for
     * more than one reason is refused for the first of them in a fixed order: the
     * recipient's permissions, each file's content and media type, the keys, then sizes
     * and initialization vectors.
     *
     * @param partyKeys public key bundles for the creator, the recipient and its delegates (from API);
     *                  other parties in the list are ignored
     * @return built capsa ready for upload
     * @throws CapsaraException BUILD_FAILED with {@code details.reason} when the capsa cannot be built;
     *                          INVALID_PRIVATE_KEY, INVALID_PUBLIC_KEY or FINGERPRINT_MISMATCH with
     *                          {@code details.partyId} for a key bundle the build cannot use
     */
    BuiltCapsa build(PartyKey[] partyKeys) {
        throwIfReleased();
        readStreams();
        return buildWith(partyKeys == null ? new PartyKey[0] : partyKeys);
    }

    private BuiltCapsa buildWith(PartyKey[] partyKeys) {
        if (recipients.isEmpty()) {
            throw refuse("NO_RECIPIENT", NO_RECIPIENT_MESSAGE);
        }
        // Text that is not well-formed Unicode cannot be encoded as UTF-8 without changing it
        requireWellFormed("The subject", subject);
        requireWellFormed("The body", body);
        for (FileInput file : files) {
            requireWellFormed("The file name", file.getFilename());
        }

        if (expiresAt == null) {
            throw refused("VALIDATION_ERROR", "EXPIRATION_REQUIRED",
                    "Expiration is required. Call withExpiration() with the date this capsa should "
                    + "expire, based on how long the record needs to be retained.");
        }

        checkCapsaExpiration(expiresAt);
        final Instant now = clock.instant();
        final double maxDays = maxExpirationDays();
        final Instant latest = latestExpiration(now, maxDays);
        final String days = formatDays(maxDays);

        // No-content guard, after the expiration as the server checks it: files, a subject, a body or
        // structured data
        boolean hasContent = !files.isEmpty()
                || (subject != null && !subject.isEmpty())
                || (body != null && !body.isEmpty())
                || !structured.isEmpty();
        if (!hasContent) {
            throw new CapsaraException(NO_CONTENT_MESSAGE, "NO_CONTENT", 0, null, null);
        }

        // The creator's own entry needs no record: a capsa sent to oneself can be built without one
        // Every recipient needs a record, checked in the order they were added
        for (RecipientConfig recipient : recipients) {
            String recipientId = recipient.getPartyId();
            if (!recipientId.equals(creatorId) && !hasPublicKeyBundle(partyKeys, recipientId)) {
                throw CapsaraCapsaException.recipientKeyNotFound(recipientId);
            }
        }

        // A party appears once in the key service's answer. Records handed to the builder directly are
        // refused the same way, with the repeated ID in details.partyId; neither record is ever picked.
        Set<String> seenParties = new HashSet<>();
        for (PartyKey partyKey : partyKeys) {
            if (partyKey != null && !seenParties.add(partyKey.getId())) {
                throw new CapsaraException(KeyService.INVALID_PARTY_KEYS_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0,
                        Map.of("partyId", partyKey.getId()), null);
            }
        }

        final List<PlannedEntry> plan = planKeychain(partyKeys, recipients);
        // A party key record always states a fingerprint. The key service's reader refuses an answer
        // with a record that does not; a record handed to the builder directly is held to the same
        // rule, and the fingerprint the builder computes is never used in its place.
        for (PlannedEntry entry : plan) {
            if (entry.record != null
                    && (entry.record.getFingerprint() == null || entry.record.getFingerprint().isEmpty())) {
                throw new CapsaraException(KeyService.INVALID_PARTY_KEYS_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0,
                        Map.of("partyId", entry.party), null);
            }
        }

        // No value twice in an entry's permissions or actingFor, before anything is encrypted. The
        // recipients' stated values are looked at as stated, whichever entries they end up on.
        for (RecipientConfig recipient : recipients) {
            if (hasDuplicates(recipient.getPermissions()) || hasDuplicates(recipient.getActingFor())) {
                throw CapsaraException.validationError(Suite.DUPLICATE_VALUE_MESSAGE, null);
            }
        }
        for (PlannedEntry entry : plan) {
            if (Suite.hasDuplicate(Arrays.asList(entry.permissions))
                    || (entry.actingFor != null && Suite.hasDuplicate(Arrays.asList(entry.actingFor)))) {
                throw CapsaraException.validationError(Suite.DUPLICATE_VALUE_MESSAGE, null);
            }
        }
        // The permissions stated for each recipient have the content of its role. A valid set is ignored for a
        // recipient that is the creator, whose entry carries none.
        final boolean selfSend = isSelfSend();
        for (RecipientConfig recipient : recipients) {
            if (!hasRolePermissions(recipient, selfSend)) {
                throw new CapsaraException(INVALID_PERMISSIONS_MESSAGE, "INVALID_PERMISSIONS", 0, null, null);
            }
        }
        // When the creator is a recipient, its entry is the recipient's: there is no one to leave the
        // creator out for
        if (withoutCreatorAccess && recipients.stream().anyMatch(r -> r.getPartyId().equals(creatorId))) {
            throw new CapsaraException(CREATOR_IS_RECIPIENT_MESSAGE, "VALIDATION_ERROR", 0,
                    Map.of("reason", "CREATOR_IS_RECIPIENT"), null);
        }
        if (plan.size() > ServerLimits.MAX_KEYCHAIN_KEYS) {
            throw refused("VALIDATION_ERROR", "TOO_MANY_KEYCHAIN_ENTRIES",
                    String.format("Keychain has %d entries (creator, recipients and delegates), "
                            + "exceeding the server limit of %d.",
                            plan.size(), ServerLimits.MAX_KEYCHAIN_KEYS));
        }

        // Each file in the order given: empty content, then the media type. (A file name that cannot
        // be sent, an empty one included, was refused when the file was added.)
        final List<byte[]> contents = new ArrayList<>();
        final List<String> mimetypes = new ArrayList<>();
        for (FileInput file : files) {
            byte[] fileData = readFileData(file);
            if (fileData.length == 0) {
                throw refused("VALIDATION_ERROR", "EMPTY_FILE",
                        String.format("File \"%s\" is empty", file.getFilename()));
            }
            // An empty media type is an unspecified one: a path is looked up by its file name, and bytes
            // or a stream have no name to look up
            String stated = file.getMimetype();
            if (stated == null || stated.isEmpty()) {
                stated = file.getPath() != null && !file.getPath().isEmpty() && file.getData() == null
                        ? lookupPathMimetype(file.getPath())
                        : MimetypeLookup.DEFAULT_MIMETYPE;
            }
            String mimetype = normalizeMimeType(stated);
            if (mimetype == null) {
                throw refused("VALIDATION_ERROR", "INVALID_MIMETYPE", String.format(
                        "MIME type of \"%s\" is not a valid media type (type/subtype, for example "
                                + "\"application/pdf\").", file.getFilename()));
            }
            contents.add(fileData);
            mimetypes.add(mimetype);
        }

        // The keys: the creator's private key bundle, then the key service's record for the creator,
        // then each other party's bundle in keychain order
        // A bundle loaded from its text for this build is this build's own copy, zeroed when the build ends
        LoadedPrivateKeyBundle loaded = null;
        byte[] masterKey = null;
        try {
            if (creatorKey == null) {
                loaded = loadCreatorKey();
            }
            final LoadedPrivateKeyBundle creatorKeys = creatorKey != null ? creatorKey : loaded;
            // Every build has a master key of its own: it is made here and zeroed when the build ends
            masterKey = SecureMemory.generateMasterKey();
            checkKeys(plan, creatorKeys);
            return encryptAndSign(masterKey, plan, creatorKeys, contents, mimetypes, now, latest, days);
        } finally {
            if (masterKey != null) {
                SecureMemory.clear(masterKey);
            }
            if (loaded != null) {
                loaded.zero();
            }
        }
    }

    /** Whether the only recipient is the creator. */
    private boolean isSelfSend() {
        return recipients.size() == 1 && recipients.get(0).getPartyId().equals(creatorId);
    }

    private static boolean hasDuplicates(String[] values) {
        return values != null && Suite.hasDuplicate(Arrays.asList(values));
    }

    /**
     * Whether the permissions given for the recipient are exactly those of a recipient's role: read for a
     * recipient with a key, none for a delegated recipient, and the delegate permission alone where the
     * entry acts for another party. A capsa sent to oneself states read and nothing else, and the creator's
     * entry then ignores it. Their order does not matter.
     */
    private boolean hasRolePermissions(RecipientConfig recipient, boolean selfSend) {
        Set<String> given = new HashSet<>(Arrays.asList(
                recipient.getPermissions() != null ? recipient.getPermissions() : new String[0]));
        if (recipient.getActingFor() != null && recipient.getActingFor().length > 0) {
            return given.equals(Set.of("delegate"));
        }
        if (selfSend) {
            return given.equals(Set.of("read"));
        }
        return given.isEmpty() || given.equals(Set.of("read"));
    }

    private LoadedPrivateKeyBundle loadCreatorKey() {
        try {
            return KeyBundles.loadPrivateBundle(creatorPrivateKey);
        } catch (SuiteException e) {
            throw SdkAccess.errors().fromSuite(e, creatorId);
        }
    }

    /** One keychain entry the builder is about to make. */
    private static final class PlannedEntry {
        private final String party;
        /** The key service's record, or null for the creator's own entry when the service returned none. */
        private final PartyKey record;
        private final String[] permissions;
        private final String[] actingFor;
        /** False for a delegated recipient, whose entry carries no key. */
        private final boolean hasKey;
        private RawPublic keys;
        private String fingerprint;

        PlannedEntry(String party, PartyKey record, String[] permissions, String[] actingFor, boolean hasKey) {
            this.party = party;
            this.record = record;
            this.permissions = permissions;
            this.actingFor = actingFor;
            this.hasKey = hasKey;
        }
    }

    /**
     * The keychain entries this capsa will have: the creator, the recipient and each delegate that acts for
     * the recipient, in the order of the records. Every capsa has an entry for its creator: where the
     * records hold none for the creator, that entry comes first.
     */
    private List<PlannedEntry> planKeychain(PartyKey[] partyKeys, List<RecipientConfig> recipientList) {
        // Whom a delegate may act for: the recipients other than the creator, or the creator alone when
        // it sends to itself. The creator's own delegates are not added when it is one of several
        // recipients.
        final List<String> principalIds = new ArrayList<>();
        if (isSelfSend()) {
            principalIds.add(creatorId);
        } else {
            for (RecipientConfig recipient : recipientList) {
                if (!recipient.getPartyId().equals(creatorId)) {
                    principalIds.add(recipient.getPartyId());
                }
            }
        }
        // One record per party: the key service's reader refuses an answer that repeats a party, and
        // records handed to the builder directly are held to the same rule
        Set<String> recordedIds = new HashSet<>();
        for (PartyKey partyKey : partyKeys) {
            if (partyKey != null && partyKey.getId() != null && !recordedIds.add(partyKey.getId())) {
                throw new CapsaraException(KeyService.INVALID_PARTY_KEYS_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0,
                        Map.of("partyId", partyKey.getId()), null);
            }
        }
        List<PlannedEntry> plan = new ArrayList<>();
        boolean creatorRecorded = false;
        for (PartyKey partyKey : partyKeys) {
            creatorRecorded |= partyKey != null && creatorId.equals(partyKey.getId());
        }
        if (!creatorRecorded && !withoutCreatorAccess) {
            plan.add(new PlannedEntry(creatorId, null, new String[0], null, true));
        }
        for (PartyKey partyKey : partyKeys) {
            if (partyKey == null || partyKey.getId() == null) {
                continue;
            }
            // Without creator access the key service's record for the creator is not used at all
            if (withoutCreatorAccess && partyKey.getId().equals(creatorId)) {
                continue;
            }
            boolean isCreator = partyKey.getId().equals(creatorId);
            // Each recipient that registered this party as its delegate, named once, in the order the
            // recipients were added. The creator itself can be such a delegate; its entry is then this
            // one, not a second one.
            List<String> registeredFor = partyKey.getIsDelegate() != null
                    ? Arrays.asList(partyKey.getIsDelegate()) : List.of();
            List<String> acting = new ArrayList<>();
            for (String principalId : principalIds) {
                if (!principalId.equals(partyKey.getId()) && registeredFor.contains(principalId)) {
                    acting.add(principalId);
                }
            }
            RecipientConfig recipient = null;
            for (RecipientConfig candidate : recipientList) {
                if (candidate.getPartyId().equals(partyKey.getId())) {
                    recipient = candidate;
                    break;
                }
            }
            if (isCreator) {
                // The creator's own entry, or its delegate entry when it is a delegate of a recipient
                if (acting.isEmpty()) {
                    plan.add(new PlannedEntry(partyKey.getId(), partyKey, new String[0], null, true));
                } else {
                    plan.add(new PlannedEntry(partyKey.getId(), partyKey, new String[] {"delegate"},
                            acting.toArray(new String[0]), true));
                }
            } else if (recipient != null) {
                // A recipient is written as a recipient, also when it is a delegate of another recipient.
                // A recipient with no permissions is a delegated recipient: its entry has no key.
                String[] permissions = recipient.getPermissions() != null ? recipient.getPermissions() : new String[0];
                plan.add(new PlannedEntry(partyKey.getId(), partyKey, permissions, recipient.getActingFor(),
                        permissions.length > 0));
            } else if (!acting.isEmpty()) {
                plan.add(new PlannedEntry(partyKey.getId(), partyKey, new String[] {"delegate"},
                        acting.toArray(new String[0]), true));
            }
        }
        return plan;
    }

    /**
     * Validates every bundle the capsa will be wrapped to and labels each entry with the fingerprint
     * computed from it, never with one it was told. The creator's record is examined first.
     */
    private void checkKeys(List<PlannedEntry> plan, LoadedPrivateKeyBundle creatorKeys) {
        for (boolean creatorPass : new boolean[] {true, false}) {
            for (PlannedEntry entry : plan) {
                if (entry.party.equals(creatorId) != creatorPass) {
                    continue;
                }
                if (entry.record == null) {
                    // No record for the creator: nothing to compare, and the entry is the creator's own
                    entry.keys = creatorKeys.getPublicKeys();
                    entry.fingerprint = creatorKeys.getFingerprint();
                    continue;
                }
                try {
                    PublicKeyBundle bundle = entry.record.getPublicKeyBundle();
                    KeyBundles.CheckedBundle fetched = KeyBundles.checkPublicBundle(
                            bundle == null ? null : bundle.toMap(), entry.record.getFingerprint());
                    if (!creatorPass) {
                        entry.keys = fetched.getKeys();
                        entry.fingerprint = fetched.getFingerprint();
                        continue;
                    }
                    // SECURITY: the creator's own entry is built from the keys this creator holds, never
                    // from what the server returned for it: a substituted bundle would otherwise receive
                    // the master key under the creator's name. A fetched bundle that is not the
                    // creator's own is refused, and nothing is encrypted.
                    if (!fetched.getFingerprint().equals(creatorKeys.getFingerprint())) {
                        throw new SuiteException(Suite.FINGERPRINT_MISMATCH,
                                "the bundle fetched for the creator is not the creator's own");
                    }
                    entry.keys = creatorKeys.getPublicKeys();
                    entry.fingerprint = creatorKeys.getFingerprint();
                } catch (SuiteException e) {
                    throw SdkAccess.errors().fromSuite(e, entry.party);
                }
            }
        }
    }

    private static AesGcmProvider.EncryptionResult encryptText(String text, byte[] masterKey, byte[] iv) {
        return AesGcmProvider.encrypt(text.getBytes(StandardCharsets.UTF_8), masterKey, iv);
    }

    private BuiltCapsa encryptAndSign(byte[] masterKey, List<PlannedEntry> plan, LoadedPrivateKeyBundle creatorKeys,
            List<byte[]> contents, List<String> mimetypes, Instant now, Instant latest, String days) {
        final String packageId = "capsa_" + IdGenerator.generate(22);
        List<EncryptedFileData> encryptedFiles = new ArrayList<>();
        long totalSize = 0;

        for (int fileIndex = 0; fileIndex < files.size(); fileIndex++) {
            FileInput file = files.get(fileIndex);
            byte[] fileData = contents.get(fileIndex);
            long originalSize = fileData.length;

            // Compress if needed (>= 150 bytes - gzip header breakeven point)
            boolean compressed = false;
            if (file.getCompress() != Boolean.FALSE && CompressionProvider.shouldCompress(originalSize)) {
                CompressionProvider.CompressionResult compressionResult =
                        CompressionProvider.compressIfBeneficial(fileData);
                if (compressionResult.wasCompressed()) {
                    fileData = compressionResult.getData();
                    compressed = true;
                }
            }

            byte[] contentIV = ivSource.get();
            final AesGcmProvider.EncryptionResult contentResult =
                    AesGcmProvider.encrypt(fileData, masterKey, contentIV);

            byte[] filenameIV = ivSource.get();
            AesGcmProvider.EncryptionResult filenameResult = encryptText(file.getFilename(), masterKey, filenameIV);

            String encryptedFilename = Base64Url.encode(filenameResult.getCiphertext());
            if (encryptedFilename.length() > ServerLimits.MAX_ENCRYPTED_FILENAME) {
                throw metadataLimit("FILENAME_TOO_LONG",
                        String.format("Encrypted filename for \"%s...\" (%d chars) exceeds "
                                + "server limit of %d chars. Use a shorter filename.",
                                file.getFilename().substring(
                                        0, Math.min(30, file.getFilename().length())),
                                encryptedFilename.length(), ServerLimits.MAX_ENCRYPTED_FILENAME));
            }

            EncryptedFile fileMetadata = new EncryptedFile();
            fileMetadata.setFileId("file_" + IdGenerator.generate(16) + ".enc");
            fileMetadata.setEncryptedFilename(encryptedFilename);
            fileMetadata.setFilenameIV(Base64Url.encode(filenameIV));
            fileMetadata.setFilenameAuthTag(Base64Url.encode(filenameResult.getAuthTag()));
            fileMetadata.setIv(Base64Url.encode(contentIV));
            fileMetadata.setAuthTag(Base64Url.encode(contentResult.getAuthTag()));
            fileMetadata.setMimetype(mimetypes.get(fileIndex));
            fileMetadata.setSize(contentResult.getCiphertext().length);
            // SHA-256 of the encrypted blob exactly as uploaded: the ciphertext, without the tag
            fileMetadata.setHash(HashProvider.computeHash(contentResult.getCiphertext()));
            fileMetadata.setHashAlgorithm("SHA-256");

            if (compressed) {
                fileMetadata.setCompressed(true);
                fileMetadata.setCompressionAlgorithm("gzip");
                fileMetadata.setOriginalSize(originalSize);
            }

            if (file.getExpiresAt() != null) {
                OffsetDateTime fileExpiresAt = file.getExpiresAt().withSecond(0).withNano(0);
                // INVALID_FILE_EXPIRATION means what it means on the server: a file expiry in the past
                // or later than the capsa's (a format error cannot happen with typed dates)
                if (!fileExpiresAt.toInstant().isAfter(now)) {
                    throw new CapsaraException(String.format(
                            "Expiration for \"%s\" (%s) is in the past. Set an expiration after the current time.",
                            file.getFilename(), formatMillis(fileExpiresAt)), INVALID_FILE_EXPIRATION_CODE, 0,
                            null, null);
                }
                if (fileExpiresAt.toInstant().isAfter(latest)) {
                    throw new CapsaraException(String.format(
                            "Expiration for \"%s\" (%s) is more than %s days in the future. "
                                    + "The latest allowed expiration is %s days from now.",
                            file.getFilename(), formatMillis(fileExpiresAt), days, days),
                            INVALID_FILE_EXPIRATION_CODE, 0, Map.of("reason", "FILE_EXPIRATION_TOO_FAR"), null);
                }
                if (fileExpiresAt.isAfter(expiresAt)) {
                    throw new CapsaraException(String.format(
                            "Expiration for \"%s\" (%s) is after the capsa expires (%s). "
                            + "A file cannot outlive the capsa that carries it.",
                            file.getFilename(), formatMillis(fileExpiresAt), formatMillis(expiresAt)),
                            INVALID_FILE_EXPIRATION_CODE, 0, null, null);
                }
                fileMetadata.setExpiresAt(formatMillis(fileExpiresAt));
            }

            if (file.getTransform() != null && !file.getTransform().isEmpty()) {
                fileMetadata.setTransform(file.getTransform());
            }

            EncryptedFileData encryptedFileData = new EncryptedFileData();
            encryptedFileData.setMetadata(fileMetadata);
            encryptedFileData.setData(contentResult.getCiphertext());
            encryptedFiles.add(encryptedFileData);

            totalSize += contentResult.getCiphertext().length;
        }

        if (totalSize > limits.getMaxTotalSize()) {
            throw refused("ENVELOPE_TOO_LARGE", null,
                    String.format("Total capsa size %d bytes exceeds maximum of %dMB",
                            totalSize, limits.getMaxTotalSize() / 1024 / 1024));
        }

        CapsaUploadData capsaData = new CapsaUploadData();
        capsaData.setPackageId(packageId);
        capsaData.setVersion(Suite.CAPSA_VERSION);
        capsaData.setSuite(Suite.SUITE);
        capsaData.setKeyCommitment(KeyWrap.keyCommitmentOf(masterKey, packageId));
        CapsaAccessControl accessControl = new CapsaAccessControl();
        accessControl.setExpiresAt(formatMillis(expiresAt));
        capsaData.setAccessControl(accessControl);
        capsaData.setFiles(encryptedFiles.stream()
                .map(EncryptedFileData::getMetadata)
                .toArray(EncryptedFile[]::new));

        // An empty text value is omitted: the capsa has none of the field's three members
        if (subject != null && !subject.isEmpty()) {
            byte[] iv = ivSource.get();
            AesGcmProvider.EncryptionResult result = encryptText(subject, masterKey, iv);
            String encryptedSubject = Base64Url.encode(result.getCiphertext());
            if (encryptedSubject.length() > ServerLimits.MAX_ENCRYPTED_SUBJECT) {
                throw metadataLimit("SUBJECT_TOO_LARGE",
                        String.format("Encrypted subject (%d chars) exceeds server "
                                + "limit of %d chars. Reduce subject length.",
                                encryptedSubject.length(), ServerLimits.MAX_ENCRYPTED_SUBJECT));
            }
            capsaData.setEncryptedSubject(encryptedSubject);
            capsaData.setSubjectIV(Base64Url.encode(iv));
            capsaData.setSubjectAuthTag(Base64Url.encode(result.getAuthTag()));
        }

        if (body != null && !body.isEmpty()) {
            byte[] iv = ivSource.get();
            AesGcmProvider.EncryptionResult result = encryptText(body, masterKey, iv);
            String encryptedBody = Base64Url.encode(result.getCiphertext());
            if (encryptedBody.length() > ServerLimits.MAX_ENCRYPTED_BODY) {
                throw capsaJsonTooLarge(
                        String.format("Encrypted body (%d chars) exceeds server limit of %d chars. Reduce body length.",
                                encryptedBody.length(), ServerLimits.MAX_ENCRYPTED_BODY));
            }
            capsaData.setEncryptedBody(encryptedBody);
            capsaData.setBodyIV(Base64Url.encode(iv));
            capsaData.setBodyAuthTag(Base64Url.encode(result.getAuthTag()));
        }

        if (!structured.isEmpty()) {
            String json;
            // A value that changed after it was set is checked for depth again before it is serialized
            requireStructuredDepth(structured, 0);
            try {
                json = OBJECT_MAPPER.writeValueAsString(structured);
            } catch (JsonProcessingException | RuntimeException e) {
                // A value that changed after it was set may no longer serialize; the cause is not passed on
                throw CapsaraException.validationError(STRUCTURED_NOT_SERIALIZABLE_MESSAGE, null);
            }
            byte[] iv = ivSource.get();
            AesGcmProvider.EncryptionResult result = encryptText(json, masterKey, iv);
            String encryptedStructured = Base64Url.encode(result.getCiphertext());
            if (encryptedStructured.length() > ServerLimits.MAX_ENCRYPTED_STRUCTURED) {
                throw capsaJsonTooLarge(
                        String.format("Encrypted structured data (%d chars) exceeds "
                                + "server limit of %d chars. "
                                + "Reduce structured data size.",
                                encryptedStructured.length(),
                                ServerLimits.MAX_ENCRYPTED_STRUCTURED));
            }
            capsaData.setEncryptedStructured(encryptedStructured);
            capsaData.setStructuredIV(Base64Url.encode(iv));
            capsaData.setStructuredAuthTag(Base64Url.encode(result.getAuthTag()));
        }

        if (hasMetadata()) {
            checkMetadata();
            capsaData.setMetadata(copyMetadata(metadata));
        }

        // One keychain entry per planned party. Each entry with a key gets its own encapsulation, with
        // a fresh ephemeral key, and a wrap key bound to this capsa, the party and its bundle.
        List<KeychainEntry> keychainEntries = new ArrayList<>();
        for (PlannedEntry planned : plan) {
            final byte[] keyIV = ivSource.get();
            KeychainEntry entry = new KeychainEntry();
            entry.setParty(planned.party);
            entry.setEncryptedKey("");
            entry.setKemCiphertext("");
            if (planned.hasKey) {
                KeyWrap.Encapsulation kem = KeyWrap.encapsulate(planned.keys);
                byte[] wrapKey = null;
                try {
                    byte[] binding = KeyWrap.wrapBinding(packageId, planned.party, planned.fingerprint);
                    wrapKey = KeyWrap.deriveWrapKey(kem.getSharedSecret(), binding);
                    entry.setEncryptedKey(Base64Url.encode(KeyWrap.wrapMasterKey(wrapKey, keyIV, binding, masterKey)));
                    entry.setKemCiphertext(Base64Url.encode(kem.getKemCiphertext()));
                } finally {
                    Bytes.zero(kem.getSharedSecret());
                    if (wrapKey != null) {
                        Bytes.zero(wrapKey);
                    }
                }
            }
            entry.setIv(Base64Url.encode(keyIV));
            entry.setSalt(Base64Url.encode(SecureMemory.generateRandomBytes(Suite.SALT)));
            entry.setFingerprint(planned.fingerprint);
            entry.setPermissions(planned.permissions);
            entry.setActingFor(planned.actingFor);
            keychainEntries.add(entry);
        }
        CapsaKeychain keychain = new CapsaKeychain();
        keychain.setKeys(keychainEntries.toArray(new KeychainEntry[0]));
        capsaData.setKeychain(keychain);

        // Sizes in range, with a checked sum
        long checkedTotal = 0;
        for (EncryptedFile file : capsaData.getFiles()) {
            boolean inRange = file.getSize() >= 1 && file.getSize() <= Bytes.MAX_SAFE_INTEGER
                    && (file.getOriginalSize() == null
                            || (file.getOriginalSize() >= 1 && file.getOriginalSize() <= Bytes.MAX_SAFE_INTEGER));
            checkedTotal += inRange ? file.getSize() : 0;
            if (!inRange || checkedTotal > Bytes.MAX_SAFE_INTEGER) {
                throw CapsaraException.validationError(Suite.SIZE_MESSAGE, null);
            }
        }

        // What is signed is computed from the capsa exactly as it will be uploaded
        Map<?, ?> unsigned = (Map<?, ?>) StrictJson.parse(serialize(capsaData)).value();

        // SECURITY: every IV in the capsa is distinct, checked over the complete set before signing.
        // The server performs the same check and will reject duplicates.
        if (Digests.hasDuplicateIv(unsigned)) {
            throw refused("DUPLICATE_IV", null,
                    "Duplicate IV detected across capsa fields. "
                    + "This indicates a CSPRNG failure. "
                    + "Do not send this capsa.");
        }

        List<String> entryDigests = new ArrayList<>();
        for (Object entry : (List<?>) ((Map<?, ?>) unsigned.get("keychain")).get("keys")) {
            entryDigests.add(Digests.entryDigest(packageId, creatorId, (Map<?, ?>) entry));
        }
        String canonicalString = Digests.canonicalString(unsigned, packageId, creatorId,
                creatorKeys.getFingerprint(), entryDigests);
        // Both signatures, always both, with the creator's own signing keys
        capsaData.setSignatures(SignatureProvider.sign(canonicalString, creatorKeys));

        long capsaJsonBytes = serialize(capsaData).getBytes(StandardCharsets.UTF_8).length;
        if (capsaJsonBytes > ServerLimits.MAX_JSON_FIELD) {
            throw new CapsaraException(
                    String.format("Capsa metadata (%d bytes) exceeds the server limit of %d bytes per JSON field. "
                            + "Reduce the body, structured data or metadata.",
                            capsaJsonBytes, ServerLimits.MAX_JSON_FIELD),
                    "FIELD_TOO_LARGE", 0, Map.of("reason", "CAPSA_JSON_TOO_LARGE"), null);
        }

        RecipientKeyFingerprint[] fingerprints = keychainEntries.stream()
                .map(entry -> new RecipientKeyFingerprint(entry.getParty(), entry.getFingerprint()))
                .toArray(RecipientKeyFingerprint[]::new);

        BuiltCapsa result = new BuiltCapsa();
        result.setCapsa(capsaData);
        result.setFiles(encryptedFiles.toArray(new EncryptedFileData[0]));
        result.setRecipientKeyFingerprints(fingerprints);
        return result;
    }

    private static String serialize(CapsaUploadData capsaData) {
        try {
            return OBJECT_MAPPER.writeValueAsString(capsaData);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize capsa metadata", e);
        }
    }

    private void checkMetadata() {
        if (metadata.getLabel() != null && metadata.getLabel().length() > ServerLimits.MAX_METADATA_LABEL) {
            throw metadataLimit("METADATA_LABEL_TOO_LONG",
                    String.format("Metadata label (%d chars) exceeds server limit of %d chars.",
                            metadata.getLabel().length(), ServerLimits.MAX_METADATA_LABEL));
        }
        if (metadata.getTags() != null && metadata.getTags().length > ServerLimits.MAX_METADATA_TAGS) {
            throw metadataLimit("TOO_MANY_TAGS",
                    String.format("Metadata tags count (%d) exceeds server limit of %d.",
                            metadata.getTags().length, ServerLimits.MAX_METADATA_TAGS));
        }
        if (metadata.getTags() != null) {
            for (String tag : metadata.getTags()) {
                if (tag.length() > ServerLimits.MAX_TAG_LENGTH) {
                    throw metadataLimit("TAG_TOO_LONG",
                            String.format("Metadata tag \"%s...\" (%d chars) exceeds server limit of %d chars.",
                                    tag.substring(0, Math.min(20, tag.length())), tag.length(),
                                    ServerLimits.MAX_TAG_LENGTH));
                }
            }
        }
        if (metadata.getNotes() != null && metadata.getNotes().length() > ServerLimits.MAX_METADATA_NOTES) {
            throw metadataLimit("METADATA_NOTES_TOO_LONG",
                    String.format("Metadata notes (%d chars) exceeds server limit of %d chars.",
                            metadata.getNotes().length(), ServerLimits.MAX_METADATA_NOTES));
        }
        if (metadata.getRelatedPackages() != null
                && metadata.getRelatedPackages().length > ServerLimits.MAX_RELATED_PACKAGES) {
            throw metadataLimit("TOO_MANY_RELATED_PACKAGES",
                    String.format("Related packages count (%d) exceeds server limit of %d.",
                            metadata.getRelatedPackages().length, ServerLimits.MAX_RELATED_PACKAGES));
        }
        if (metadata.getRelatedPackages() != null) {
            for (String related : metadata.getRelatedPackages()) {
                // A capsa ID is "capsa_" and 22 characters: a longer reference is over the limit
                if (related.length() > ServerLimits.MAX_RELATED_PACKAGE_LENGTH) {
                    throw metadataLimit("RELATED_PACKAGE_TOO_LONG",
                            String.format(
                                    "Related package reference \"%s...\" (%d chars) exceeds server limit of "
                                            + "%d chars.",
                                    related.substring(0, Math.min(20, related.length())), related.length(),
                                    ServerLimits.MAX_RELATED_PACKAGE_LENGTH));
                }
                // A related package is signed, so it must be a capsa ID
                if (!Suite.matches(Suite.CAPSA_ID, related)) {
                    throw CapsaraException.validationError(String.format(
                            "Related package reference \"%s\" is not a capsa ID.",
                            related.substring(0, Math.min(28, related.length()))), null);
                }
            }
        }
    }

    /**
     * A media type in the form that is signed.
     *
     * @param mimetype a media type as a caller or a lookup gave it
     * @return the text before the first ";", without leading and trailing spaces and tabs, with A to Z in
     *     lowercase; null when the result is not a type/subtype media type
     */
    static String normalizeMimeType(String mimetype) {
        int parameters = mimetype.indexOf(';');
        String type = parameters < 0 ? mimetype : mimetype.substring(0, parameters);
        int start = 0;
        int end = type.length();
        while (start < end && (type.charAt(start) == ' ' || type.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (type.charAt(end - 1) == ' ' || type.charAt(end - 1) == '\t')) {
            end--;
        }
        // Only the ASCII letters are lowered; a locale-aware lowercase would change other characters
        StringBuilder normalized = new StringBuilder(end - start);
        for (int i = start; i < end; i++) {
            char unit = type.charAt(i);
            normalized.append(unit >= 'A' && unit <= 'Z' ? (char) (unit + 32) : unit);
        }
        String result = normalized.toString();
        return Suite.matches(Suite.MIMETYPE, result) && result.length() <= ServerLimits.MAX_MIMETYPE_LENGTH
                ? result : null;
    }

    private boolean hasMetadata() {
        return (metadata.getLabel() != null && !metadata.getLabel().isEmpty()) ||
                (metadata.getTags() != null && metadata.getTags().length > 0) ||
                (metadata.getNotes() != null && !metadata.getNotes().isEmpty()) ||
                (metadata.getRelatedPackages() != null && metadata.getRelatedPackages().length > 0);
    }

    private static boolean hasPublicKeyBundle(PartyKey[] partyKeys, String partyId) {
        for (PartyKey partyKey : partyKeys) {
            if (partyKey != null && partyId.equals(partyKey.getId()) && partyKey.getPublicKeyBundle() != null) {
                return true;
            }
        }
        return false;
    }

    private void checkFileSize(String filename, long fileSize) {
        if (fileSize > limits.getMaxFileSize()) {
            throw refused("FILE_TOO_LARGE", null,
                    String.format("File \"%s\" exceeds maximum size of %dMB (%d bytes)",
                            filename, limits.getMaxFileSize() / 1024 / 1024, fileSize));
        }
    }

    /**
     * Reads each stream input to its end, once: a later build uses the same bytes. A stream longer than the
     * file size limit is abandoned as soon as it passes it; the size reported is the first byte over it.
     */
    private void readStreams() {
        long limit = limits.getMaxFileSize();
        for (FileInput file : files) {
            if (file.getData() != null || (file.getPath() != null && !file.getPath().isEmpty())
                    || file.getStream() == null || streamed.containsKey(file)) {
                continue;
            }
            ByteArrayOutputStream received = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            try {
                int len;
                while ((len = file.getStream().read(buffer)) != -1) {
                    if (received.size() + (long) len > limit) {
                        checkFileSize(file.getFilename(), limit + 1);
                    }
                    received.write(buffer, 0, len);
                }
            } catch (CapsaraException e) {
                throw e;
            } catch (IOException | RuntimeException e) {
                // Whatever the stream fails with, the caller learns which file could not be read
                throw refuse("FILE_READ_FAILED", "Cannot read the stream for \"" + file.getFilename() + "\".");
            }
            streamed.put(file, received.toByteArray());
        }
    }

    private long getFileSize(FileInput file) {
        if (file == null) {
            throw CapsaraException.validationError(FILE_SOURCE_MISSING_MESSAGE, null);
        }
        if (file.getData() != null) {
            return file.getData().length;
        }
        if (file.getPath() != null && !file.getPath().isEmpty()) {
            try {
                return Files.size(Paths.get(file.getPath()));
            } catch (IOException | RuntimeException e) {
                throw CapsaraException.validationError("Cannot read file \"" + file.getPath() + "\".", null);
            }
        }
        throw CapsaraException.validationError(FILE_SOURCE_MISSING_MESSAGE, null);
    }

    private static String lookupPathMimetype(String path) {
        String name;
        try {
            Path fileName = Paths.get(path).getFileName();
            name = fileName != null ? fileName.toString() : path;
        } catch (RuntimeException e) {
            name = path;
        }
        return MimetypeLookup.lookupOrDefault(name);
    }

    /**
     * Every string of a structured value, member names included, must be well-formed Unicode, and the value
     * must not nest more than 64 objects and arrays deep.
     *
     * @param value the value
     * @param depth how many containers already enclose it
     */
    private static void requireStructuredWellFormed(Object value, int depth) {
        requireStructuredDepth(value, depth);
        JsonNode node;
        try {
            node = value instanceof JsonNode ? (JsonNode) value : OBJECT_MAPPER.valueToTree(value);
        } catch (IllegalArgumentException e) {
            // A value that cannot be serialized is refused here; the cause can quote the value
            throw CapsaraException.validationError(STRUCTURED_NOT_SERIALIZABLE_MESSAGE, null);
        }
        checkNodeWellFormed(node, depth);
    }

    /**
     * Refuses a structured value that nests more than 64 objects and arrays deep, walking its maps, lists,
     * arrays and JSON trees before anything serializes it, so a value of any depth gives this refusal. The walk
     * stops at the limit, so it never goes deeper than 65 levels.
     *
     * @param value the value
     * @param depth how many containers already enclose it
     */
    private static void requireStructuredDepth(Object value, int depth) {
        requireStructuredDepth(value, depth, Collections.newSetFromMap(new IdentityHashMap<>()));
    }

    /**
     * The depth walk, with the containers on the current path. A container met again on its own path holds
     * itself: such a value has no JSON form, so it is refused as one that cannot be serialized, not as too deep.
     *
     * @param value the value
     * @param depth how many containers already enclose it
     * @param path  the containers that enclose it, by identity
     */
    private static void requireStructuredDepth(Object value, int depth, Set<Object> path) {
        Iterable<?> children;
        if (value instanceof JsonNode) {
            // A JSON tree is a container only when it is an object or an array
            if (!((JsonNode) value).isContainerNode()) {
                return;
            }
            children = (JsonNode) value;
        } else if (value instanceof Map) {
            children = ((Map<?, ?>) value).values();
        } else if (value instanceof Iterable) {
            children = (Iterable<?>) value;
        } else if (value instanceof Object[]) {
            children = Arrays.asList((Object[]) value);
        } else {
            return;
        }
        if (!path.add(value)) {
            throw CapsaraException.validationError(STRUCTURED_NOT_SERIALIZABLE_MESSAGE, null);
        }
        if (depth + 1 > StrictJson.MAX_DEPTH) {
            throw metadataLimit("STRUCTURED_TOO_DEEP", String.format(
                    "Structured data is nested deeper than %d levels.", StrictJson.MAX_DEPTH));
        }
        for (Object child : children) {
            requireStructuredDepth(child, depth + 1, path);
        }
        path.remove(value);
    }

    private static void checkNodeWellFormed(JsonNode node, int depth) {
        if (node == null) {
            return;
        }
        if (node.isTextual()) {
            requireWellFormed("The structured data", node.textValue());
        } else if (node.isFloatingPointNumber() && !Double.isFinite(node.doubleValue())) {
            // JSON has no form for NaN or an infinity, and writing it as text or null would change the value
            throw CapsaraException.validationError(STRUCTURED_NOT_SERIALIZABLE_MESSAGE, null);
        } else if (node.isContainerNode()) {
            if (depth + 1 > StrictJson.MAX_DEPTH) {
                throw metadataLimit("STRUCTURED_TOO_DEEP", String.format(
                        "Structured data is nested deeper than %d levels.", StrictJson.MAX_DEPTH));
            }
            if (node.isObject()) {
                node.fields().forEachRemaining(entry -> {
                    requireWellFormed("The structured data", entry.getKey());
                    checkNodeWellFormed(entry.getValue(), depth + 1);
                });
            } else {
                for (JsonNode item : node) {
                    checkNodeWellFormed(item, depth + 1);
                }
            }
        }
    }

    private static void requireWellFormed(String what, String text) {
        if (text != null && !StrictJson.isWellFormed(text)) {
            throw CapsaraException.validationError(
                    what + " is not well-formed Unicode: it holds an unpaired surrogate.", null);
        }
    }

    private byte[] readFileData(FileInput file) {
        if (file.getData() != null) {
            return file.getData();
        }
        if (file.getPath() != null && !file.getPath().isEmpty()) {
            try {
                return Files.readAllBytes(Paths.get(file.getPath()));
            } catch (IOException | RuntimeException e) {
                throw refuse("FILE_READ_FAILED", "Cannot read file \"" + file.getPath() + "\".");
            }
        }
        byte[] read = streamed.get(file);
        if (read != null) {
            return read;
        }
        throw refuse("FILE_SOURCE_MISSING", FILE_SOURCE_MISSING_MESSAGE);
    }

    private Object convertJsonNode(JsonNode node) {
        if (node.isTextual()) {
            return node.asText();
        } else if (node.isNumber()) {
            if (node.isInt() || node.isLong()) {
                return node.asLong();
            }
            return node.asDouble();
        } else if (node.isBoolean()) {
            return node.asBoolean();
        } else if (node.isNull()) {
            return null;
        } else if (node.isArray()) {
            List<Object> list = new ArrayList<>();
            for (JsonNode element : node) {
                list.add(convertJsonNode(element));
            }
            return list.toArray();
        } else if (node.isObject()) {
            Map<String, Object> map = new LinkedHashMap<>();
            node.fields().forEachRemaining(entry -> {
                map.put(entry.getKey(), convertJsonNode(entry.getValue()));
            });
            return map;
        }
        return node.toString();
    }

    /**
     * Replace the clock used for expiration checks.
     *
     * @param clock clock to read the current time from
     */
    void setClock(Clock clock) {
        this.clock = clock;
    }

    /**
     * Replace the source of AES-GCM IVs (tests only: lets a test force a repeated IV).
     *
     * @param ivSource supplier of 12-byte IVs
     */
    void setIvSource(Supplier<byte[]> ivSource) {
        this.ivSource = ivSource;
    }

    /**
     * Set the recipient with stated permissions and actingFor (tests only: the public
     * {@link #addRecipient} always gives the recipient the {@code read} permission).
     *
     * @param recipient the recipient configuration
     */
    void setRecipient(RecipientConfig recipient) {
        recipients.clear();
        recipients.add(recipient);
    }

    /** Why a file input's optional fields would be refused by the server, or null. */
    private static String fileFieldProblem(FileInput input) {
        String mimetype = input.getMimetype();
        if (mimetype != null && mimetype.length() > ServerLimits.MAX_MIMETYPE_LENGTH) {
            return String.format("MIME type (%d chars) exceeds server limit of %d chars.",
                    mimetype.length(), ServerLimits.MAX_MIMETYPE_LENGTH);
        }
        String transform = input.getTransform();
        if (transform != null && !transform.isEmpty()) {
            if (transform.length() > ServerLimits.MAX_TRANSFORM_LENGTH) {
                return String.format("Transform (%d chars) exceeds server limit of %d chars.",
                        transform.length(), ServerLimits.MAX_TRANSFORM_LENGTH);
            }
            if (!TRANSFORM_REFERENCE.matcher(transform).matches() && !isTransformUrl(transform)) {
                return "Transform must be a valid URL (http/https) or a prefixed reference (@partyId/id).";
            }
            // A transform is signed, so it is printable ASCII with no space
            if (!Suite.matches(Suite.TRANSFORM, transform)) {
                return "Transform must contain only printable ASCII characters and no spaces. "
                        + "Percent-encode any other character.";
            }
        }
        return null;
    }

    private static boolean isTransformUrl(String value) {
        try {
            java.net.URI uri = new java.net.URI(value);
            String scheme = uri.getScheme();
            return uri.getHost() != null && ("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme));
        } catch (java.net.URISyntaxException e) {
            return false;
        }
    }

    private static Instant latestExpiration(Instant now, double maxDays) {
        try {
            return now.plusMillis((long) (maxDays * 86_400_000d));
        } catch (ArithmeticException | DateTimeException e) {
            return Instant.MAX;
        }
    }

    /** The part of the ISO form after the year; the formatter is immutable and thread safe. */
    private static final DateTimeFormatter MONTH_TO_MILLIS = DateTimeFormatter.ofPattern("-MM-dd'T'HH:mm:ss.SSS'Z'");

    /** Date.prototype.toISOString form: four-digit years, otherwise a sign and six digits. */
    static String formatMillis(OffsetDateTime dateTime) {
        OffsetDateTime utc;
        try {
            utc = dateTime.withOffsetSameInstant(ZoneOffset.UTC);
        } catch (DateTimeException e) {
            // At the very ends of the range (OffsetDateTime.MAX or MIN) the instant has no date in UTC
            return dateTime.toString();
        }
        int year = utc.getYear();
        String yearText = year >= 0 && year <= 9999
                ? String.format("%04d", year)
                : (year < 0 ? "-" : "+") + String.format("%06d", Math.abs((long) year));
        return yearText + MONTH_TO_MILLIS.format(utc);
    }

    /** Number.prototype.toString form for a finite double. */
    static String formatDays(double days) {
        if (days == 0) {
            return "0";
        }
        if (days < 0) {
            return "-" + formatDays(-days);
        }
        BigDecimal value = new BigDecimal(Double.toString(days)).stripTrailingZeros();
        String digits = value.unscaledValue().toString();
        int k = digits.length();
        int n = k - value.scale();
        if (k <= n && n <= 21) {
            return digits + "0".repeat(n - k);
        }
        if (0 < n && n <= 21) {
            return digits.substring(0, n) + "." + digits.substring(n);
        }
        if (-6 < n && n <= 0) {
            return "0." + "0".repeat(-n) + digits;
        }
        String mantissa = k == 1 ? digits : digits.charAt(0) + "." + digits.substring(1);
        int exponent = n - 1;
        return mantissa + "e" + (exponent < 0 ? "-" : "+") + Math.abs(exponent);
    }

    /**
     * A text over its cap: the capsa JSON limit of 1 MiB is reached first, so it is that refusal, and never a
     * build failure of its own.
     */
    private static CapsaraException capsaJsonTooLarge(String message) {
        return new CapsaraException(message, "FIELD_TOO_LARGE", 0, Map.of("reason", "CAPSA_JSON_TOO_LARGE"), null);
    }

    /** A metadata value over its limit: VALIDATION_ERROR, with the specific reason in the details. */
    private static CapsaraException metadataLimit(String reason, String message) {
        return new CapsaraException(message, "VALIDATION_ERROR", 0, Map.of("reason", reason), null);
    }

    private static CapsaraException refuse(String reason, String message) {
        return CapsaraException.buildFailed(message, reason);
    }

    /**
     * A refusal under the code the server gives the same condition, status 0, with the specific cause in
     * {@code details.reason} where the code does not already name it.
     */
    private static CapsaraException refused(String code, String reason, String message) {
        return new CapsaraException(message, code, 0, reason == null ? null : Map.of("reason", reason), null);
    }

    private void throwIfReleased() {
        if (disposed) {
            throw new CapsaraException(BUILDER_RELEASED_MESSAGE, "BUILDER_RELEASED", 0, null, null);
        }
    }

    /**
     * Release what this builder holds: its copy of the creator's private key bundle, overwritten with zeros, and
     * the recipients, files, content, metadata and expiration it was given. Every later add, set or build is
     * refused with BUILDER_RELEASED. Safe to call twice. A build holds its own master key and zeroes it when it
     * ends.
     */
    @Override
    public void close() {
        if (disposed) {
            return;
        }
        disposed = true;
        // Only the builder's own copy of the creator's key is overwritten: the client's key and other builders'
        // copies are separate
        if (creatorKey != null) {
            creatorKey.zero();
        }
        recipients.clear();
        files.clear();
        streamed.values().forEach(bytes -> java.util.Arrays.fill(bytes, (byte) 0));
        streamed.clear();
        structured.clear();
        metadata = new CapsaMetadata();
        subject = null;
        body = null;
        expiresAt = null;
        withoutCreatorAccess = false;
    }
}
