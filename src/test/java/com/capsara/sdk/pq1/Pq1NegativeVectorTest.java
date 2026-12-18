package com.capsara.sdk.pq1;

import static com.capsara.sdk.pq1.Pq1VectorSupport.absent;
import static com.capsara.sdk.pq1.Pq1VectorSupport.list;
import static com.capsara.sdk.pq1.Pq1VectorSupport.obj;
import static com.capsara.sdk.pq1.Pq1VectorSupport.readBlob;
import static com.capsara.sdk.pq1.Pq1VectorSupport.str;
import static com.capsara.sdk.pq1.Pq1VectorSupport.strings;
import static org.assertj.core.api.Assertions.assertThat;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.builder.BuilderVectorHooks;
import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.cache.CachedFileMetadata;
import com.capsara.sdk.internal.crypto.Bytes;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.KeyGenerator;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.internal.services.KeyService;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.GeneratedKeyBundle;
import com.capsara.sdk.models.KeychainEntry;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.SystemLimits;
import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The SDK vectors of {@code negative.json}, run against the real SDK. The six operations an SDK runs are
 * {@code verify-bundle}, {@code load-private-bundle}, {@code decrypt-capsa}, {@code decrypt-file},
 * {@code unwrap} and {@code build}; one test per operation runs all of its vectors and reports every
 * failing vector name together. The server vectors ({@code appliesTo} is {@code ["server"]}) are counted but
 * not run: {@code upload} and {@code register-key} are server operations.
 *
 * <p>A completeness test checks that every vector in the file is accounted for. A vector marked pending is
 * never run and never counted as passed: it is reported as a failure.
 */
class Pq1NegativeVectorTest {

    private static final List<String> SDK_OPERATIONS = Arrays.asList("verify-bundle", "load-private-bundle",
            "decrypt-capsa", "decrypt-file", "unwrap", "build", "call");

    private static final List<String> SERVER_OPERATIONS = Arrays.asList("upload", "register-key", "request");

    /** The time every build vector runs at: the builder's clock is fixed, and the offsets count from it. */
    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-12-03T12:00:00Z");

    private static final Clock FIXED_CLOCK = Clock.fixed(NOW.toInstant(), ZoneOffset.UTC);

    /**
     * The names of the input members that carry a text in a form that can hold text that is not
     * well-formed: a capsa, a private bundle, a public bundle, or a party keys response body.
     */
    private static final List<String> TEXT_MEMBERS = Arrays.asList("capsaText", "capsaTextHex",
            "capsaTextParts", "publicKeyBundleText", "privateKeyBundleHex", "privateKeyBundleParts",
            "partiesBodyHex", "partiesBodyText");

    /** The vectors whose input is text the SDK parses itself: a capsa, a bundle or a party keys body. */
    private static final List<String> JSON_TEXT_VECTORS = Arrays.asList("N104-sdk", "N106-number-sdk",
            "N106-string-sdk", "N107b-sdk", "N112-accessControl-sdk", "N112-metadata-sdk", "N126-over-sdk",
            "N126-rounded-sdk", "N148-bundle-sdk", "N148-response-sdk", "N149-bundle-sdk",
            "N149-response-sdk", "N150-response-sdk", "N151-private-sdk", "N153-sdk", "N154-64-sdk",
            "N154-65-sdk", "N155-sdk", "N160-private-sdk", "N160-response-sdk", "N161-encoding-sdk",
            "N161-truncated-sdk", "N170-first-sdk", "N170-second-sdk", "N171-eighth-sdk", "N171-first-sdk",
            "N171-second-sdk", "N171-third-sdk", "N185-fifth-sdk", "N185-first-sdk", "N185-second-sdk",
            "N83-sdk", "N84-sdk", "N85-sdk");

    private static final int SDK_TOTAL = 299;
    private static final int SERVER_TOTAL = 233;

    private static final class Holder {
        static final List<Object> NEGATIVE = Pq1VectorSupport.vectors("negative.json", "negative");
    }

    /** An operation of a vector. */
    @FunctionalInterface
    private interface Operation {
        void run(Map<String, Object> vector) throws Exception;
    }

    /** A check of the vector's own {@code expected} that failed, as opposed to a refusal by the SDK. */
    private static final class CheckFailed extends RuntimeException {
        private static final long serialVersionUID = 1L;

        CheckFailed(String message) {
            super(message);
        }
    }

    // ---- selection and judging ----

    /** {@code appliesTo} when it has exactly one element, else an empty string. */
    private static String appliesTo(Map<String, Object> vector) {
        Object value = vector.get("appliesTo");
        if (value instanceof List && ((List<?>) value).size() == 1 && ((List<?>) value).get(0) instanceof String) {
            return (String) ((List<?>) value).get(0);
        }
        return "";
    }

    private static boolean pending(Map<String, Object> vector) {
        return Boolean.TRUE.equals(vector.get("pending"));
    }

    private static List<Map<String, Object>> sdkVectors(String operation) {
        List<Map<String, Object>> selected = new ArrayList<>();
        for (Object item : Holder.NEGATIVE) {
            Map<String, Object> vector = obj(item);
            if ("sdk".equals(appliesTo(vector)) && operation.equals(vector.get("operation"))) {
                selected.add(vector);
            }
        }
        return selected;
    }

    /**
     * Runs the operation and compares how it ended with {@code expectedCode} (and {@code expectedReason}).
     *
     * @return null when the vector holds, else the mismatch
     */
    private static String judge(Map<String, Object> vector, Operation operation) {
        String vid = str(vector, "id");
        String code = null;
        String reason = null;
        Map<?, ?> detailMembers = null;
        String problem = null;
        try {
            operation.run(vector);
        } catch (CheckFailed e) {
            return vid + ": " + e.getMessage();
        } catch (SuiteException e) {
            code = e.getCode();
        } catch (CapsaraException e) {
            code = e.getCode();
            Object details = e.getDetails();
            if (details instanceof Map) {
                detailMembers = (Map<?, ?>) details;
            }
            if (details instanceof Map && ((Map<?, ?>) details).get("reason") instanceof String) {
                reason = (String) ((Map<?, ?>) details).get("reason");
            }
        } catch (Exception | AssertionError e) {
            problem = vid + ": unexpected " + e;
        }
        if (problem != null) {
            return problem;
        }
        Object want = vector.get("expectedCode");
        if (absent(want)) {
            return code == null ? null : vid + ": a positive control was refused with " + code;
        }
        if (!(want instanceof String)) {
            return vid + ": expectedCode is " + want;
        }
        if (code == null) {
            return vid + ": accepted, expected " + want;
        }
        if (!code.equals(want)) {
            return vid + ": got " + code + ", expected " + want;
        }
        Object wantReason = vector.get("expectedReason");
        if (wantReason instanceof String && !wantReason.equals(reason)) {
            return vid + ": reason " + reason + ", expectedReason " + wantReason;
        }
        if (vector.get("expectedDetails") instanceof Map) {
            for (Map.Entry<?, ?> member : ((Map<?, ?>) vector.get("expectedDetails")).entrySet()) {
                if (detailMembers == null || !java.util.Objects.equals(detailMembers.get(member.getKey()),
                        member.getValue())) {
                    return vid + ": details " + detailMembers + ", expectedDetails " + vector.get("expectedDetails");
                }
            }
        }
        return null;
    }

    private static void runOperation(String operationName, Operation operation) {
        List<Map<String, Object>> vectors = sdkVectors(operationName);
        List<String> failures = new ArrayList<>();
        for (Map<String, Object> vector : vectors) {
            if (pending(vector)) {
                failures.add(str(vector, "id") + ": the vector is pending and was not run");
                continue;
            }
            String problem = judge(vector, operation);
            if (problem != null) {
                failures.add(problem);
            }
        }
        assertThat(vectors).as("number of sdk vectors with the operation " + operationName)
                .hasSize(Pq1VectorSupport.sdkVectorsPerOperation().get(operationName));
        assertThat(failures).as(failures.size() + " of " + vectors.size() + " " + operationName
                + " vectors failed:\n" + String.join("\n", failures)).isEmpty();
    }

    // ---- text forms ----

    /**
     * A text a vector gives in parts: the text before, one UTF-16 code unit (a lone surrogate, which no
     * well-formed text holds), and the text after. Java strings are UTF-16, so the unit stays in the string.
     */
    private static String joinedParts(Object parts) {
        Map<String, Object> map = obj(parts);
        int unit = Integer.parseInt(str(map, "loneCodeUnitHex"), 16);
        return str(map, "before") + (char) unit + str(map, "after");
    }

    /** The text of a vector's input under {@code base} + "Text" or "Parts"; null when it has neither. */
    private static String textOf(Map<String, Object> input, String base, String exactName) {
        if (input.get(exactName) instanceof String) {
            return (String) input.get(exactName);
        }
        if (input.containsKey(base + "Parts")) {
            return joinedParts(input.get(base + "Parts"));
        }
        return null;
    }

    // ---- verify-bundle, load-private-bundle ----

    @Test
    void verifyBundleVectors() {
        runOperation("verify-bundle", vector -> {
            Map<String, Object> input = obj(vector.get("input"));
            String fingerprint = input.get("fingerprint") instanceof String ? (String) input.get("fingerprint")
                    : null;
            if (input.containsKey("publicKeyBundleText")) {
                var keys = KeyBundles.validatePublicBundleText(str(input, "publicKeyBundleText"));
                if (fingerprint != null) {
                    KeyBundles.checkPublicBundle(KeyGenerator.publicBundleOf(keys).toMap(), fingerprint);
                }
                return;
            }
            KeyBundles.checkPublicBundle(input.get("publicKeyBundle"), fingerprint);
        });
    }

    @Test
    void loadPrivateBundleVectors() {
        runOperation("load-private-bundle", vector -> {
            Map<String, Object> input = obj(vector.get("input"));
            if (input.containsKey("privateKeyBundleHex")) {
                // The bytes go to the loader undecoded.
                KeyBundles.loadPrivateBundle(Pq1VectorSupport.bytes(input, "privateKeyBundleHex"));
                return;
            }
            String text = textOf(input, "privateKeyBundle", "privateKeyBundle");
            assertThat(text).as("a private bundle text in one of the three forms").isNotNull();
            KeyBundles.loadPrivateBundle(text);
        });
    }

    // ---- decrypt-capsa, decrypt-file ----

    /**
     * Verifies and decrypts the capsa of a decrypt-capsa or decrypt-file input, as the client does: a
     * capsa text, given whole or in parts, is parsed with the client's own response parser first.
     */
    private static DecryptedCapsa decryptInput(Map<String, Object> input) {
        String requestedId = str(input, "requestedId");
        String partyId = input.get("partyId") instanceof String ? (String) input.get("partyId") : null;
        String capsaText = textOf(input, "capsaText", "capsaText");
        Object tree = capsaText != null
                ? CapsaDecryptor.parseCapsaText(capsaText, requestedId)
                : input.get("capsa");
        return CapsaDecryptor.decrypt(tree, str(input, "privateKeyBundle"), null, requestedId, partyId,
                Boolean.TRUE.equals(input.get("localKeychain")));
    }

    @Test
    void decryptCapsaVectors() {
        // A decrypt that fails returns no object at all, so nothing can be released on failure: every
        // refusal is an exception, which judge counts as the vector's result.
        runOperation("decrypt-capsa", vector -> {
            try (DecryptedCapsa decrypted = decryptInput(obj(vector.get("input")))) {
                Object expected = vector.get("expected");
                if (expected instanceof Map && ((Map<?, ?>) expected).get("subject") instanceof String) {
                    String want = (String) ((Map<?, ?>) expected).get("subject");
                    if (!want.equals(decrypted.getSubject())) {
                        throw new CheckFailed("subject is " + decrypted.getSubject() + ", expected " + want);
                    }
                }
            }
        });
    }

    @Test
    void decryptFileVectors() {
        runOperation("decrypt-file", vector -> {
            Map<String, Object> input = obj(vector.get("input"));
            try (DecryptedCapsa decrypted = decryptInput(input)) {
                String fileId = str(input, "fileId");
                EncryptedFile found = null;
                EncryptedFile[] files = decrypted.getFiles();
                for (int i = 0; files != null && i < files.length; i++) {
                    if (fileId.equals(files[i].getFileId())) {
                        found = files[i];
                    }
                }
                if (found == null) {
                    // A file that is not in the capsa is the client's FILE_NOT_FOUND
                    throw new SuiteException(Suite.FILE_NOT_FOUND, "the file is not in the capsa");
                }
                byte[] blob = readBlob(str(input, "blob"));
                long max = input.get("maxDecompressedSize") instanceof StrictJson.Num
                        ? Long.parseLong(((StrictJson.Num) input.get("maxDecompressedSize")).token())
                        : CapsaDecryptor.DEFAULT_MAX_DECOMPRESSED_SIZE;
                CapsaDecryptor.decryptFileBlob(SdkAccess.results().masterKey(decrypted),
                        CachedFileMetadata.from(found), blob, str(input, "requestedId"), max);
            }
        });
    }

    // ---- unwrap ----

    @Test
    void unwrapVectors() {
        // One keychain entry opened with a private bundle: the receiver's unwrapEntry, with no capsa and no
        // signature around it. The fields decode as the receiver's key material pass does.
        runOperation("unwrap", vector -> {
            Map<String, Object> input = obj(vector.get("input"));
            LoadedPrivateKeyBundle bundle = KeyBundles.loadPrivateBundle(str(input, "privateKeyBundle"));
            byte[] iv = Bytes.b64uStrict(input.get("iv"), Suite.IV);
            byte[] encryptedKey = Bytes.b64uStrict(input.get("encryptedKey"), Suite.ENCRYPTED_KEY);
            if (iv == null || encryptedKey == null) {
                throw new SuiteException(Suite.INVALID_ENCRYPTED_KEY, "iv or encryptedKey encoding");
            }
            byte[] kem = Bytes.b64uStrict(input.get("kemCiphertext"), Suite.KEM_CIPHERTEXT);
            if (kem == null) {
                throw new SuiteException(Suite.INVALID_KEM_CIPHERTEXT, "kemCiphertext encoding");
            }
            CapsaDecryptor.unwrapEntry(str(input, "capsaId"), str(input, "partyId"), str(input, "fingerprint"),
                    kem, iv, encryptedKey, bundle);
        });
    }

    // ---- build ----

    /**
     * The party keys reader's input as a server answer arrives: {@code {"parties":[...]}}, each record
     * with the vector's {@code partyId} as {@code id}, a {@code fingerprint} only where the vector has
     * one, and {@code isDelegate} passed on as it is.
     */
    private static byte[] partyKeysBody(List<Object> parties) {
        List<Object> records = new ArrayList<>();
        for (Object item : parties) {
            Map<String, Object> party = obj(item);
            Map<String, Object> record = new LinkedHashMap<>();
            record.put("id", party.get("partyId"));
            record.put("publicKeyBundle", party.get("publicKeyBundle"));
            if (party.containsKey("fingerprint")) {
                record.put("fingerprint", party.get("fingerprint"));
            }
            if (party.containsKey("isDelegate")) {
                record.put("isDelegate", party.get("isDelegate"));
            }
            records.add(record);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("parties", records);
        return Pq1VectorSupport.toJson(body).getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void buildVectors() {
        runOperation("build", Pq1NegativeVectorTest::build);
    }

    /**
     * The vector's input with its {@code fill} applied: each fill makes the string at its dotted path
     * {@code length} copies of {@code char}. The maps on the way are copied, so the stored vector is not changed.
     */
    private static Map<String, Object> filled(Map<String, Object> input) {
        Map<String, Object> result = new LinkedHashMap<>(input);
        if (!(input.get("fill") instanceof List)) {
            return result;
        }
        for (Object item : list(input.get("fill"))) {
            Map<String, Object> fill = obj(item);
            String[] path = str(fill, "path").split("\\.");
            String text = str(fill, "char").repeat(Integer.parseInt(((StrictJson.Num) fill.get("length")).token()));
            Map<String, Object> at = result;
            for (int i = 0; i < path.length - 1; i++) {
                Map<String, Object> copy = new LinkedHashMap<>(obj(at.get(path[i])));
                at.put(path[i], copy);
                at = copy;
            }
            at.put(path[path.length - 1], text);
        }
        return result;
    }

    private static final java.util.regex.Pattern OFFSET =
            java.util.regex.Pattern.compile("^(?:(maxExpirationDays)|(?=[+-]))([+-]\\d+d)?$");

    /** A date a vector gives as an offset from the run's time, or null when it gives none. */
    private static OffsetDateTime dateOf(Object offset) {
        if (!(offset instanceof String)) {
            return null;
        }
        // A number of days from the run's time, or the limit, each with an optional number of days more or less
        java.util.regex.Matcher matched = OFFSET.matcher((String) offset);
        if (!matched.matches()) {
            throw new IllegalArgumentException("unknown offset " + offset);
        }
        long days = matched.group(2) == null ? 0
                : Long.parseLong(matched.group(2).substring(0, matched.group(2).length() - 1));
        if (matched.group(1) != null) {
            return NOW.plusDays((long) SystemLimits.DEFAULT.getMaxExpirationDays() + days);
        }
        return NOW.plusDays(days);
    }

    private static String nameOf(Map<String, Object> file) {
        return file.containsKey("filenameParts") ? joinedParts(file.get("filenameParts")) : str(file, "filename");
    }

    private static void build(Map<String, Object> vector) {
        Map<String, Object> input = filled(obj(vector.get("input")));
        String creatorId = str(input, "creatorPartyId");
        String creatorText = str(input, "creatorPrivateKeyBundle");
        // A body or record the reader refuses is refused here, before the builder is used. A body given
        // as text or hex goes to the reader as the bytes it is, undecoded. Records given directly go to the
        // builder without the reader.
        PartyKey[] partyKeys;
        if (Boolean.TRUE.equals(input.get("partiesDirect"))) {
            try {
                partyKeys = JsonMapper.getInstance().readValue(partyKeysBody(list(input.get("parties"))),
                        PartiesBody.class).parties;
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        } else {
            byte[] body;
            if (input.containsKey("partiesBodyHex")) {
                body = Pq1VectorSupport.bytes(input, "partiesBodyHex");
            } else if (input.get("partiesBodyText") instanceof String) {
                body = ((String) input.get("partiesBodyText")).getBytes(StandardCharsets.UTF_8);
            } else {
                body = partyKeysBody(list(input.get("parties")));
            }
            partyKeys = KeyService.readPartyKeys(body);
        }

        // `recipients` lists party IDs added with the public call; `recipient` states one recipient
        List<String> recipientIds = input.get("recipients") instanceof List ? strings(input.get("recipients")) : null;
        Map<String, Object> recipientInput = recipientIds == null ? obj(input.get("recipient")) : null;
        String recipientPartyId = null;
        String[] recipientPermissions = null;
        String[] recipientActingFor = null;
        if (recipientInput != null) {
            recipientPartyId = str(recipientInput, "partyId");
            recipientPermissions = strings(recipientInput.get("permissions")).toArray(new String[0]);
            if (recipientInput.containsKey("actingFor")) {
                recipientActingFor = strings(recipientInput.get("actingFor")).toArray(new String[0]);
            }
        }
        Path directory = null;
        try {
            CapsaBuilder builder = BuilderVectorHooks.newBuilder(creatorId, creatorText, null);
            BuilderVectorHooks.setClock(builder, FIXED_CLOCK);
            if (recipientIds != null) {
                builder.addRecipients(recipientIds);
            } else {
                BuilderVectorHooks.setRecipient(builder, recipientPartyId, recipientPermissions,
                        recipientActingFor);
            }
            OffsetDateTime expiresAt = dateOf(input.get("expiresAtOffset"));
            builder.withExpiration(expiresAt != null ? expiresAt : NOW.plusDays(7));
            String subject = textOf(input, "subject", "subject");
            if (subject != null) {
                builder.withSubject(subject);
            }
            String bodyText = textOf(input, "body", "body");
            if (bodyText != null) {
                builder.withBody(bodyText);
            }
            if (input.get("structured") instanceof Map) {
                builder.withStructured(obj(input.get("structured")));
            }
            if (input.containsKey("structuredParts")) {
                Map<String, Object> note = new LinkedHashMap<>();
                note.put("note", joinedParts(input.get("structuredParts")));
                builder.withStructured(note);
            }
            if (input.get("metadata") instanceof Map) {
                Map<String, Object> metadata = obj(input.get("metadata"));
                CapsaMetadata builderMetadata = builder.getMetadata();
                if (metadata.get("label") instanceof String) {
                    builderMetadata.setLabel((String) metadata.get("label"));
                }
                if (metadata.get("tags") instanceof List) {
                    builderMetadata.setTags(strings(metadata.get("tags")).toArray(new String[0]));
                }
                if (metadata.get("notes") instanceof String) {
                    builderMetadata.setNotes((String) metadata.get("notes"));
                }
                if (metadata.get("relatedPackages") instanceof List) {
                    builderMetadata.setRelatedPackages(
                            strings(metadata.get("relatedPackages")).toArray(new String[0]));
                }
                builder.withMetadata(builderMetadata);
            }
            // A refusal at addFile is the vector's code.
            if (input.get("files") instanceof List) {
                for (Object item : list(input.get("files"))) {
                    Map<String, Object> file = obj(item);
                    String name = nameOf(file);
                    String mimetype = file.get("mimetype") instanceof String ? (String) file.get("mimetype") : null;
                    byte[] content = Bytes.unhex(str(file, "contentHex"));
                    FileInput fileInput;
                    if (Boolean.TRUE.equals(file.get("fromPath"))) {
                        if (directory == null) {
                            directory = Files.createTempDirectory("pq1-build");
                        }
                        Path written = directory.resolve(name);
                        Files.write(written, content);
                        fileInput = FileInput.fromPath(written.toString(), null, mimetype);
                    } else {
                        fileInput = FileInput.fromBytes(content, name, mimetype);
                    }
                    if (file.get("transform") instanceof String) {
                        fileInput.setTransform((String) file.get("transform"));
                    }
                    OffsetDateTime fileExpiry = dateOf(file.get("expiresAtOffset"));
                    if (fileExpiry != null) {
                        fileInput.setExpiresAt(fileExpiry);
                    }
                    builder.addFile(fileInput);
                }
            }
            if (input.get("ivs") instanceof List) {
                List<byte[]> ivs = new ArrayList<>();
                for (String iv : strings(input.get("ivs"))) {
                    ivs.add(Bytes.unhex(iv));
                }
                assertThat(ivs).as("ivs is empty").isNotEmpty();
                // The builder's draw order is not specified: the values cycle if it asks for more.
                AtomicInteger next = new AtomicInteger();
                BuilderVectorHooks.setIvSource(builder, () -> ivs.get(next.getAndIncrement() % ivs.size()).clone());
            }
            if (Boolean.TRUE.equals(input.get("withoutCreatorAccess"))) {
                builder.withoutCreatorAccess();
            }
            BuiltCapsa built = BuilderVectorHooks.build(builder, partyKeys);

            // The vector built successfully: its own expectations.
            checkBuiltExpectations(vector, creatorId, built);

            if (Boolean.TRUE.equals(input.get("withoutCreatorAccess")) && recipientInput != null) {
                // The keychain is the recipient's entry alone, with a key and the read permission; the vector
                // holds no key for the recipient, so that it opens is shown by the builder's own test
                checkWithoutCreatorEntry(built, str(recipientInput, "partyId"));
                return;
            }

            // The creator can decrypt what was built: the built capsa is put in local shape with the creator's
            // own keychain and opened with the creator's private bundle.
            LoadedPrivateKeyBundle loaded = KeyBundles.loadPrivateBundle(creatorText);
            GeneratedKeyBundle creatorBundle = new GeneratedKeyBundle(
                    KeyGenerator.publicBundleOf(loaded.getPublicKeys()), creatorText, loaded.getFingerprint());
            Object tree = TestHelpers.localTree(built, creatorId, creatorBundle);
            try (DecryptedCapsa decrypted = CapsaDecryptor.decrypt(tree, creatorText, null,
                    built.getCapsa().getPackageId(), creatorId, true)) {
                if (!java.util.Objects.equals(decrypted.getSubject(), nonEmpty(subject))
                        || !java.util.Objects.equals(decrypted.getBody(), nonEmpty(bodyText))) {
                    throw new CheckFailed("the creator decrypts another subject or body than was built");
                }
            } catch (CapsaraException e) {
                throw new CheckFailed("the creator cannot decrypt the built capsa: " + e.getCode());
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            deleteTree(directory);
        }
    }

    private static void checkWithoutCreatorEntry(BuiltCapsa built, String recipientId) {
        KeychainEntry[] keys = built.getCapsa().getKeychain().getKeys();
        if (keys.length != 1 || !recipientId.equals(keys[0].getParty())) {
            throw new CheckFailed("the keychain is not the recipient's entry alone");
        }
        boolean hasKey = !keys[0].getEncryptedKey().isEmpty() && !keys[0].getKemCiphertext().isEmpty();
        if (!hasKey || !Arrays.equals(keys[0].getPermissions(), new String[] {"read"})
                || keys[0].getActingFor() != null) {
            throw new CheckFailed("the recipient's entry is not a key, read, and no actingFor");
        }
    }

    /** The party keys of a vector that hands them to the builder without the reader. */
    private static final class PartiesBody {
        @com.fasterxml.jackson.annotation.JsonProperty("parties")
        public PartyKey[] parties;
    }

    private static void deleteTree(Path directory) {
        if (directory == null) {
            return;
        }
        try (var walk = Files.walk(directory)) {
            walk.sorted(Collections.reverseOrder()).forEach(path -> path.toFile().delete());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // ---- call ----

    /**
     * An SDK call with a malformed identifier is refused, and no request is sent. The call goes through the
     * real client, with a private key set and no capsa cached, against a server that records every request.
     */
    @Test
    void callVectors() {
        runOperation("call", vector -> {
            Map<String, Object> input = obj(vector.get("input"));
            CapsaraClientOptions options = new CapsaraClientOptions();
            options.setAccessToken("token");
            options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
            try (StubServer server = new StubServer();
                    CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
                client.setPrivateKey(SharedKeyFixture.getSecondaryKeyBundle().getPrivateKeyBundle());
                String capsaId = str(input, "capsaId");
                CompletableFuture<?> result;
                switch (str(input, "call")) {
                    case "getCapsa":
                        result = client.getCapsaAsync(capsaId);
                        break;
                    case "deleteCapsa":
                        result = client.deleteCapsaAsync(capsaId);
                        break;
                    case "getAudit":
                        result = client.getAuditEntriesAsync(capsaId, null);
                        break;
                    case "downloadFile":
                        result = client.downloadFileAsync(capsaId, str(input, "fileId"));
                        break;
                    default:
                        throw new CheckFailed("unknown call " + input.get("call"));
                }
                try {
                    result.join();
                } catch (CompletionException e) {
                    if (e.getCause() instanceof CapsaraException) {
                        if (!server.requests().isEmpty()) {
                            throw new CheckFailed("a request was sent before the identifier was refused");
                        }
                        throw (CapsaraException) e.getCause();
                    }
                    throw e;
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }

    private static String nonEmpty(String value) {
        return value != null && !value.isEmpty() ? value : null;
    }

    private static void checkBuiltExpectations(Map<String, Object> vector, String creatorId, BuiltCapsa built) {
        if (!(vector.get("expected") instanceof Map)) {
            return;
        }
        Map<String, Object> expected = obj(vector.get("expected"));
        JsonNode capsaJson = JsonMapper.getInstance().valueToTree(built.getCapsa());
        if (expected.get("present") instanceof List) {
            for (String name : strings(expected.get("present"))) {
                if (!capsaJson.has(name)) {
                    throw new CheckFailed("the built capsa has no " + name);
                }
            }
        }
        if (expected.get("absent") instanceof List) {
            for (String name : strings(expected.get("absent"))) {
                if (capsaJson.has(name)) {
                    throw new CheckFailed("the built capsa has " + name);
                }
            }
        }
        if (expected.get("files") instanceof List) {
            List<String> got = new ArrayList<>();
            for (EncryptedFile file : built.getCapsa().getFiles()) {
                got.add(file.getMimetype());
            }
            List<String> want = new ArrayList<>();
            for (Object item : list(expected.get("files"))) {
                want.add(str(obj(item), "mimetype"));
            }
            if (!got.equals(want)) {
                throw new CheckFailed("media types are " + got + ", expected " + want);
            }
        }
        if (expected.get("keychain") instanceof List) {
            checkKeychain(list(expected.get("keychain")), built.getCapsa().getKeychain().getKeys());
        }
        if (expected.get("creatorEntryFingerprint") instanceof String) {
            String want = (String) expected.get("creatorEntryFingerprint");
            String inList = null;
            for (var entry : built.getRecipientKeyFingerprints()) {
                if (creatorId.equals(entry.getParty())) {
                    inList = entry.getFingerprint();
                }
            }
            if (!want.equals(inList)) {
                throw new CheckFailed("recipientKeyFingerprints gives " + inList + " for the creator, expected "
                        + want);
            }
            String inKeychain = null;
            for (var entry : built.getCapsa().getKeychain().getKeys()) {
                if (creatorId.equals(entry.getParty())) {
                    inKeychain = entry.getFingerprint();
                }
            }
            if (!want.equals(inKeychain)) {
                throw new CheckFailed("the creator's keychain entry has " + inKeychain + ", expected " + want);
            }
        }
    }

    /** The built keychain has exactly the vector's entries, in the vector's order. */
    private static void checkKeychain(List<Object> want, KeychainEntry[] got) {
        if (got.length != want.size()) {
            throw new CheckFailed("the keychain has " + got.length + " entries, expected " + want.size());
        }
        for (int i = 0; i < got.length; i++) {
            Map<String, Object> expectedEntry = obj(want.get(i));
            KeychainEntry entry = got[i];
            String party = str(expectedEntry, "party");
            if (!party.equals(entry.getParty())) {
                throw new CheckFailed("entry " + i + " is for " + entry.getParty() + ", expected " + party);
            }
            if (!str(expectedEntry, "fingerprint").equals(entry.getFingerprint())) {
                throw new CheckFailed("entry " + i + " has fingerprint " + entry.getFingerprint()
                        + ", expected " + str(expectedEntry, "fingerprint"));
            }
            // A key is an encrypted key and a KEM ciphertext, both set or both empty.
            boolean encrypted = entry.getEncryptedKey() != null && !entry.getEncryptedKey().isEmpty();
            boolean kem = entry.getKemCiphertext() != null && !entry.getKemCiphertext().isEmpty();
            boolean wantKey = Boolean.TRUE.equals(expectedEntry.get("hasKey"));
            if (encrypted != kem || encrypted != wantKey) {
                throw new CheckFailed("entry " + i + " for " + party + ": encryptedKey set " + encrypted
                        + ", kemCiphertext set " + kem + ", expected hasKey " + wantKey);
            }
            List<String> permissions = entry.getPermissions() == null ? new ArrayList<>()
                    : Arrays.asList(entry.getPermissions());
            if (!permissions.equals(strings(expectedEntry.get("permissions")))) {
                throw new CheckFailed("entry " + i + " for " + party + " has permissions " + permissions
                        + ", expected " + strings(expectedEntry.get("permissions")));
            }
            // A null actingFor in the vector is an entry that has none.
            List<String> actingFor = entry.getActingFor() == null ? new ArrayList<>()
                    : Arrays.asList(entry.getActingFor());
            List<String> wantActingFor = absent(expectedEntry.get("actingFor")) ? new ArrayList<>()
                    : strings(expectedEntry.get("actingFor"));
            if (!actingFor.equals(wantActingFor)) {
                throw new CheckFailed("entry " + i + " for " + party + " acts for " + actingFor + ", expected "
                        + wantActingFor);
            }
        }
    }

    // ---- completeness ----

    @Test
    void everyNegativeVectorIsAccountedFor() {
        int sdkTotal = 0;
        List<String> problems = new ArrayList<>();
        for (Object item : Holder.NEGATIVE) {
            Map<String, Object> vector = obj(item);
            String vid = str(vector, "id");
            String side = appliesTo(vector);
            if (!"sdk".equals(side) && !"server".equals(side)) {
                problems.add(vid + ": appliesTo is not exactly [\"sdk\"] or [\"server\"]");
            }
            if (pending(vector)) {
                problems.add(vid + ": the vector is pending");
            }
            Object code = vector.get("expectedCode");
            if (!absent(code) && !(code instanceof String)) {
                problems.add(vid + ": expectedCode is neither a string nor null");
            }
            Object operation = vector.get("operation");
            if ("sdk".equals(side)) {
                if (!SDK_OPERATIONS.contains(operation)) {
                    problems.add(vid + ": the sdk operation " + operation + " is not one of the six an SDK runs");
                }
                sdkTotal++;
            } else if ("server".equals(side) && !SERVER_OPERATIONS.contains(operation)) {
                problems.add(vid + ": the server operation " + operation + " is unknown");
            }
        }
        assertThat(problems).as(String.join("\n", problems)).isEmpty();

        // Every sdk vector is picked up by exactly one operation test above.
        int pickedUp = 0;
        for (String operation : SDK_OPERATIONS) {
            pickedUp += sdkVectors(operation).size();
        }
        assertThat(pickedUp).as("sdk vectors picked up vs in the file").isEqualTo(sdkTotal);
        assertThat(sdkTotal).as("sdk vectors in negative.json").isEqualTo(SDK_TOTAL);
        assertThat(Holder.NEGATIVE.size() - sdkTotal).as("server vectors in negative.json").isEqualTo(SERVER_TOTAL);
        int sum = 0;
        for (int count : Pq1VectorSupport.sdkVectorsPerOperation().values()) {
            sum += count;
        }
        assertThat(sum).as("the per-operation counts add up to the sdk vectors").isEqualTo(sdkTotal);

        // The vectors whose input is JSON text are exactly the listed ones.
        List<String> jsonText = new ArrayList<>();
        for (Object item : Holder.NEGATIVE) {
            Map<String, Object> vector = obj(item);
            if ("sdk".equals(appliesTo(vector))) {
                Map<String, Object> input = obj(vector.get("input"));
                if (TEXT_MEMBERS.stream().anyMatch(input::containsKey)) {
                    jsonText.add(str(vector, "id"));
                }
            }
        }
        Collections.sort(jsonText);
        assertThat(jsonText).as("the JSON text vectors").isEqualTo(JSON_TEXT_VECTORS);
    }
}
