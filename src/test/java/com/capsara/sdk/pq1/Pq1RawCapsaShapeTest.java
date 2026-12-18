package com.capsara.sdk.pq1;

import static com.capsara.sdk.pq1.Pq1VectorSupport.obj;
import static com.capsara.sdk.pq1.Pq1VectorSupport.str;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.crypto.PrivateKeyRing;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.ExpectedCreatorKey;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.VerifyCapsaOptions;
import com.capsara.sdk.models.KeychainEntry;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * The shape {@code getCapsaRaw} requires of a capsa response, from the shared vectors: a member the
 * server always writes must be present with its type; one it may leave out reads as absent. Every
 * vector is served as the body of a 200 response to the real client.
 */
class Pq1RawCapsaShapeTest {

    private static final class Holder {
        static final JsonNode SECTION = load();
        static final String CAPSA_ID;
        static final JsonNode BASE;
        static final String PARTY_ID;
        static final String PRIVATE_KEY;

        static {
            Map<String, Object> source = null;
            for (Object item : Pq1VectorSupport.vectors("capsa.json", "capsa")) {
                if (SECTION.get("base").get("id").asText().equals(obj(item).get("id"))) {
                    source = obj(item);
                }
            }
            assertThat(source).as("the capsa vector the section is based on").isNotNull();
            CAPSA_ID = str(source, "requestedId");
            int response = SECTION.get("base").get("response").asInt();
            Map<String, Object> answer = obj(Pq1VectorSupport.list(source.get("responses")).get(response));
            BASE = StrictJson.toJsonNode(answer.get("capsa"));
            PARTY_ID = str(answer, "partyId");
            String key = null;
            for (Object party : Pq1VectorSupport.list(source.get("parties"))) {
                if (PARTY_ID.equals(obj(party).get("partyId"))) {
                    key = str(obj(party), "privateKeyBundle");
                }
            }
            PRIVATE_KEY = key;
        }

        private static JsonNode load() {
            try {
                return ParityVectors.load().get("rawCapsa");
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        }
    }

    /** The base response with one member taken away or set. */
    private static JsonNode mutated(JsonNode mutate) {
        JsonNode copy = Holder.BASE.deepCopy();
        boolean remove = mutate.has("remove");
        JsonNode path = remove ? mutate.get("remove") : mutate.get("set");
        JsonNode holder = copy;
        for (int i = 0; i < path.size() - 1; i++) {
            holder = step(holder, path.get(i));
        }
        JsonNode last = path.get(path.size() - 1);
        if (holder instanceof ObjectNode) {
            if (remove) {
                ((ObjectNode) holder).remove(last.asText());
            } else {
                ((ObjectNode) holder).set(last.asText(), mutate.get("value"));
            }
        } else {
            ArrayNode items = (ArrayNode) holder;
            if (remove) {
                items.remove(last.asInt());
            } else {
                items.set(last.asInt(), mutate.get("value"));
            }
        }
        return copy;
    }

    private static JsonNode step(JsonNode holder, JsonNode name) {
        return holder instanceof ObjectNode ? holder.get(name.asText()) : holder.get(name.asInt());
    }

    /** What the real client's getCapsaRaw gives when the server answers with this response. */
    private static Capsa fetch(JsonNode response) throws IOException {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        try (StubServer server = new StubServer(); CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
            server.set("/api/capsas/" + Holder.CAPSA_ID, StubServer.json(200, response.toString()));
            return client.getCapsaRawAsync(Holder.CAPSA_ID).join();
        }
    }

    private static CapsaraException refusalOf(JsonNode response) throws IOException {
        try {
            fetch(response);
        } catch (java.util.concurrent.CompletionException e) {
            assertThat(e.getCause()).isInstanceOf(CapsaraException.class);
            return (CapsaraException) e.getCause();
        }
        return null;
    }

    // ---- the model member each absent path names ----

    private static final Map<String, Function<Capsa, Object>> ACCESSORS = new LinkedHashMap<>();

    private static void accessor(String path, Function<Capsa, Object> read) {
        ACCESSORS.put(path, read);
    }

    private static KeychainEntry entry(Capsa capsa) {
        return capsa.getKeychain() == null || capsa.getKeychain().getKeys() == null
                || capsa.getKeychain().getKeys().length == 0 ? null : capsa.getKeychain().getKeys()[0];
    }

    private static EncryptedFile file(Capsa capsa) {
        return capsa.getFiles() == null || capsa.getFiles().length == 0 ? null : capsa.getFiles()[0];
    }

    static {
        accessor("status", Capsa::getStatus);
        accessor("creatorSigningKeys", Capsa::getCreatorSigningKeys);
        accessor("keychain.keys.0.actingFor", c -> entry(c) == null ? null : entry(c).getActingFor());
        accessor("keychain.keys.0.revoked", c -> entry(c) == null ? null : entry(c).getRevoked());
        accessor("keychain.digests", c -> c.getKeychain() == null ? null : c.getKeychain().getDigests());
        accessor("files.0.expiresAt", c -> file(c) == null ? null : file(c).getExpiresAt());
        accessor("files.0.compressed", c -> file(c) == null ? null : file(c).getCompressed());
        accessor("files.0.compressionAlgorithm", c -> file(c) == null ? null : file(c).getCompressionAlgorithm());
        accessor("files.0.originalSize", c -> file(c) == null ? null : file(c).getOriginalSize());
        accessor("files.0.transform", c -> file(c) == null ? null : file(c).getTransform());
        accessor("encryptedStructured", Capsa::getEncryptedStructured);
        accessor("structuredIV", Capsa::getStructuredIV);
        accessor("structuredAuthTag", Capsa::getStructuredAuthTag);
        accessor("encryptedSubject", Capsa::getEncryptedSubject);
        accessor("subjectIV", Capsa::getSubjectIV);
        accessor("subjectAuthTag", Capsa::getSubjectAuthTag);
        accessor("encryptedBody", Capsa::getEncryptedBody);
        accessor("bodyIV", Capsa::getBodyIV);
        accessor("bodyAuthTag", Capsa::getBodyAuthTag);
        accessor("accessControl.expiresAt", c -> c.getAccessControl() == null ? null
                : c.getAccessControl().getExpiresAt());
        accessor("metadata", Capsa::getMetadata);
        accessor("metadata.label", c -> c.getMetadata() == null ? null : c.getMetadata().getLabel());
        accessor("metadata.tags", c -> c.getMetadata() == null ? null : c.getMetadata().getTags());
        accessor("metadata.notes", c -> c.getMetadata() == null ? null : c.getMetadata().getNotes());
        accessor("metadata.relatedPackages", c -> c.getMetadata() == null ? null
                : c.getMetadata().getRelatedPackages());
    }

    @Test
    void returnsTheUnchangedResponse() throws Exception {
        Capsa capsa = fetch(Holder.BASE);

        JsonNode written = JsonMapper.getInstance().readTree(JsonMapper.getInstance().writeValueAsString(capsa));
        assertThat(written).isEqualTo(JsonMapper.getInstance().readTree(Holder.BASE.toString()));
    }

    @Test
    void refusesEveryMalformedResponseNamingTheMember() throws Exception {
        JsonNode rejected = Holder.SECTION.get("rejected");
        assertThat(rejected.size()).isEqualTo(146);
        String message = Holder.SECTION.get("message").asText().replace("{capsaId}", Holder.CAPSA_ID);
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : rejected) {
            String vid = vector.get("id").asText();
            CapsaraException error = refusalOf(mutated(vector.get("mutate")));
            if (error == null) {
                failures.add(vid + ": the call returned");
                continue;
            }
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("capsaId", Holder.CAPSA_ID);
            details.put("reason", Holder.SECTION.get("reason").asText());
            details.put("member", vector.get("member").asText());
            if (!Holder.SECTION.get("code").asText().equals(error.getCode())
                    || !message.equals(error.getMessage()) || !details.equals(error.getDetails())) {
                failures.add(vid + ": " + error.getCode() + ", " + error.getMessage() + ", " + error.getDetails());
            }
        }
        assertThat(failures).as(failures.size() + " of 146 rejected vectors failed:\n" + String.join("\n", failures))
                .isEmpty();
    }

    @Test
    void returnsEveryResponseWithAnAbsentOptionalMemberAsAbsent() throws Exception {
        JsonNode accepted = Holder.SECTION.get("accepted");
        assertThat(accepted.size()).isEqualTo(50);
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : accepted) {
            String vid = vector.get("id").asText();
            String path = vector.get("absent").asText();
            Function<Capsa, Object> read = ACCESSORS.get(path);
            assertThat(read).as("the model member of the path " + path).isNotNull();
            try {
                Object value = read.apply(fetch(mutated(vector.get("mutate"))));
                if (value != null) {
                    failures.add(vid + ": " + path + " reads as " + describe(value));
                }
            } catch (RuntimeException e) {
                failures.add(vid + ": the call failed with " + e);
            }
        }
        assertThat(failures).as(failures.size() + " of 50 accepted vectors failed:\n" + String.join("\n", failures))
                .isEmpty();
    }

    @Test
    void returnsTheSizesAtTheirLimitsAsTheServerSentThem() throws Exception {
        JsonNode kept = Holder.SECTION.get("kept");
        assertThat(kept.size()).isEqualTo(6);
        Map<String, Function<Capsa, Object>> members = new LinkedHashMap<>();
        members.put("totalSize", Capsa::getTotalSize);
        members.put("files.0.size", c -> file(c).getSize());
        members.put("files.0.originalSize", c -> file(c).getOriginalSize());
        for (JsonNode vector : kept) {
            Function<Capsa, Object> read = members.get(vector.get("member").asText());
            assertThat(read).as("the model member of " + vector.get("member").asText()).isNotNull();

            Object value = read.apply(fetch(mutated(vector.get("mutate"))));

            assertThat(value).as(vector.get("id").asText()).isEqualTo(vector.get("value").asLong());
        }
    }

    @Test
    void returnsEveryResponseWithAMemberNoCapsaHasWithoutThatMemberAndKeepsItInTheText() throws Exception {
        JsonNode unknown = Holder.SECTION.get("unknown");
        assertThat(unknown.size()).isEqualTo(8);
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : unknown) {
            String vid = vector.get("id").asText();
            Capsa capsa = fetch(mutated(vector.get("mutate")));
            JsonNode written = JsonMapper.getInstance().valueToTree(capsa);
            JsonNode path = vector.get("mutate").get("set");
            JsonNode holder = written;
            for (int i = 0; i < path.size() - 1 && holder != null; i++) {
                holder = path.get(i).isInt() ? holder.get(path.get(i).asInt()) : holder.get(path.get(i).asText());
            }
            if (holder == null || holder.has(path.get(path.size() - 1).asText())) {
                failures.add(vid + ": the member is in the returned capsa");
            }
            if (!capsa.getJson().contains("somethingNew")) {
                failures.add(vid + ": the text lost the member");
            }
        }
        assertThat(failures).as(String.join("\n", failures)).isEmpty();
    }

    @Test
    void aSizeWrittenWithAFractionBeyondItsPrecisionReadsAsItsRoundedValue() throws Exception {
        ObjectNode response = (ObjectNode) Holder.BASE.deepCopy();
        com.fasterxml.jackson.databind.node.DecimalNode size =
                new com.fasterxml.jackson.databind.node.DecimalNode(new java.math.BigDecimal("4503599627370496.5"));
        ((ObjectNode) response.get("files").get(0)).set("size", size);
        response.set("totalSize", size);
        assertThat(response.toString()).contains("4503599627370496.5");

        Capsa capsa = fetch(response);

        assertThat(capsa.getFiles()[0].getSize()).isEqualTo(4503599627370496L);
        assertThat(capsa.getTotalSize()).isEqualTo(4503599627370496L);
    }

    private static String describe(Object value) {
        return value instanceof Object[] ? java.util.Arrays.toString((Object[]) value) : String.valueOf(value);
    }

    @Test
    void refusesAResponseOfAnotherFormatWithItsCodeAndTheCapsaId() throws Exception {
        JsonNode format = Holder.SECTION.get("format");
        assertThat(format.size()).isEqualTo(9);
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : format) {
            String vid = vector.get("id").asText();
            JsonNode response = mutated(vector.get("mutate"));
            if (vector.has("alsoRemove")) {
                for (JsonNode member : vector.get("alsoRemove")) {
                    ((ObjectNode) response).remove(member.asText());
                }
            }
            CapsaraException error = refusalOf(response);
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("capsaId", Holder.CAPSA_ID);
            if (error == null) {
                failures.add(vid + ": the call returned");
            } else if (!vector.get("code").asText().equals(error.getCode()) || !details.equals(error.getDetails())) {
                failures.add(vid + ": " + error.getCode() + ", " + error.getDetails());
            }
        }
        assertThat(failures).as(failures.size() + " of 9 format vectors failed:\n" + String.join("\n", failures))
                .isEmpty();
    }

    /** What decrypting a response with the base party's key gives: the capsa, or the SDK's refusal. */
    private static CapsaraException decryptRefusal(JsonNode response) {
        try (DecryptedCapsa decrypted = CapsaDecryptor.decrypt(
                CapsaDecryptor.parseCapsaText(response.toString(), Holder.CAPSA_ID),
                PrivateKeyRing.load(Holder.PRIVATE_KEY, null), Holder.CAPSA_ID, Holder.PARTY_ID, false)) {
            assertThat(decrypted).isNotNull();
            return null;
        } catch (CapsaraException e) {
            return e;
        }
    }

    @Test
    void getCapsaHandsOutNothingItDoesNotKnowOrRefusesWithTheCodeOfTheRow() throws Exception {
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : Holder.SECTION.get("unknown")) {
            String vid = vector.get("id").asText();
            JsonNode code = vector.get("getCapsa");
            JsonNode response = mutated(vector.get("mutate"));
            try (DecryptedCapsa opened = CapsaDecryptor.decrypt(
                    CapsaDecryptor.parseCapsaText(response.toString(), Holder.CAPSA_ID),
                    PrivateKeyRing.load(Holder.PRIVATE_KEY, null), Holder.CAPSA_ID, Holder.PARTY_ID, false)) {
                if (!code.isNull()) {
                    failures.add(vid + ": the capsa opened, expected " + code.asText());
                    continue;
                }
                Object[] parts = {opened.getFiles(), opened.getKeychain(), opened.getSignatures(),
                    opened.getMetadata(), opened.getAccessControl(), opened.getEncryptedCapsa()};
                for (Object part : parts) {
                    if (JsonMapper.getInstance().writeValueAsString(part).contains("somethingNew")) {
                        failures.add(vid + ": a part still holds the member");
                    }
                }
            } catch (CapsaraException e) {
                if (code.isNull() || !code.asText().equals(e.getCode())
                        || !vector.get("getCapsaMessage").asText().equals(e.getMessage())
                        || !Map.of("capsaId", Holder.CAPSA_ID).equals(e.getDetails())) {
                    failures.add(vid + ": " + e.getCode() + ", " + e.getMessage() + ", expected " + code);
                }
            }
        }
        assertThat(failures).as(String.join("\n", failures)).isEmpty();
    }

    @Test
    void refusesATextWithItsFaultsInOrderThroughGetCapsaRawGetCapsaAndVerifyCapsa() throws Exception {
        JsonNode order = ParityVectors.load().get("capsaMessages").get("order");
        assertThat(order.size()).isEqualTo(4);
        List<String> failures = new ArrayList<>();
        for (JsonNode row : order) {
            // The insert holds a backslash-u escape and goes into the text as it is
            String text = "{" + row.get("insert").asText() + Holder.BASE.toString().substring(1);
            String id = row.get("id").asText();
            Map<String, Object> details = Map.of("capsaId", Holder.CAPSA_ID);
            CapsaraException[] refusals = {
                refusalOfText(text),
                refusalOfDecrypt(text),
                refusalOfVerify(text)
            };
            for (int i = 0; i < refusals.length; i++) {
                CapsaraException error = refusals[i];
                if (error == null || !row.get("code").asText().equals(error.getCode())
                        || !row.get("message").asText().equals(error.getMessage())
                        || !details.equals(error.getDetails())) {
                    failures.add(id + " path " + i + ": " + (error == null ? "accepted" : error.getCode() + ", "
                            + error.getMessage() + ", " + error.getDetails()));
                }
            }
        }
        assertThat(failures).as(String.join("\n", failures)).isEmpty();
    }

    private static CapsaraException refusalOfText(String text) throws IOException {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        try (StubServer server = new StubServer(); CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
            server.set("/api/capsas/" + Holder.CAPSA_ID, StubServer.json(200, text));
            client.getCapsaRawAsync(Holder.CAPSA_ID).join();
            return null;
        } catch (java.util.concurrent.CompletionException e) {
            return (CapsaraException) e.getCause();
        }
    }

    private static CapsaraException refusalOfDecrypt(String text) {
        try (DecryptedCapsa opened = CapsaDecryptor.decrypt(CapsaDecryptor.parseCapsaText(text, Holder.CAPSA_ID),
                PrivateKeyRing.load(Holder.PRIVATE_KEY, null), Holder.CAPSA_ID, Holder.PARTY_ID, false)) {
            return null;
        } catch (CapsaraException e) {
            return e;
        }
    }

    private static CapsaraException refusalOfVerify(String text) {
        try {
            CapsaraClient.verifyCapsa(text, Holder.CAPSA_ID);
            return null;
        } catch (CapsaraException e) {
            return e;
        }
    }

    /** What verifyCapsa gives for the base capsa when the expected creator key is this bundle. */
    private static void assertRefusedAsTheExpectedKey(PublicKeyBundle bundle, String what) {
        VerifyCapsaOptions options = new VerifyCapsaOptions();
        options.setExpectedCreatorKey(ExpectedCreatorKey.fromBundle(bundle));

        CapsaraException error = null;
        try {
            CapsaraClient.verifyCapsa(Holder.BASE.toString(), Holder.CAPSA_ID, options);
        } catch (CapsaraException e) {
            error = e;
        }

        assertThat(error).as(what).isNotNull();
        assertThat(error.getCode()).as(what).isEqualTo("INVALID_PUBLIC_KEY");
        assertThat(error.getMessage()).as(what).isEqualTo(
                ParityVectorsHolder.SECTION.get("usedMessage").asText());
        assertThat(error.getDetails()).as(what).isEqualTo(Map.of("capsaId", Holder.CAPSA_ID));
    }

    private static void assertFingerprintRefused(PublicKeyBundle bundle, String what) {
        assertThat(catchThrowable(bundle::fingerprint)).as(what + " fingerprint")
                .isInstanceOfSatisfying(CapsaraException.class, e -> {
                    assertThat(e.getCode()).isEqualTo("INVALID_PUBLIC_KEY");
                    assertThat(e.getMessage()).isEqualTo(ParityVectorsHolder.SECTION.get("usedMessage").asText());
                });
    }

    private static final class ParityVectorsHolder {
        static final JsonNode SECTION = loadBundleSection();

        private static JsonNode loadBundleSection() {
            try {
                return ParityVectors.load().get("publicKeyBundleFromJson");
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        }
    }

    @Test
    void aJsonValueThatIsNotAnObjectReadsAsABundleWithNoMembersAndIsRefusedWhereItIsUsed() {
        JsonNode notObjects = ParityVectorsHolder.SECTION.get("notObjects");
        assertThat(notObjects.size()).isEqualTo(6);
        for (JsonNode value : notObjects) {
            PublicKeyBundle bundle = PublicKeyBundle.fromJson(value);

            assertThat(new String[] {bundle.getSuite(), bundle.getMlKem1024PublicKey(),
                bundle.getEcdhP384PublicKey(), bundle.getMlDsa87PublicKey(), bundle.getEcdsaP384PublicKey()})
                    .as(value.toString()).containsOnlyNulls();
            assertRefusedAsTheExpectedKey(bundle, value.toString());
            assertFingerprintRefused(bundle, value.toString());
        }
    }

    @Test
    void aPrivateKeyBundleGivenAsAPublicOneReadsAndIsRefusedWhereItIsUsed() throws Exception {
        JsonNode reference = ParityVectorsHolder.SECTION.get("privateBundle");
        Map<String, Object> source = null;
        for (Object item : Pq1VectorSupport.vectors("capsa.json", "capsa")) {
            if (reference.get("id").asText().equals(obj(item).get("id"))) {
                source = obj(item);
            }
        }
        assertThat(source).isNotNull();
        Object party = Pq1VectorSupport.list(source.get("parties")).get(reference.get("party").asInt());
        JsonNode parsed = JsonMapper.getInstance().readTree(str(obj(party), "privateKeyBundle"));

        PublicKeyBundle bundle = PublicKeyBundle.fromJson(parsed);
        assertRefusedAsTheExpectedKey(bundle, "the private key bundle");
        assertFingerprintRefused(bundle, "the private key bundle");
    }

    @Test
    void getCapsaOpensTheUnchangedResponse() {
        assertThat(decryptRefusal(Holder.BASE)).isNull();
    }

    @Test
    void getCapsaRefusesEveryMalformedResponseWithTheCodeOfItsRow() {
        String message = Holder.SECTION.get("message").asText().replace("{capsaId}", Holder.CAPSA_ID);
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : Holder.SECTION.get("rejected")) {
            String vid = vector.get("id").asText();
            String code = vector.get("getCapsa").asText();
            CapsaraException error = decryptRefusal(mutated(vector.get("mutate")));
            if (error == null) {
                failures.add(vid + ": the capsa was opened");
            } else if (!code.equals(error.getCode())) {
                failures.add(vid + ": " + error.getCode() + ", expected " + code);
            } else if ("INVALID_RESPONSE".equals(code)) {
                Map<String, Object> details = new LinkedHashMap<>();
                details.put("capsaId", Holder.CAPSA_ID);
                details.put("reason", Holder.SECTION.get("reason").asText());
                details.put("member", vector.get("member").asText());
                if (!message.equals(error.getMessage()) || !details.equals(error.getDetails())) {
                    failures.add(vid + ": " + error.getMessage() + ", " + error.getDetails());
                }
            } else if (!vector.get("getCapsaMessage").asText().equals(error.getMessage())
                    || !Map.of("capsaId", Holder.CAPSA_ID).equals(error.getDetails())) {
                failures.add(vid + ": " + error.getMessage() + ", " + error.getDetails());
            }
        }
        assertThat(failures).as(failures.size() + " rejected vectors failed through getCapsa:\n"
                + String.join("\n", failures)).isEmpty();
    }

    /** The refusal the private key text overload of the decryptor gives, or null when the capsa opens. */
    private static CapsaraException textOverloadRefusal(JsonNode response) {
        try (DecryptedCapsa decrypted = CapsaDecryptor.decrypt(
                CapsaDecryptor.parseCapsaText(response.toString(), Holder.CAPSA_ID), Holder.PRIVATE_KEY, null,
                Holder.CAPSA_ID, Holder.PARTY_ID, false)) {
            assertThat(decrypted).isNotNull();
            return null;
        } catch (CapsaraException e) {
            return e;
        }
    }

    @Test
    void thePrivateKeyTextOverloadOpensTheBaseAndRunsTheShapeCheckToo() {
        assertThat(textOverloadRefusal(Holder.BASE)).isNull();

        JsonNode removed = mutated(JsonMapper.getInstance().createObjectNode().set("remove",
                JsonMapper.getInstance().createArrayNode().add("totalSize")));
        CapsaraException error = textOverloadRefusal(removed);

        assertThat(error).isNotNull();
        assertThat(error.getCode()).isEqualTo("INVALID_RESPONSE");
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("capsaId", Holder.CAPSA_ID);
        details.put("reason", Holder.SECTION.get("reason").asText());
        details.put("member", "totalSize");
        assertThat(error.getDetails()).isEqualTo(details);
    }
}
