package com.capsara.sdk.pq1;

import static com.capsara.sdk.pq1.Pq1VectorSupport.absent;
import static com.capsara.sdk.pq1.Pq1VectorSupport.obj;
import static com.capsara.sdk.pq1.Pq1VectorSupport.str;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.internal.json.JsonMapper;
import com.capsara.sdk.internal.json.StrictJson;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaVerification;
import com.capsara.sdk.models.ExpectedCreatorKey;
import com.capsara.sdk.models.PublicKeyBundle;
import com.capsara.sdk.models.VerifyCapsaOptions;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The vectors of {@code verify-capsa.json}, run against {@code CapsaraClient.verifyCapsa}. Each vector names
 * a capsa of {@code capsa.json} or {@code negative.json} and states the code it is refused with, or the
 * creator it establishes. No private key is used anywhere in this file.
 */
class Pq1VerifyCapsaVectorTest {

    private static final int VECTOR_TOTAL = 212;

    private static final class Holder {
        static final List<Object> VERIFY = Pq1VectorSupport.vectors("verify-capsa.json", "verify-capsa");
        static final List<Object> CAPSA = Pq1VectorSupport.vectors("capsa.json", "capsa");
        static final List<Object> NEGATIVE = Pq1VectorSupport.vectors("negative.json", "negative");
    }

    /** The capsa a vector names: its text (or object), the ID it was requested by, and whether it is text. */
    private static final class Source {
        private final Object capsa;
        private final String text;
        private final String requestedId;

        Source(Object capsa, String text, String requestedId) {
            this.capsa = capsa;
            this.text = text;
            this.requestedId = requestedId;
        }
    }

    private static Map<String, Object> byId(List<Object> vectors, String id) {
        for (Object item : vectors) {
            if (id.equals(obj(item).get("id"))) {
                return obj(item);
            }
        }
        throw new AssertionError("no vector " + id);
    }

    private static Source sourceOf(Map<String, Object> vector) {
        Map<String, Object> source = obj(vector.get("source"));
        String file = str(source, "file");
        if ("capsa.json".equals(file)) {
            Map<String, Object> capsaVector = byId(Holder.CAPSA, str(source, "id"));
            for (Object response : Pq1VectorSupport.list(capsaVector.get("responses"))) {
                if (str(source, "partyId").equals(obj(response).get("partyId"))) {
                    Object capsa = mutated(obj(response).get("capsa"), vector.get("mutate"));
                    return new Source(capsa, Pq1VectorSupport.toJson(capsa), str(capsaVector, "requestedId"));
                }
            }
            throw new AssertionError("no response of " + str(source, "id") + " for " + source.get("partyId"));
        }
        Map<String, Object> input = obj(byId(Holder.NEGATIVE, str(source, "id")).get("input"));
        String requestedId = str(input, "requestedId");
        if (input.get("capsaText") instanceof String) {
            return new Source(null, (String) input.get("capsaText"), requestedId);
        }
        if (input.containsKey("capsaTextParts")) {
            Map<String, Object> parts = obj(input.get("capsaTextParts"));
            int unit = Integer.parseInt(str(parts, "loneCodeUnitHex"), 16);
            return new Source(null, str(parts, "before") + (char) unit + str(parts, "after"), requestedId);
        }
        return new Source(input.get("capsa"), Pq1VectorSupport.toJson(input.get("capsa")), requestedId);
    }

    /** A copy of a parsed tree, so that a member can be changed without changing the stored vector. */
    private static Object copyOf(Object tree) {
        if (tree instanceof Map) {
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) tree).entrySet()) {
                copy.put((String) entry.getKey(), copyOf(entry.getValue()));
            }
            return copy;
        }
        if (tree instanceof List) {
            List<Object> copy = new ArrayList<>();
            for (Object item : (List<?>) tree) {
                copy.add(copyOf(item));
            }
            return copy;
        }
        return tree;
    }

    /** The capsa with one member taken away or set, as the vector's {@code mutate} says. */
    @SuppressWarnings("unchecked")
    private static Object mutated(Object capsa, Object mutate) {
        if (mutate == null) {
            return capsa;
        }
        Map<String, Object> change = obj(mutate);
        boolean remove = change.containsKey("remove");
        List<Object> path = Pq1VectorSupport.list(remove ? change.get("remove") : change.get("set"));
        Object copy = copyOf(capsa);
        Object holder = copy;
        for (int i = 0; i < path.size() - 1; i++) {
            holder = step(holder, path.get(i));
        }
        Object last = path.get(path.size() - 1);
        if (holder instanceof Map) {
            if (remove) {
                ((Map<String, Object>) holder).remove((String) last);
            } else {
                ((Map<String, Object>) holder).put((String) last, change.get("value"));
            }
        } else {
            List<Object> items = (List<Object>) holder;
            int index = Integer.parseInt(((StrictJson.Num) last).token());
            if (remove) {
                items.remove(index);
            } else {
                items.set(index, change.get("value"));
            }
        }
        return copy;
    }

    private static Object step(Object holder, Object name) {
        if (holder instanceof Map) {
            return ((Map<?, ?>) holder).get(name);
        }
        return ((List<?>) holder).get(Integer.parseInt(((StrictJson.Num) name).token()));
    }

    /** The options a vector gives: a string is a fingerprint, an object is a public key bundle. */
    private static VerifyCapsaOptions optionsOf(Map<String, Object> vector) {
        Object key = vector.get("expectedCreatorKey");
        VerifyCapsaOptions options = new VerifyCapsaOptions();
        if (key instanceof String) {
            options.setExpectedCreatorKey(ExpectedCreatorKey.fromFingerprint((String) key));
        } else if (key != null) {
            options.setExpectedCreatorKey(
                    ExpectedCreatorKey.fromBundle(PublicKeyBundle.fromJson(StrictJson.toJsonNode(key))));
        }
        return options;
    }

    private static String idOf(Map<String, Object> vector, Source source) {
        return vector.get("requestedId") instanceof String ? (String) vector.get("requestedId")
                : source.requestedId;
    }

    /** What a call gave: the verification, or the code and reason it was refused with. */
    private static final class Outcome {
        private CapsaVerification value;
        private String code;
        private String reason;
        private Map<?, ?> details;
        private String message;
    }

    private interface Call {
        CapsaVerification run();
    }

    private static Outcome outcomeOf(Call call) {
        Outcome outcome = new Outcome();
        try {
            outcome.value = call.run();
        } catch (CapsaraException e) {
            outcome.code = e.getCode();
            outcome.message = e.getMessage();
            outcome.details = e.getDetails() instanceof Map ? (Map<?, ?>) e.getDetails() : null;
            if (e.getDetails() instanceof Map && ((Map<?, ?>) e.getDetails()).get("reason") instanceof String) {
                outcome.reason = (String) ((Map<?, ?>) e.getDetails()).get("reason");
            }
        }
        return outcome;
    }

    private static void check(String vid, Map<String, Object> vector, Outcome outcome, List<String> failures) {
        Object want = vector.get("expectedCode");
        String wantCode = absent(want) ? null : (String) want;
        if (!java.util.Objects.equals(outcome.code, wantCode)) {
            failures.add(vid + ": code " + outcome.code + ", expected " + wantCode);
            return;
        }
        Object wantReason = vector.get("expectedReason");
        String reason = wantReason instanceof String ? (String) wantReason : null;
        if (!java.util.Objects.equals(outcome.reason, reason)) {
            failures.add(vid + ": reason " + outcome.reason + ", expected " + reason);
        }
        if (wantCode != null) {
            // The refusal carries the vector's message and details, exactly; null details are none
            if (!java.util.Objects.equals(vector.get("expectedMessage"), outcome.message)) {
                failures.add(vid + ": message " + outcome.message + ", expected " + vector.get("expectedMessage"));
            }
            Object wantDetails = vector.get("expectedDetails");
            boolean noDetails = outcome.details == null || outcome.details.isEmpty();
            if (absent(wantDetails) ? !noDetails : noDetails || !Pq1VectorSupport.sameJson(wantDetails, outcome.details)) {
                failures.add(vid + ": details " + outcome.details + ", expected " + wantDetails);
            }
            return;
        }
        CapsaVerification value = outcome.value;
        Map<String, Object> expected = obj(vector.get("expected"));
        if (value == null || !value.isVerified()
                || !Arrays.asList("ML-DSA-87", "ECDSA-P384-SHA384").equals(value.getAlgorithms())
                || !str(expected, "capsaId").equals(value.getCapsaId())
                || !str(expected, "suite").equals(value.getSuite())
                || !str(expected, "creator").equals(value.getCreator())
                || !str(expected, "creatorKeyFingerprint").equals(value.getCreatorKeyFingerprint())) {
            failures.add(vid + ": the verification is not the expected one");
        }
    }

    @Test
    void verifyCapsaVectors() {
        assertThat(Holder.VERIFY).as("number of verify-capsa vectors").hasSize(VECTOR_TOTAL);
        List<String> failures = new ArrayList<>();
        for (Object item : Holder.VERIFY) {
            Map<String, Object> vector = obj(item);
            String vid = str(vector, "id");
            try {
                Source source = sourceOf(vector);
                Outcome outcome = outcomeOf(() -> CapsaraClient.verifyCapsa(source.text, idOf(vector, source),
                        optionsOf(vector)));
                check(vid, vector, outcome, failures);
            } catch (RuntimeException | AssertionError e) {
                failures.add(vid + ": unexpected " + e);
            }
        }
        assertThat(failures).as(failures.size() + " of " + VECTOR_TOTAL + " verify-capsa vectors failed:\n"
                + String.join("\n", failures)).isEmpty();
    }

    @Test
    void aCapsaThatIsNotGivenAsTextIsAMissingArgument() {
        Outcome outcome = outcomeOf(() -> CapsaraClient.verifyCapsa((String) null, "capsa_AAAAAAAAAAAAAAAAAAAAAA"));

        assertThat(outcome.code).isEqualTo("VALIDATION_ERROR");
    }

    @Test
    void getCapsaRawGivesTheTextTheServerSentWhichVerifiesAndStaysOutOfTheCapsaWrittenToJson() throws Exception {
        Map<String, Object> vector = byId(Holder.VERIFY, "V-pin-01");
        Source source = sourceOf(vector);
        // The body as a server writes it need not be the text a JSON library would write
        String body = "  " + source.text + "\n";
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        try (StubServer server = new StubServer(); CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
            server.set("/api/capsas/" + source.requestedId, StubServer.json(200, body));
            Capsa capsa = client.getCapsaRawAsync(source.requestedId).join();

            assertThat(capsa.getJson()).isEqualTo(body);
            JsonNode written = JsonMapper.getInstance().readTree(JsonMapper.getInstance().writeValueAsString(capsa));
            assertThat(written.has("json")).isFalse();
            assertThat(written).isEqualTo(JsonMapper.getInstance().readTree(source.text));
            Outcome outcome = outcomeOf(() -> CapsaraClient.verifyCapsa(capsa.getJson(), source.requestedId));
            check("V-pin-01", vector, outcome, new ArrayList<>());
            assertThat(outcome.value.getCreatorKeyFingerprint())
                    .isEqualTo(str(obj(vector.get("expected")), "creatorKeyFingerprint"));
        }
    }

    @Test
    void namesBothFingerprintsWhenTheCreatorKeyIsNotTheExpectedOne() {
        Map<String, Object> vector = byId(Holder.VERIFY, "V-pin-02");
        String actual = str(obj(byId(Holder.VERIFY, "V-pin-01").get("expected")), "creatorKeyFingerprint");
        Source source = sourceOf(vector);
        Outcome outcome = outcomeOf(() -> CapsaraClient.verifyCapsa(source.text, idOf(vector, source),
                optionsOf(vector)));

        assertThat(outcome.code).isEqualTo("FINGERPRINT_MISMATCH");
        Map<String, Object> want = new LinkedHashMap<>();
        want.put("capsaId", source.requestedId);
        want.put("reason", "CREATOR_KEY_NOT_EXPECTED");
        want.put("expected", vector.get("expectedCreatorKey"));
        want.put("actual", actual);
        assertThat(outcome.details).isEqualTo(want);
    }

    @Test
    void aResultCannotBeChanged() {
        // Java has no setter or public field on the result, and its algorithm list refuses changes
        for (java.lang.reflect.Method method : CapsaVerification.class.getMethods()) {
            assertThat(method.getName()).as("public method " + method).doesNotStartWith("set");
        }
        for (java.lang.reflect.Field field : CapsaVerification.class.getFields()) {
            assertThat(java.lang.reflect.Modifier.isFinal(field.getModifiers())).as("public field " + field).isTrue();
        }
        Map<String, Object> vector = byId(Holder.VERIFY, "V-pin-01");
        Source source = sourceOf(vector);
        CapsaVerification result = CapsaraClient.verifyCapsa(source.text, source.requestedId);

        assertThatThrownBy(() -> result.getAlgorithms().add("other")).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void namesTheCapsaWhenTheExpectedPublicKeyBundleIsNotAValidOne() {
        Map<String, Object> vector = byId(Holder.VERIFY, "V-pin-05");
        Source source = sourceOf(vector);
        Outcome outcome = outcomeOf(() -> CapsaraClient.verifyCapsa(source.text, idOf(vector, source),
                optionsOf(vector)));

        assertThat(outcome.code).isEqualTo("INVALID_PUBLIC_KEY");
        Map<String, Object> want = new LinkedHashMap<>();
        want.put("capsaId", source.requestedId);
        assertThat(outcome.details).isEqualTo(want);
    }

    @Test
    void aValidPublicKeyBundleReadByFromJsonHasTheFingerprintTheVectorStates() {
        Map<String, Object> party = null;
        for (Object item : Holder.CAPSA) {
            if ("capsa-001".equals(obj(item).get("id"))) {
                party = obj(Pq1VectorSupport.list(obj(item).get("parties")).get(0));
            }
        }
        assertThat(party).isNotNull();

        PublicKeyBundle bundle = PublicKeyBundle.fromJson(StrictJson.toJsonNode(party.get("publicKeyBundle")));

        assertThat(bundle.fingerprint()).isEqualTo(str(party, "fingerprint"));
    }

    @Test
    void publicKeyBundleFromJsonOnlyReadsAndAnInvalidBundleIsRefusedWhereItIsUsed() throws Exception {
        JsonNode section = ParityVectors.load().get("publicKeyBundleFromJson");
        String[] names = {"suite", "mlKem1024PublicKey", "ecdhP384PublicKey", "mlDsa87PublicKey", "ecdsaP384PublicKey"};
        for (JsonNode row : section.get("rows")) {
            PublicKeyBundle bundle = PublicKeyBundle.fromJson(row.get("value"));
            String[] read = {bundle.getSuite(), bundle.getMlKem1024PublicKey(), bundle.getEcdhP384PublicKey(),
                bundle.getMlDsa87PublicKey(), bundle.getEcdsaP384PublicKey()};
            for (int i = 0; i < names.length; i++) {
                JsonNode member = row.get("value").get(names[i]);
                String want = member != null && member.isTextual() ? member.asText() : null;
                assertThat(read[i]).as(row.get("id").asText() + " " + names[i]).isEqualTo(want);
            }
            assertThatThrownBy(bundle::fingerprint).as(row.get("id").asText() + " fingerprint")
                    .isInstanceOfSatisfying(CapsaraException.class, e -> {
                        assertThat(e.getCode()).isEqualTo("INVALID_PUBLIC_KEY");
                        assertThat(e.getMessage()).isEqualTo(section.get("usedMessage").asText());
                    });
        }
        for (JsonNode id : section.get("used")) {
            Map<String, Object> vector = byId(Holder.VERIFY, id.asText());
            Source source = sourceOf(vector);
            PublicKeyBundle bundle = PublicKeyBundle.fromJson(StrictJson.toJsonNode(vector.get("expectedCreatorKey")));
            VerifyCapsaOptions options = new VerifyCapsaOptions();
            options.setExpectedCreatorKey(ExpectedCreatorKey.fromBundle(bundle));
            Outcome outcome = outcomeOf(() -> CapsaraClient.verifyCapsa(source.text, idOf(vector, source), options));

            List<String> failures = new ArrayList<>();
            check(id.asText(), vector, outcome, failures);
            assertThat(failures).as(String.join("\n", failures)).isEmpty();
        }
    }
}
