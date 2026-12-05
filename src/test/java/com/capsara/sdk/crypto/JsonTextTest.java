package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.JsonText;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.json.StrictJson;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Tests of the order in which JSON text is read: its encoding, then its grammar, then its members. */
class JsonTextTest {

    /** A code function that records each path it is asked about. */
    private static final class Recorder implements Function<List<Object>, String> {
        private final String code;
        private final List<List<Object>> paths = new ArrayList<>();

        Recorder(String code) {
            this.code = code;
        }

        @Override
        public String apply(List<Object> path) {
            paths.add(path);
            return code;
        }
    }

    private static List<Object> path(Object... steps) {
        return new ArrayList<>(Arrays.asList(steps));
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static final String LONE_HIGH = String.valueOf((char) 0xd800);

    // ---- accepted text ----

    @Test
    void parse_readsAStringAndItsBytesToTheSameTree() {
        String text = "{\"id\":\"capsa_x\",\"files\":[{\"size\":1}],\"label\":\"caf\u00e9\"}";
        Object fromString = JsonText.parse(text, JsonText::capsaFaultCode);
        Object fromBytes = JsonText.parse(bytes(text), JsonText::capsaFaultCode);
        assertThat(fromString).isEqualTo(fromBytes);
        assertThat(((Map<?, ?>) fromString).get("label")).isEqualTo("caf\u00e9");
    }

    @Test
    void parse_readsJsonThatIsNotAnObject() {
        assertThat(JsonText.parse("[1,2]", JsonText::capsaFaultCode)).isInstanceOf(List.class);
        assertThat(JsonText.parse(bytes("null"), JsonText::capsaFaultCode)).isSameAs(StrictJson.NULL);
    }

    @Test
    void parse_neverAsksForACodeWhenTheTextIsFine() {
        Recorder recorder = new Recorder(Suite.VALIDATION_ERROR);
        JsonText.parse("{\"a\":{\"b\":[1,\"\ud83d\ude00\"]}}", recorder);
        JsonText.parse(bytes("{\"a\":1}"), recorder);
        assertThat(recorder.paths).isEmpty();
    }

    @Test
    void parse_acceptsAValidSurrogatePairWrittenAsAnEscapeOrRaw() {
        Map<?, ?> escaped = (Map<?, ?>) JsonText.parse("{\"k\":\"\\ud83d\\ude00\"}", JsonText::capsaFaultCode);
        Map<?, ?> raw = (Map<?, ?>) JsonText.parse(bytes("{\"k\":\"\ud83d\ude00\"}"), JsonText::capsaFaultCode);
        assertThat(escaped.get("k")).isEqualTo(raw.get("k"));
    }

    // ---- encoding first ----

    @Test
    void parse_refusesBytesThatAreNotUtf8WithTheCodeOfTheWholeText() {
        byte[] invalid = {'{', '"', 'a', '"', ':', '"', (byte) 0xff, '"', '}'};
        Recorder recorder = new Recorder(Suite.INVALID_PUBLIC_KEY);
        assertThatThrownBy(() -> JsonText.parse(invalid, recorder)).isInstanceOfSatisfying(SuiteException.class,
                error -> {
                    assertThat(error.getCode()).isEqualTo(Suite.INVALID_PUBLIC_KEY);
                    assertThat(error.getMessage()).isEqualTo(Suite.messageFor(Suite.INVALID_PUBLIC_KEY));
                });
        assertThat(recorder.paths).containsExactly(path());
    }

    @Test
    void parse_givesTheNotUnicodeMessageWhenTheCodeIsAValidationError() {
        byte[] invalid = {'{', (byte) 0xc3, '}'};
        assertThatThrownBy(() -> JsonText.parse(invalid, JsonText::capsaFaultCode)).isInstanceOfSatisfying(
                SuiteException.class, error -> {
                    assertThat(error.getCode()).isEqualTo(Suite.VALIDATION_ERROR);
                    assertThat(error.getMessage()).isEqualTo(Suite.NOT_UNICODE_MESSAGE);
                });
    }

    @Test
    void parse_refusesAStringWithAnUnpairedSurrogateWithTheCodeOfTheWholeText() {
        for (String text : new String[] {"{\"a\":\"" + LONE_HIGH + "\"}", "{\"a\":\"" + (char) 0xdc00 + "\"}",
            LONE_HIGH}) {
            Recorder recorder = new Recorder(Suite.INVALID_SIGNATURE_SET);
            assertThatThrownBy(() -> JsonText.parse(text, recorder)).isInstanceOfSatisfying(SuiteException.class,
                    error -> assertThat(error.getCode()).isEqualTo(Suite.INVALID_SIGNATURE_SET));
            assertThat(recorder.paths).containsExactly(path());
        }
    }

    @Test
    void parse_refusesARawLoneSurrogateFollowedByAnEscapedLowSurrogateBeforeParsing() {
        // Read as text and then decoded, the raw high half and the escaped low half would join into a valid
        // pair; the string is refused first, with the code of the whole text and not of any object in it
        String text = "{\"creatorSigningKeys\":{\"k\":\"" + LONE_HIGH + "\\udc00\"}}";
        Recorder recorder = new Recorder("CODE_FOR_THE_TEXT");
        assertThatThrownBy(() -> JsonText.parse(text, recorder)).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getCode()).isEqualTo("CODE_FOR_THE_TEXT"));
        assertThat(recorder.paths).containsExactly(path());

        assertThatThrownBy(() -> JsonText.parse(text, JsonText::capsaFaultCode)).isInstanceOfSatisfying(
                SuiteException.class, error -> {
                    assertThat(error.getCode()).isEqualTo(Suite.VALIDATION_ERROR);
                    assertThat(error.getMessage()).isEqualTo(Suite.NOT_UNICODE_MESSAGE);
                });
    }

    @Test
    void parse_refusesTheEncodingBeforeItLooksAtTheGrammar() {
        Recorder recorder = new Recorder(Suite.VALIDATION_ERROR);
        assertThatThrownBy(() -> JsonText.parse(new byte[] {'{', (byte) 0xff}, recorder))
                .isInstanceOf(SuiteException.class);
        assertThatThrownBy(() -> JsonText.parse("{\"a\":" + LONE_HIGH, recorder))
                .isInstanceOf(SuiteException.class);
    }

    // ---- grammar second ----

    @Test
    void parse_signalsTextThatIsNotJsonWithoutACode() {
        Recorder recorder = new Recorder(Suite.VALIDATION_ERROR);
        for (String text : new String[] {"", "not json", "{\"a\":1,", "{} {}", "{'a':1}", "[1,]"}) {
            assertThatThrownBy(() -> JsonText.parse(text, recorder)).as(text)
                    .isInstanceOf(StrictJson.NotJsonException.class);
            assertThatThrownBy(() -> JsonText.parse(bytes(text), recorder)).as(text)
                    .isInstanceOf(StrictJson.NotJsonException.class);
        }
        assertThat(recorder.paths).isEmpty();
    }

    @Test
    void parse_refusesABomAsNotJson() {
        byte[] withBom = {(byte) 0xef, (byte) 0xbb, (byte) 0xbf, '{', '}'};
        assertThatThrownBy(() -> JsonText.parse(withBom, JsonText::capsaFaultCode))
                .isInstanceOf(StrictJson.NotJsonException.class);
    }

    @Test
    void parse_refusesTextNestedSixtyFiveDeepAsNotJson() {
        String deep = "[".repeat(65) + "]".repeat(65);
        assertThatThrownBy(() -> JsonText.parse(deep, JsonText::capsaFaultCode))
                .isInstanceOf(StrictJson.NotJsonException.class);
        assertThat(JsonText.parse("[".repeat(64) + "]".repeat(64), JsonText::capsaFaultCode)).isNotNull();
    }

    @Test
    void parse_doesNotReportADuplicateThatComesBeforeASyntaxError() {
        Recorder recorder = new Recorder(Suite.VALIDATION_ERROR);
        assertThatThrownBy(() -> JsonText.parse("{\"a\":1,\"a\":2,", recorder))
                .isInstanceOf(StrictJson.NotJsonException.class);
        assertThatThrownBy(() -> JsonText.parse(bytes("{\"a\":1,\"a\":2} trailing"), recorder))
                .isInstanceOf(StrictJson.NotJsonException.class);
        assertThatThrownBy(() -> JsonText.parse("{\"a\":1,\"a\":2,\"b\":" + "[".repeat(65), recorder))
                .isInstanceOf(StrictJson.NotJsonException.class);
        assertThat(recorder.paths).isEmpty();
    }

    // ---- members last ----

    @Test
    void parse_refusesADuplicateMemberWithTheCodeOfTheObjectThatHoldsIt() {
        Recorder recorder = new Recorder(Suite.INVALID_KEM_CIPHERTEXT);
        String text = "{\"keychain\":{\"keys\":[{\"party\":\"a\"},{\"iv\":\"x\",\"iv\":\"y\"}]}}";
        assertThatThrownBy(() -> JsonText.parse(text, recorder)).isInstanceOfSatisfying(SuiteException.class,
                error -> {
                    assertThat(error.getCode()).isEqualTo(Suite.INVALID_KEM_CIPHERTEXT);
                    assertThat(error.getMessage()).isEqualTo(Suite.messageFor(Suite.INVALID_KEM_CIPHERTEXT));
                });
        assertThat(recorder.paths).containsExactly(path("keychain", "keys", 1));
    }

    @Test
    void parse_givesTheDuplicateMemberMessageForAValidationError() {
        for (Object input : new Object[] {"{\"id\":\"a\",\"id\":\"b\"}", bytes("{\"id\":\"a\",\"id\":\"b\"}")}) {
            ThrowingParse parse = () -> input instanceof String
                    ? JsonText.parse((String) input, JsonText::capsaFaultCode)
                    : JsonText.parse((byte[]) input, JsonText::capsaFaultCode);
            assertThatThrownBy(parse::run).isInstanceOfSatisfying(SuiteException.class, error -> {
                assertThat(error.getCode()).isEqualTo(Suite.VALIDATION_ERROR);
                assertThat(error.getMessage()).isEqualTo(Suite.DUPLICATE_MEMBER_MESSAGE);
            });
        }
    }

    /** A parse that may throw, so one loop can try a string and bytes alike. */
    private interface ThrowingParse {
        Object run();
    }

    @Test
    void parse_treatsAnEscapedSpellingOfAMemberNameAsADuplicate() {
        assertThatThrownBy(() -> JsonText.parse("{\"id\":1,\"\\u0069d\":2}", JsonText::capsaFaultCode))
                .isInstanceOfSatisfying(SuiteException.class,
                        error -> assertThat(error.getCode()).isEqualTo(Suite.VALIDATION_ERROR));
    }

    @Test
    void parse_refusesAnEscapedUnpairedSurrogateWithTheCodeOfTheObjectThatHoldsIt() {
        assertThatThrownBy(() -> JsonText.parse("{\"metadata\":{\"label\":\"\\ud800\"}}", JsonText::capsaFaultCode))
                .isInstanceOfSatisfying(SuiteException.class, error -> {
                    assertThat(error.getCode()).isEqualTo(Suite.VALIDATION_ERROR);
                    assertThat(error.getMessage()).isEqualTo(Suite.DUPLICATE_MEMBER_MESSAGE);
                });
        assertThatThrownBy(() -> JsonText.parse("{\"creatorSigningKeys\":{\"h\":\"\\udc00\"}}",
                JsonText::capsaFaultCode)).isInstanceOfSatisfying(SuiteException.class,
                error -> assertThat(error.getCode()).isEqualTo(Suite.INVALID_PUBLIC_KEY));
    }

    @Test
    void parse_reportsTheFirstFaultInTextOrder() {
        String text = "{\"creatorSigningKeys\":{\"h\":1,\"h\":2},\"id\":1,\"id\":2}";
        assertThatThrownBy(() -> JsonText.parse(text, JsonText::capsaFaultCode)).isInstanceOfSatisfying(
                SuiteException.class, error -> assertThat(error.getCode()).isEqualTo(Suite.INVALID_PUBLIC_KEY));
        String reversed = "{\"id\":1,\"id\":2,\"creatorSigningKeys\":{\"h\":1,\"h\":2}}";
        assertThatThrownBy(() -> JsonText.parse(reversed, JsonText::capsaFaultCode)).isInstanceOfSatisfying(
                SuiteException.class, error -> assertThat(error.getCode()).isEqualTo(Suite.VALIDATION_ERROR));
    }

    @Test
    void parse_neverMentionsTheMemberNameOrValueInTheMessage() {
        assertThatThrownBy(() -> JsonText.parse("{\"secretName\":1,\"secretName\":2}", JsonText::capsaFaultCode))
                .isInstanceOfSatisfying(SuiteException.class,
                        error -> assertThat(error.getMessage()).doesNotContain("secretName"));
    }

    // ---- the fault code of a capsa ----

    @Test
    void capsaFaultCode_isAValidationErrorForTheCapsaAndMostOfItsObjects() {
        assertThat(JsonText.capsaFaultCode(path())).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(JsonText.capsaFaultCode(path("metadata"))).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(JsonText.capsaFaultCode(path("keychain", "keys", 0))).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(JsonText.capsaFaultCode(path("files", 2))).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(JsonText.capsaFaultCode(Collections.singletonList(0))).isEqualTo(Suite.VALIDATION_ERROR);
    }

    @Test
    void capsaFaultCode_isInvalidPublicKeyInsideCreatorSigningKeys() {
        assertThat(JsonText.capsaFaultCode(path("creatorSigningKeys"))).isEqualTo(Suite.INVALID_PUBLIC_KEY);
        assertThat(JsonText.capsaFaultCode(path("creatorSigningKeys", "nested"))).isEqualTo(Suite.INVALID_PUBLIC_KEY);
    }

    @Test
    void capsaFaultCode_isAValidationErrorInsideALegacyCreatorKeyBundle() {
        assertThat(JsonText.capsaFaultCode(path("creatorKeyBundle"))).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(JsonText.capsaFaultCode(path("creatorKeyBundle", "nested"))).isEqualTo(Suite.VALIDATION_ERROR);
    }

    @Test
    void capsaFaultCode_isInvalidSignatureSetInsideAnElementOfSignaturesNotForSignaturesItself() {
        assertThat(JsonText.capsaFaultCode(path("signatures", 0))).isEqualTo(Suite.INVALID_SIGNATURE_SET);
        assertThat(JsonText.capsaFaultCode(path("signatures", 1, "nested"))).isEqualTo(Suite.INVALID_SIGNATURE_SET);
        assertThat(JsonText.capsaFaultCode(path("signatures"))).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(JsonText.capsaFaultCode(path("signatures", "nested"))).isEqualTo(Suite.VALIDATION_ERROR);
    }

    @Test
    void capsaFaultCode_looksOnlyAtTheFirstStepOfThePath() {
        assertThat(JsonText.capsaFaultCode(path("metadata", "creatorSigningKeys"))).isEqualTo(Suite.VALIDATION_ERROR);
        assertThat(JsonText.capsaFaultCode(path("files", "signatures", 0))).isEqualTo(Suite.VALIDATION_ERROR);
    }
}
