package com.capsara.sdk.internal.json;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StrictJsonTest {

    private static StrictJson.Parsed parse(String text) {
        return StrictJson.parse(text);
    }

    private static void assertNotJson(String text) {
        assertThatThrownBy(() -> StrictJson.parse(text)).as(text).isInstanceOf(StrictJson.NotJsonException.class);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> arr(Object value) {
        return (List<Object>) value;
    }

    private static List<Object> path(Object... steps) {
        return new ArrayList<>(Arrays.asList(steps));
    }

    private static String nestedArrays(int depth) {
        return "[".repeat(depth) + "]".repeat(depth);
    }

    private static String nestedObjects(int depth) {
        return "{\"a\":".repeat(depth - 1) + "{}" + "}".repeat(depth - 1);
    }

    // ---- grammar ----

    @Test
    void parse_acceptsEveryKindOfValue() {
        assertThat(parse("true").value()).isEqualTo(Boolean.TRUE);
        assertThat(parse("false").value()).isEqualTo(Boolean.FALSE);
        assertThat(parse("null").value()).isSameAs(StrictJson.NULL);
        assertThat(parse("\"text\"").value()).isEqualTo("text");
        assertThat(parse("{}").value()).isEqualTo(new java.util.LinkedHashMap<>());
        assertThat(parse("[]").value()).isEqualTo(new ArrayList<>());
        assertThat(parse("12").value()).isInstanceOf(StrictJson.Num.class);
    }

    @Test
    void parse_acceptsJsonWhitespaceAroundAndInsideTheValue() {
        Object value = parse(" \t\r\n{ \"a\" : [ 1 , 2 ] ,\n\"b\":\t{ } }\r\n").value();
        assertThat(obj(value)).containsOnlyKeys("a", "b");
        assertThat(arr(obj(value).get("a"))).hasSize(2);
    }

    @Test
    void parse_acceptsTheNumberFormsOfTheGrammar() {
        for (String token : new String[] {"0", "-0", "1", "-1", "10", "0.5", "-0.5", "1.0", "1e3", "1E3", "1e+3",
            "1e-3", "1.5e10", "0e0", "123456789012345678901234567890"}) {
            assertThat(parse(token).value()).as(token).isInstanceOf(StrictJson.Num.class);
        }
    }

    @Test
    void parse_refusesNumbersThatAreNotJson() {
        for (String text : new String[] {"01", "-01", "00", "1.", ".5", "+1", "1e", "1e+", "1e-", "-", "--1", "0x10",
            "1_000", "NaN", "Infinity", "-Infinity", "1.5.5", "1e5.5", "- 1"}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesTrailingCommas() {
        for (String text : new String[] {"[1,]", "{\"a\":1,}", "[,]", "[,1]", "{,}", "{,\"a\":1}", "[1,,2]"}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesBadObjectAndArraySyntax() {
        for (String text : new String[] {"{a:1}", "{'a':1}", "{\"a\" 1}", "{\"a\":}", "{\"a\"}", "{1:2}", "[1 2]",
            "{\"a\":1 \"b\":2}", "[", "]", "{", "}", "[}", "{]", "{\"a\":1", "[1", "{\"a\"", "{\"a\":"}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesBareControlCharactersInStrings() {
        for (int unit = 0; unit < 0x20; unit++) {
            assertNotJson("\"a" + (char) unit + "b\"");
        }
        assertNotJson("{\"a\nb\":1}");
        assertNotJson("{\"a\":\"line\nbreak\"}");
        assertNotJson("\"tab\there\"");
    }

    @Test
    void parse_acceptsEveryPermittedEscape() {
        assertThat(parse("\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"").value()).isEqualTo("\"\\/\b\f\n\r\t");
        assertThat(parse("\"\\u0041\\u00e9\\u00E9\"").value()).isEqualTo("A\u00e9\u00e9");
        assertThat(parse("\"\\u0000\"").value()).isEqualTo("\u0000");
    }

    @Test
    void parse_refusesBadEscapes() {
        for (String text : new String[] {"\"\\x41\"", "\"\\a\"", "\"\\u12\"", "\"\\u12G4\"", "\"\\uZZZZ\"",
            "\"\\u+123\"", "\"\\u 123\"", "\"\\\"", "\"abc\\", "\"\\u\"", "\"\\U0041\"", "\"\\'\"", "\"\\0\""}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesUnterminatedStringsAndLiterals() {
        for (String text : new String[] {"\"abc", "\"", "tru", "fals", "nul", "True", "NULL", "undefined", "'a'"}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesTextAfterTheValue() {
        for (String text : new String[] {"1 2", "{} {}", "[]x", "\"a\"\"b\"", "null null", "true,", "{}}", "[]]",
            "1 /* c */", "nullx", "truefalse", "{} \u0000"}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesEmptyAndBlankText() {
        for (String text : new String[] {"", " ", "\n", "\t\r\n "}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesWhitespaceOtherThanTheFourJsonOnes() {
        for (String text : new String[] {"\u00a0{}", "{}\u00a0", "\u2028{}", "{}\u2029", "\ufeff{}", "\u000b{}",
            "\u000c{}", "[1,\u00a02]"}) {
            assertNotJson(text);
        }
    }

    @Test
    void parse_refusesComments() {
        for (String text : new String[] {"// c\n{}", "{} // c", "/* c */ {}", "{\"a\":1 /* c */}"}) {
            assertNotJson(text);
        }
    }

    // ---- values ----

    @Test
    void parse_keepsEveryNumberTokenVerbatim() {
        List<Object> items = arr(parse("[1, 1.0, 1e3, -0, 1E+2, 0.10, 123456789012345678901234567890]").value());
        List<String> tokens = new ArrayList<>();
        for (Object item : items) {
            tokens.add(((StrictJson.Num) item).token());
        }
        assertThat(tokens).containsExactly("1", "1.0", "1e3", "-0", "1E+2", "0.10",
                "123456789012345678901234567890");
        assertThat(items.get(0).toString()).isEqualTo("1");
        assertThat(items.get(2).toString()).isEqualTo("1e3");
    }

    @Test
    void parse_givesEachNumberTheValueOfADoubleParser() {
        List<Object> items = arr(parse("[1, 1.5, 1e3, -2.5e-1, 9007199254740993, 1e-400]").value());
        assertThat(((StrictJson.Num) items.get(0)).value()).isEqualTo(1.0);
        assertThat(((StrictJson.Num) items.get(1)).value()).isEqualTo(1.5);
        assertThat(((StrictJson.Num) items.get(2)).value()).isEqualTo(1000.0);
        assertThat(((StrictJson.Num) items.get(3)).value()).isEqualTo(-0.25);
        assertThat(((StrictJson.Num) items.get(4)).value()).isEqualTo(9007199254740992.0);
        assertThat(((StrictJson.Num) items.get(5)).value()).isZero();
    }

    @Test
    void parse_numberTokenThatRoundsToInfinity_isNotJson() {
        for (String text : new String[] {"1e400", "-1e400", "[1e999]", "{\"a\":1E+400}",
            "1" + "0".repeat(400), "-0." + "0".repeat(10) + "1e+500"}) {
            assertThatThrownBy(() -> parse(text)).as(text).isInstanceOf(StrictJson.NotJsonException.class);
        }
    }

    @Test
    void parse_numberTokenOutOfRange_isNotJsonBeforeAnEarlierDuplicateIsReported() {
        assertThatThrownBy(() -> parse("{\"a\":1,\"a\":2,\"b\":1e400}"))
                .isInstanceOf(StrictJson.NotJsonException.class);
    }

    @Test
    void parse_largestDoubleAndUnderflow_areJson() {
        List<Object> items = arr(parse("[1.7976931348623157e308, -1.7976931348623157e308, 1e-400, -1e-400]").value());
        assertThat(((StrictJson.Num) items.get(0)).value()).isEqualTo(Double.MAX_VALUE);
        assertThat(((StrictJson.Num) items.get(1)).value()).isEqualTo(-Double.MAX_VALUE);
        assertThat(((StrictJson.Num) items.get(2)).value()).isZero();
        assertThat(((StrictJson.Num) items.get(3)).value()).isZero();
    }

    @Test
    void parse_representsObjectsAsOrderedMapsAndArraysAsLists() {
        Map<String, Object> value = obj(parse("{\"z\":1,\"a\":[true,null,\"x\"],\"m\":{\"k\":false}}").value());
        assertThat(new ArrayList<>(value.keySet())).containsExactly("z", "a", "m");
        assertThat(arr(value.get("a"))).containsExactly(Boolean.TRUE, StrictJson.NULL, "x");
        assertThat(obj(value.get("m")).get("k")).isEqualTo(Boolean.FALSE);
    }

    @Test
    void parse_tellsAJsonNullFromAMissingMember() {
        Map<String, Object> value = obj(parse("{\"a\":null}").value());
        assertThat(value.containsKey("a")).isTrue();
        assertThat(value.get("a")).isSameAs(StrictJson.NULL);
        assertThat(value.get("b")).isNull();
        assertThat(StrictJson.NULL.toString()).isEqualTo("null");
    }

    @Test
    void parse_decodesEscapesInNamesAndValues() {
        Map<String, Object> value = obj(parse("{\"na\\u006De\":\"v\\u0061l\\n\"}").value());
        assertThat(value.get("name")).isEqualTo("val\n");
    }

    @Test
    void parse_keepsAnEmptyNameAndNonAsciiText() {
        Map<String, Object> value = obj(parse("{\"\":1,\"caf\u00e9\":\"\u4e2d\"}").value());
        assertThat(value).containsKeys("", "caf\u00e9");
        assertThat(value.get("caf\u00e9")).isEqualTo("\u4e2d");
    }

    @Test
    void parse_keepsTheLastValueOfADuplicateMember() {
        Map<String, Object> value = obj(parse("{\"a\":1,\"a\":2}").value());
        assertThat(((StrictJson.Num) value.get("a")).token()).isEqualTo("2");
    }

    // ---- depth ----

    @Test
    void parse_acceptsExactlySixtyFourOpenArrays() {
        Object value = parse(nestedArrays(64)).value();
        for (int i = 0; i < 63; i++) {
            value = arr(value).get(0);
        }
        assertThat(arr(value)).isEmpty();
    }

    @Test
    void parse_refusesSixtyFiveOpenArrays() {
        assertNotJson(nestedArrays(65));
        assertNotJson(nestedArrays(200));
    }

    @Test
    void parse_acceptsExactlySixtyFourOpenObjectsAndRefusesSixtyFive() {
        assertThat(parse(nestedObjects(64)).value()).isInstanceOf(Map.class);
        assertNotJson(nestedObjects(65));
    }

    @Test
    void parse_countsObjectsAndArraysTogether() {
        String sixtyFour = "[{\"a\":".repeat(32) + "1" + "}]".repeat(32);
        assertThat(parse(sixtyFour).value()).isInstanceOf(List.class);
        String sixtyFive = "[" + "{\"a\":[".repeat(32) + "1" + "]}".repeat(32) + "]";
        assertNotJson(sixtyFive);
    }

    @Test
    void parse_acceptsAScalarInsideTheDeepestAllowedContainer() {
        assertThat(parse("[".repeat(64) + "1" + "]".repeat(64)).value()).isInstanceOf(List.class);
        assertNotJson("[".repeat(65) + "1" + "]".repeat(65));
    }

    @Test
    void parse_countsOnlyContainersThatAreOpenAtOnce() {
        String wide = "[" + "[],".repeat(500) + "[]]";
        assertThat(arr(parse(wide).value())).hasSize(501);
    }

    @Test
    void parse_refusesDeepTextBeforeItEverReportsAFault() {
        assertNotJson("{\"a\":1,\"a\":2,\"b\":" + nestedArrays(65) + "}");
    }

    // ---- duplicate member names and unpaired surrogates ----

    @Test
    void faultPath_isNullForTextWithoutAFault() {
        assertThat(parse("{\"a\":{\"x\":1},\"b\":{\"x\":2}}").faultPath()).isNull();
        assertThat(parse("{\"a\":{\"a\":1}}").faultPath()).isNull();
        assertThat(parse("[{\"a\":1},{\"a\":2}]").faultPath()).isNull();
        assertThat(parse("{\"k\":\"\ud83d\ude00\"}").faultPath()).isNull();
        assertThat(parse("{\"k\":\"\\ud83d\\ude00\"}").faultPath()).isNull();
    }

    @Test
    void faultPath_isTheRootForADuplicateAtTheTopLevel() {
        assertThat(parse("{\"a\":1,\"a\":2}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"a\":1,\"b\":2,\"a\":3}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"a\":1,\"a\":1}").faultPath()).isEqualTo(path());
    }

    @Test
    void faultPath_treatsAnEscapedSpellingOfANameAsTheSameName() {
        assertThat(parse("{\"a\":1,\"\\u0061\":2}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"\\u0061\\u0062\":1,\"ab\":2}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"x\":{\"s\\u0075ite\":1,\"suite\":2}}").faultPath()).isEqualTo(path("x"));
    }

    @Test
    void faultPath_isCaseSensitive() {
        assertThat(parse("{\"a\":1,\"A\":2}").faultPath()).isNull();
    }

    @Test
    void faultPath_namesTheNestedObjectThatHoldsTheDuplicate() {
        assertThat(parse("{\"x\":{\"a\":1,\"a\":2}}").faultPath()).isEqualTo(path("x"));
        assertThat(parse("{\"x\":{\"y\":{\"a\":1,\"a\":2}}}").faultPath()).isEqualTo(path("x", "y"));
        assertThat(parse("{\"creatorSigningKeys\":{\"h\":\"0\",\"h\":\"1\"}}").faultPath())
                .isEqualTo(path("creatorSigningKeys"));
    }

    @Test
    void faultPath_namesArrayElementsByIndex() {
        assertThat(parse("[{\"a\":1,\"a\":2}]").faultPath()).isEqualTo(path(0));
        assertThat(parse("[1,{\"a\":1},{\"b\":1,\"b\":2}]").faultPath()).isEqualTo(path(2));
        assertThat(parse("{\"signatures\":[{\"a\":1},{\"b\":1,\"b\":2}]}").faultPath())
                .isEqualTo(path("signatures", 1));
        assertThat(parse("{\"keychain\":{\"keys\":[{\"iv\":\"x\",\"iv\":\"y\"}]}}").faultPath())
                .isEqualTo(path("keychain", "keys", 0));
        assertThat(parse("[[{\"a\":1,\"a\":2}]]").faultPath()).isEqualTo(path(0, 0));
    }

    @Test
    void faultPath_isTheFirstFaultInTextOrder() {
        assertThat(parse("{\"p\":{\"a\":1,\"a\":2},\"q\":{\"b\":1,\"b\":2}}").faultPath()).isEqualTo(path("p"));
        assertThat(parse("{\"x\":{\"a\":1,\"a\":2},\"y\":1,\"y\":2}").faultPath()).isEqualTo(path("x"));
        assertThat(parse("{\"y\":1,\"y\":2,\"x\":{\"a\":1,\"a\":2}}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"k\":\"\\ud800\",\"y\":{\"a\":1,\"a\":2}}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"y\":{\"a\":1,\"a\":2},\"k\":\"\\ud800\"}").faultPath()).isEqualTo(path("y"));
    }

    @Test
    void faultPath_namesTheObjectThatHoldsAnUnpairedSurrogateInAValue() {
        assertThat(parse("{\"k\":\"\\ud800\"}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"o\":{\"k\":\"\\udc00\"}}").faultPath()).isEqualTo(path("o"));
        assertThat(parse("[{\"k\":\"\\ud800\"}]").faultPath()).isEqualTo(path(0));
        assertThat(parse("{\"o\":[\"\\ud800\"]}").faultPath()).isEqualTo(path());
        assertThat(parse("[\"\\ud800\"]").faultPath()).isEqualTo(path());
        assertThat(parse("\"\\ud800\"").faultPath()).isEqualTo(path());
    }

    @Test
    void faultPath_namesTheObjectThatHoldsAnUnpairedSurrogateInAName() {
        assertThat(parse("{\"\\ud800\":1}").faultPath()).isEqualTo(path());
        assertThat(parse("{\"o\":{\"\\udc00x\":1}}").faultPath()).isEqualTo(path("o"));
        assertThat(parse("[{\"a\\ud800\":1}]").faultPath()).isEqualTo(path(0));
    }

    @Test
    void faultPath_countsEveryUnpairedFormOfASurrogateEscape() {
        for (String escape : new String[] {"\\ud800", "\\udbff", "\\udc00", "\\udfff", "\\ud800a", "\\ud800\\u0041",
            "\\udc00\\ud800", "a\\ud800", "\\ud800\\ud800", "\\ude00\\ud83d"}) {
            assertThat(parse("{\"k\":\"" + escape + "\"}").faultPath()).as(escape).isEqualTo(path());
        }
    }

    @Test
    void parse_acceptsACorrectlyPairedSurrogateEscapeAndARawPair() {
        Map<String, Object> escaped = obj(parse("{\"k\":\"\\ud83d\\ude00\"}").value());
        assertThat(escaped.get("k")).isEqualTo(new String(Character.toChars(0x1F600)));
        Map<String, Object> raw = obj(parse("{\"k\":\"" + new String(Character.toChars(0x1F600)) + "\"}").value());
        assertThat(raw.get("k")).isEqualTo(new String(Character.toChars(0x1F600)));
        assertThat(parse("{\"\\ud83d\\ude00\":1}").faultPath()).isNull();
        assertThat(parse("{\"k\":\"\\uD83D\\uDE00\"}").faultPath()).isNull();
    }

    @Test
    void parse_treatsADuplicateFollowedByASyntaxErrorAsNotJson() {
        assertNotJson("{\"a\":1,\"a\":2,");
        assertNotJson("{\"a\":1,\"a\":2");
        assertNotJson("{\"a\":1,\"a\":2} x");
        assertNotJson("{\"a\":1,\"a\":2,}");
        assertNotJson("{\"k\":\"\\ud800\",");
        assertNotJson("{\"k\":\"\\ud800\"} {}");
    }

    // ---- isWellFormed ----

    @Test
    void isWellFormed_acceptsTextWithoutUnpairedSurrogates() {
        assertThat(StrictJson.isWellFormed("")).isTrue();
        assertThat(StrictJson.isWellFormed("plain")).isTrue();
        assertThat(StrictJson.isWellFormed("caf\u00e9 \u4e2d")).isTrue();
        assertThat(StrictJson.isWellFormed(new String(Character.toChars(0x1F600)))).isTrue();
        assertThat(StrictJson.isWellFormed("a" + new String(Character.toChars(0x1F600)) + "b")).isTrue();
        assertThat(StrictJson.isWellFormed("\ufeff")).isTrue();
    }

    @Test
    void isWellFormed_refusesEveryUnpairedSurrogate() {
        for (String text : new String[] {"\ud800", "\udc00", "a\ud800", "\ud800a", "\udc00\ud800", "\ud800\ud800",
            "\udc00\udc00", "x\ud83d", "\ud83d\u0041"}) {
            assertThat(StrictJson.isWellFormed(text)).as(text).isFalse();
        }
    }

    // ---- decodeUtf8 ----

    @Test
    void decodeUtf8_decodesValidBytes() {
        assertThat(StrictJson.decodeUtf8(new byte[0])).isEmpty();
        assertThat(StrictJson.decodeUtf8("plain".getBytes(StandardCharsets.UTF_8))).isEqualTo("plain");
        assertThat(StrictJson.decodeUtf8("caf\u00e9 \u4e2d".getBytes(StandardCharsets.UTF_8)))
                .isEqualTo("caf\u00e9 \u4e2d");
        assertThat(StrictJson.decodeUtf8(new String(Character.toChars(0x1F600)).getBytes(StandardCharsets.UTF_8)))
                .isEqualTo(new String(Character.toChars(0x1F600)));
    }

    @Test
    void decodeUtf8_keepsALeadingByteOrderMark() {
        byte[] bytes = {(byte) 0xef, (byte) 0xbb, (byte) 0xbf, '{', '}'};
        assertThat(StrictJson.decodeUtf8(bytes)).isEqualTo("\ufeff{}");
    }

    @Test
    void decodeUtf8_refusesBytesThatAreNotValidUtf8() {
        byte[][] invalid = {
            {(byte) 0xff}, {(byte) 0xfe}, {(byte) 0x80}, {(byte) 0xc3}, {(byte) 0xc3, (byte) 0x28},
            {(byte) 0xe2, (byte) 0x82}, {(byte) 0xf0, (byte) 0x9f, (byte) 0x98}, {'a', (byte) 0xff, 'b'},
        };
        for (byte[] bytes : invalid) {
            assertThat(StrictJson.decodeUtf8(bytes)).as(Arrays.toString(bytes)).isNull();
        }
    }

    @Test
    void decodeUtf8_refusesOverlongEncodings() {
        byte[][] overlong = {
            {(byte) 0xc0, (byte) 0x80}, {(byte) 0xc1, (byte) 0xbf}, {(byte) 0xe0, (byte) 0x80, (byte) 0x80},
            {(byte) 0xe0, (byte) 0x9f, (byte) 0xbf}, {(byte) 0xf0, (byte) 0x80, (byte) 0x80, (byte) 0x80},
            {(byte) 0xc0, (byte) 0xaf},
        };
        for (byte[] bytes : overlong) {
            assertThat(StrictJson.decodeUtf8(bytes)).as(Arrays.toString(bytes)).isNull();
        }
    }

    @Test
    void decodeUtf8_refusesAnEncodedSurrogateAndAValueAboveTheLastCodePoint() {
        assertThat(StrictJson.decodeUtf8(new byte[] {(byte) 0xed, (byte) 0xa0, (byte) 0x80})).isNull();
        assertThat(StrictJson.decodeUtf8(new byte[] {(byte) 0xed, (byte) 0xbf, (byte) 0xbf})).isNull();
        assertThat(StrictJson.decodeUtf8(new byte[] {(byte) 0xf4, (byte) 0x90, (byte) 0x80, (byte) 0x80})).isNull();
        assertThat(StrictJson.decodeUtf8(new byte[] {(byte) 0xf8, (byte) 0x88, (byte) 0x80, (byte) 0x80,
            (byte) 0x80})).isNull();
    }

    // ---- toJsonNode ----

    @Test
    void toJsonNode_turnsAnIntegralNumberWrittenAsAnExponentIntoAnIntegerNode() {
        for (String token : new String[] {"1e3", "1E3", "1000", "1000.0", "10e2"}) {
            JsonNode node = StrictJson.toJsonNode(parse(token).value());
            assertThat(node.isIntegralNumber()).as(token).isTrue();
            assertThat(node.asLong()).as(token).isEqualTo(1000L);
        }
        JsonNode negativeZero = StrictJson.toJsonNode(parse("-0").value());
        assertThat(negativeZero.isIntegralNumber()).isTrue();
        assertThat(negativeZero.asLong()).isZero();
    }

    @Test
    void toJsonNode_keepsAFractionAndAHugeNumberAsADouble() {
        JsonNode fraction = StrictJson.toJsonNode(parse("1000.5").value());
        assertThat(fraction.isIntegralNumber()).isFalse();
        assertThat(fraction.asDouble()).isEqualTo(1000.5);
        JsonNode huge = StrictJson.toJsonNode(parse("1e19").value());
        assertThat(huge.isIntegralNumber()).isFalse();
        assertThat(huge.asDouble()).isEqualTo(1e19);
    }

    @Test
    void toJsonNode_convertsEveryKindOfValueAndKeepsTheMemberOrder() {
        JsonNode node = StrictJson.toJsonNode(parse("{\"z\":[1,\"x\",true,null],\"a\":{\"k\":2.5}}").value());
        List<String> names = new ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        assertThat(names).containsExactly("z", "a");
        JsonNode list = node.get("z");
        assertThat(list.isArray()).isTrue();
        assertThat(list.get(0).asLong()).isEqualTo(1L);
        assertThat(list.get(1).isTextual()).isTrue();
        assertThat(list.get(1).asText()).isEqualTo("x");
        assertThat(list.get(2).isBoolean()).isTrue();
        assertThat(list.get(3).isNull()).isTrue();
        assertThat(node.get("a").get("k").asDouble()).isEqualTo(2.5);
    }

    @Test
    void toJsonNode_writesAMemberHoldingTheNullSentinelAsAJsonNull() {
        JsonNode node = StrictJson.toJsonNode(parse("{\"a\":null}").value());
        assertThat(node.has("a")).isTrue();
        assertThat(node.get("a").isNull()).isTrue();
        assertThat(node.toString()).isEqualTo("{\"a\":null}");
    }
}
