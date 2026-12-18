package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.Bytes;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BytesTest {

    @Test
    void concat_joinsPartsInOrder() {
        assertThat(Bytes.concat(new byte[] {1, 2}, new byte[0], new byte[] {3})).containsExactly(1, 2, 3);
        assertThat(Bytes.concat()).isEmpty();
    }

    @Test
    void hex_isLowercaseTwoCharactersPerByte() {
        assertThat(Bytes.hex(new byte[] {0, 1, (byte) 0xab, (byte) 0xff})).isEqualTo("0001abff");
        assertThat(Bytes.hex(new byte[0])).isEmpty();
    }

    @Test
    void unhex_roundTripsAndAcceptsEmpty() {
        byte[] bytes = {0, 15, 16, (byte) 0xfe};
        assertThat(Bytes.unhex(Bytes.hex(bytes))).isEqualTo(bytes);
        assertThat(Bytes.unhex("")).isEmpty();
    }

    @Test
    void unhex_refusesAnythingButLowercaseHexOfEvenLength() {
        for (String text : new String[] {"AB", "aB", "abc", "0g", " ab", "ab ", "ab\n", "0x00", "\uff41\uff42"}) {
            assertThatThrownBy(() -> Bytes.unhex(text)).as(text).isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> Bytes.unhex(null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void b64u_hasNoPaddingAndUsesTheUrlAlphabet() {
        assertThat(Bytes.b64u(new byte[] {(byte) 0xfb, (byte) 0xff})).isEqualTo("-_8");
        assertThat(Bytes.b64u(new byte[] {1})).isEqualTo("AQ");
        assertThat(Bytes.b64u(new byte[0])).isEmpty();
    }

    @Test
    void b64uStrict_acceptsCanonicalValueOfTheExactLength() {
        byte[] bytes = {1, 2, 3, 4, 5};
        assertThat(Bytes.b64uStrict(Bytes.b64u(bytes), 5)).isEqualTo(bytes);
        assertThat(Bytes.b64uStrict("", 0)).isEmpty();
    }

    @Test
    void b64uStrict_refusesAWrongLength() {
        String text = Bytes.b64u(new byte[] {1, 2, 3, 4, 5});
        assertThat(Bytes.b64uStrict(text, 4)).isNull();
        assertThat(Bytes.b64uStrict(text, 6)).isNull();
    }

    @Test
    void b64uStrict_refusesPadding() {
        assertThat(Bytes.b64uStrict("AQ==", 1)).isNull();
        assertThat(Bytes.b64uStrict("AQI=", 2)).isNull();
    }

    @Test
    void b64uStrict_refusesTheStandardAlphabet() {
        assertThat(Bytes.b64uStrict("+/8", 2)).isNull();
        assertThat(Bytes.b64uStrict("-_8", 2)).isNotNull();
    }

    @Test
    void b64uStrict_refusesWhitespace() {
        for (String text : new String[] {" AQ", "AQ ", "A Q", "AQ\n", "A\nQ", "\tAQ", "AQ\r\n"}) {
            assertThat(Bytes.b64uStrict(text, 1)).as(text).isNull();
        }
    }

    @Test
    void b64uStrict_refusesALengthOfOneModuloFour() {
        for (String text : new String[] {"A", "AAAAA", "AAAAAAAAA"}) {
            assertThat(Bytes.b64uStrictAny(text, 0)).as(text).isNull();
        }
    }

    @Test
    void b64uStrict_refusesNonZeroTrailingBits() {
        // One byte is two characters and the last four bits of the second must be zero; AQ is canonical
        assertThat(Bytes.b64uStrict("AQ", 1)).isNotNull();
        assertThat(Bytes.b64uStrict("AR", 1)).isNull();
        assertThat(Bytes.b64uStrict("A_", 1)).isNull();
        // Two bytes are three characters and the last two bits of the third must be zero
        assertThat(Bytes.b64uStrict("AQI", 2)).isNotNull();
        assertThat(Bytes.b64uStrict("AQJ", 2)).isNull();
    }

    @Test
    void b64uStrict_refusesAValueThatIsNotAString() {
        assertThat(Bytes.b64uStrict(null, 0)).isNull();
        assertThat(Bytes.b64uStrict(7, 1)).isNull();
        assertThat(Bytes.b64uStrict(new byte[] {1}, 1)).isNull();
        assertThat(Bytes.b64uStrict(Collections.emptyList(), 0)).isNull();
    }

    @Test
    void b64uStrictAny_enforcesOnlyAMinimumLength() {
        String text = Bytes.b64u(new byte[] {1, 2, 3});
        assertThat(Bytes.b64uStrictAny(text, 1)).containsExactly(1, 2, 3);
        assertThat(Bytes.b64uStrictAny(text, 3)).containsExactly(1, 2, 3);
        assertThat(Bytes.b64uStrictAny(text, 4)).isNull();
        assertThat(Bytes.b64uStrictAny("", 1)).isNull();
        assertThat(Bytes.b64uStrictAny("AR", 1)).isNull();
        assertThat(Bytes.b64uStrictAny(5, 0)).isNull();
    }

    @Test
    void u8_coversItsRange() {
        assertThat(Bytes.u8(0)).containsExactly(0);
        assertThat(Bytes.u8(255)).containsExactly(0xff);
        assertThatThrownBy(() -> Bytes.u8(-1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Bytes.u8(256)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void u16_isBigEndianAndCoversItsRange() {
        assertThat(Bytes.u16(0)).containsExactly(0, 0);
        assertThat(Bytes.u16(0x0102)).containsExactly(1, 2);
        assertThat(Bytes.u16(65535)).containsExactly(0xff, 0xff);
        assertThatThrownBy(() -> Bytes.u16(-1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Bytes.u16(65536)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void u64_isBigEndianAndStopsAtTwoToTheFiftyThreeMinusOne() {
        assertThat(Bytes.u64(0)).containsExactly(0, 0, 0, 0, 0, 0, 0, 0);
        assertThat(Bytes.u64(1000)).containsExactly(0, 0, 0, 0, 0, 0, 3, 0xe8);
        assertThat(Bytes.u64(9_007_199_254_740_991L)).containsExactly(0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
        assertThatThrownBy(() -> Bytes.u64(9_007_199_254_740_992L)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Bytes.u64(-1)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void lp16_putsATwoByteLengthInFront() {
        assertThat(Bytes.lp16(new byte[] {9, 8, 7})).containsExactly(0, 3, 9, 8, 7);
        assertThat(Bytes.lp16(new byte[0])).containsExactly(0, 0);
        assertThat(Bytes.lp16(new byte[65535])).hasSize(65537);
        assertThatThrownBy(() -> Bytes.lp16(new byte[65536])).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void list_putsTheCountFirstAndEachItemBehindItsLength() {
        assertThat(Bytes.list(List.of("a", "bc"))).containsExactly(0, 2, 0, 1, 'a', 0, 2, 'b', 'c');
        assertThat(Bytes.list(Collections.emptyList())).containsExactly(0, 0);
    }

    @Test
    void list_doesNotDependOnTheOrderOfItsItems() {
        assertThat(Bytes.list(Arrays.asList("read", "delegate", "x")))
                .isEqualTo(Bytes.list(Arrays.asList("x", "read", "delegate")));
        assertThat(Bytes.list(Arrays.asList("b", "a"))).isEqualTo(Bytes.list(Arrays.asList("a", "b")));
    }

    @Test
    void list_sortsOnTheUnsignedUtf8BytesNotOnUtf16Units() {
        // U+FF5E is three UTF-8 bytes starting 0xef; U+1F600 is four bytes starting 0xf0, so it sorts last,
        // while in UTF-16 its surrogate (0xd83d) is below U+FF5E (0xff5e)
        String bmp = "\uff5e";
        String astral = new String(Character.toChars(0x1F600));
        byte[] encoded = Bytes.list(List.of(astral, bmp));
        byte[] expected = Bytes.concat(Bytes.u16(2), Bytes.lp16(Bytes.utf8(bmp)), Bytes.lp16(Bytes.utf8(astral)));
        assertThat(encoded).isEqualTo(expected);
        // A prefix sorts before its extension
        assertThat(Bytes.list(List.of("ab", "a"))).containsExactly(0, 2, 0, 1, 'a', 0, 2, 'a', 'b');
        // An item above 0x7f sorts after any ASCII item (signed byte order would put it first)
        assertThat(Bytes.list(List.of("\u00e9", "z")))
                .containsExactly(0, 2, 0, 1, 'z', 0, 2, 0xc3, 0xa9);
    }

    @Test
    void list_keepsEqualItems() {
        assertThat(Bytes.list(List.of("a", "a"))).containsExactly(0, 2, 0, 1, 'a', 0, 1, 'a');
    }

    @Test
    void utf8_encodesWithoutAByteOrderMark() {
        assertThat(Bytes.utf8("a\u00e9")).containsExactly('a', 0xc3, 0xa9);
        assertThat(Bytes.utf8(new String(Character.toChars(0x1F600)))).containsExactly(0xf0, 0x9f, 0x98, 0x80);
        assertThat(Bytes.utf8("")).isEmpty();
    }

    @Test
    void utf8_refusesALoneSurrogate() {
        for (String text : new String[] {"\ud800", "\udc00", "a\ud800b", "\udc00\ud800", "x\ud83d"}) {
            assertThatThrownBy(() -> Bytes.utf8(text)).as(text).isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void zero_overwritesEveryBufferAndSkipsNull() {
        byte[] first = {1, 2, 3};
        byte[] second = {4};
        Bytes.zero(first, null, second);
        assertThat(first).containsExactly(0, 0, 0);
        assertThat(second).containsExactly(0);
    }
}
