package com.capsara.sdk.crypto;

import com.capsara.sdk.internal.crypto.CompressionProvider;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CompressionProviderTest {

    @Test
    void shouldCompress_shouldReturnFalseForSmallData() {
        assertThat(CompressionProvider.shouldCompress(100)).isFalse();
        assertThat(CompressionProvider.shouldCompress(149)).isFalse();
    }

    @Test
    void shouldCompress_shouldReturnTrueForLargeData() {
        assertThat(CompressionProvider.shouldCompress(150)).isTrue();
        assertThat(CompressionProvider.shouldCompress(1000)).isTrue();
    }

    @Test
    void compress_shouldReduceDataSize() {
        // Create compressible data (repeated pattern)
        byte[] data = new byte[1000];
        Arrays.fill(data, (byte) 'a');

        byte[] compressed = CompressionProvider.compress(data);

        assertThat(compressed.length).isLessThan(data.length);
    }

    @Test
    void decompress_shouldRecoverOriginalData() {
        byte[] original = "This is test data that should be compressed and decompressed correctly.".getBytes();

        byte[] compressed = CompressionProvider.compress(original);
        byte[] decompressed = CompressionProvider.decompress(compressed);

        assertThat(decompressed).isEqualTo(original);
    }

    @Test
    void compressIfBeneficial_shouldNotCompressSmallData() {
        byte[] data = new byte[50];
        Arrays.fill(data, (byte) 'a');

        CompressionProvider.CompressionResult result = CompressionProvider.compressIfBeneficial(data);

        assertThat(result.wasCompressed()).isFalse();
        assertThat(result.getData()).isEqualTo(data);
        assertThat(result.getCompressionAlgorithm()).isNull();
    }

    @Test
    void compressIfBeneficial_shouldCompressLargeRepetitiveData() {
        byte[] data = new byte[1000];
        Arrays.fill(data, (byte) 'a');

        CompressionProvider.CompressionResult result = CompressionProvider.compressIfBeneficial(data);

        assertThat(result.wasCompressed()).isTrue();
        assertThat(result.getData().length).isLessThan(data.length);
        assertThat(result.getCompressionAlgorithm()).isEqualTo("gzip");
        assertThat(result.getOriginalSize()).isEqualTo(data.length);
    }

    @Test
    void compressIfBeneficial_shouldNotCompressIncompressibleData() {
        // Create random (incompressible) data
        byte[] data = new byte[200];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (Math.random() * 256);
        }

        CompressionProvider.CompressionResult result = CompressionProvider.compressIfBeneficial(data);

        // If compression doesn't help, original data is returned
        if (result.wasCompressed()) {
            assertThat(result.getData().length).isLessThan(data.length);
        } else {
            assertThat(result.getData()).isEqualTo(data);
        }
    }

    @Test
    void compress_shouldRejectNullInput() {
        assertThatThrownBy(() -> CompressionProvider.compress(null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void decompress_shouldRejectNullInput() {
        assertThatThrownBy(() -> CompressionProvider.decompress(null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void roundTrip_shouldWorkWithVariousDataSizes() {
        int[] sizes = {150, 500, 1000, 10000, 100000};

        for (int size : sizes) {
            byte[] data = new byte[size];
            for (int i = 0; i < size; i++) {
                data[i] = (byte) (i % 256);
            }

            byte[] compressed = CompressionProvider.compress(data);
            byte[] decompressed = CompressionProvider.decompress(compressed);

            assertThat(decompressed).isEqualTo(data);
        }
    }

    @Test
    void decompressWithLimit_shouldAcceptOutputOfExactlyTheLimit() {
        byte[] data = new byte[20_000];
        Arrays.fill(data, (byte) 'a');
        byte[] compressed = CompressionProvider.compress(data);

        byte[] decompressed = CompressionProvider.decompress(compressed, data.length);

        assertThat(decompressed).isEqualTo(data);
    }

    @Test
    void decompressWithLimit_shouldRefuseOutputOneByteOverTheLimit() {
        byte[] data = new byte[20_000];
        Arrays.fill(data, (byte) 'a');
        byte[] compressed = CompressionProvider.compress(data);

        assertThatThrownBy(() -> CompressionProvider.decompress(compressed, data.length - 1))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void decompressWithLimit_shouldRefuseDataThatIsNotGzip() {
        assertThatThrownBy(() -> CompressionProvider.decompress(new byte[] {1, 2, 3, 4}, 100))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void decompressWithLimit_shouldRejectNullInput() {
        assertThatThrownBy(() -> CompressionProvider.decompress(null, 10))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static byte[] join(byte[]... parts) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    @Test
    void decompress_shouldDecodeEveryMemberOfConcatenatedGzip() {
        byte[] first = CompressionProvider.compress("hello ".getBytes());
        byte[] second = CompressionProvider.compress("world".getBytes());
        byte[] third = CompressionProvider.compress(new byte[] {'!'});
        byte[] joined = join(first, second, third);

        assertThat(CompressionProvider.decompress(joined)).isEqualTo("hello world!".getBytes());
        assertThat(CompressionProvider.decompress(joined, 12)).isEqualTo("hello world!".getBytes());
    }

    @Test
    void decompressWithLimit_shouldCountOutputAcrossMembers() {
        byte[] first = CompressionProvider.compress("hello ".getBytes());
        byte[] second = CompressionProvider.compress("world".getBytes());

        assertThatThrownBy(() -> CompressionProvider.decompress(join(first, second), 10))
                .isInstanceOf(RuntimeException.class)
                .hasMessage("Decompression failed");
    }

    @Test
    void decompress_shouldRefuseBytesAfterTheLastMember() {
        byte[] member = CompressionProvider.compress("hello".getBytes());

        for (byte[] trailing : new byte[][] {{0}, {0, 0, 0, 0}, {0x1f}, {0x1f, (byte) 0x8b},
            "garbage after the member".getBytes(), new byte[10], new byte[26]}) {
            byte[] data = join(member, trailing);

            assertThatThrownBy(() -> CompressionProvider.decompress(data))
                    .as("%d trailing bytes", trailing.length)
                    .isInstanceOf(RuntimeException.class)
                    .hasMessage("Decompression failed");
            assertThatThrownBy(() -> CompressionProvider.decompress(data, 1000))
                    .as("%d trailing bytes, limit", trailing.length)
                    .isInstanceOf(RuntimeException.class)
                    .hasMessage("Decompression failed");
        }
    }

    @Test
    void decompress_shouldRefuseABadMemberAfterAGoodOne() {
        byte[] good = CompressionProvider.compress("hello".getBytes());
        byte[] truncatedSecond = Arrays.copyOf(good, good.length - 3);

        assertThatThrownBy(() -> CompressionProvider.decompress(join(good, truncatedSecond), 1000))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void decompress_shouldRefuseATruncatedTrailer() {
        byte[] member = CompressionProvider.compress("hello".getBytes());

        for (int cut = 1; cut <= 8; cut++) {
            byte[] data = Arrays.copyOf(member, member.length - cut);

            assertThatThrownBy(() -> CompressionProvider.decompress(data))
                    .isInstanceOf(RuntimeException.class)
                    .hasMessage("Decompression failed");
            assertThatThrownBy(() -> CompressionProvider.decompress(data, 1000))
                    .isInstanceOf(RuntimeException.class)
                    .hasMessage("Decompression failed");
        }
    }

    @Test
    void decompress_shouldRefuseATrailerThatDoesNotMatchTheData() {
        byte[] member = CompressionProvider.compress("hello".getBytes());
        byte[] badCrc = member.clone();
        badCrc[badCrc.length - 8] ^= 1;
        byte[] badSize = member.clone();
        badSize[badSize.length - 4] ^= 1;

        assertThatThrownBy(() -> CompressionProvider.decompress(badCrc)).isInstanceOf(RuntimeException.class);
        assertThatThrownBy(() -> CompressionProvider.decompress(badSize, 1000))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void decompress_shouldRefuseEmptyInput() {
        assertThatThrownBy(() -> CompressionProvider.decompress(new byte[0], 10))
                .isInstanceOf(RuntimeException.class);
        assertThatThrownBy(() -> CompressionProvider.decompress(new byte[0]))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void decompress_shouldReadAMemberWithAnOptionalHeaderFields() throws Exception {
        byte[] plain = CompressionProvider.compress("hello".getBytes());
        // Add FNAME ("a ") and FCOMMENT ("c ") to the header of the member
        byte[] withFields = join(Arrays.copyOf(plain, 10), new byte[] {'a', 0, 'c', 0},
                Arrays.copyOfRange(plain, 10, plain.length));
        withFields[3] = 0x08 | 0x10;

        assertThat(CompressionProvider.decompress(withFields)).isEqualTo("hello".getBytes());
    }
}
