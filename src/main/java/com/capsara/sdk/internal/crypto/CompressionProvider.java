package com.capsara.sdk.internal.crypto;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.GZIPOutputStream;
import java.util.zip.Inflater;

/**
 * Gzip compression/decompression provider.
 */
public final class CompressionProvider {

    /**
     * Minimum file size for compression to be beneficial (gzip header overhead breakeven).
     */
    public static final int COMPRESSION_THRESHOLD = 150;

    /** Size of each sample the dense-data check reads, and the smallest data it looks at. */
    public static final int SAMPLE_SIZE = 16384;

    /**
     * The highest score a sample can have and still count as dense: 7.5 bits of entropy per byte.
     * The score is the sum of count * log2(count) over the 256 byte values, scaled by 65536, and a
     * lower score means a flatter spread of byte values.
     */
    public static final long DENSE_SCORE_LIMIT = 6979321856L;

    private CompressionProvider() {
    }

    /** Check if a file should be compressed based on its size. */
    public static boolean shouldCompress(long size) {
        return size >= COMPRESSION_THRESHOLD;
    }

    /**
     * count * floor(log2(count) * 65536), for a count of at most one sample. Whole-number
     * arithmetic only, so each SDK reaches the same value for the same count.
     */
    public static long scoreTerm(int count) {
        if (count < 2) {
            return 0;
        }
        int exponent = 31 - Integer.numberOfLeadingZeros(count);
        // The count scaled into [2^40, 2^41); each squaring yields the next bit of the logarithm. At
        // 40 bits the bits are exact for every count up to one sample (the term table test checks each).
        long x = (long) count << (40 - exponent);
        long fraction = 0;
        for (int bit = 0; bit < 16; bit++) {
            x = squareShifted(x);
            fraction <<= 1;
            if (x >= (1L << 41)) {
                fraction |= 1;
                x >>= 1;
            }
        }
        return count * (((long) exponent << 16) + fraction);
    }

    /** floor(x * x / 2^40) for x below 2^41, in parts so that no step passes 2^63. */
    private static long squareShifted(long x) {
        long high = x >>> 20;
        long low = x & 0xFFFFF;
        return high * high + ((((high * low) << 21) + (low * low)) >>> 40);
    }

    /** The score of the one sample of data that starts at {@code offset}. */
    public static long sampleScore(byte[] data, int offset) {
        int[] counts = new int[256];
        for (int at = offset; at < offset + SAMPLE_SIZE; at++) {
            counts[data[at] & 0xff]++;
        }
        long score = 0;
        for (int count : counts) {
            score += scoreTerm(count);
        }
        return score;
    }

    /**
     * Whether data looks already compressed or encrypted, so that gzip is not worth trying. Three
     * samples are read, at the start, the middle and the end, and the data is dense when at least two
     * of them are. Data shorter than one sample is never dense.
     */
    public static boolean looksDense(byte[] data) {
        if (data.length < SAMPLE_SIZE) {
            return false;
        }
        int last = data.length - SAMPLE_SIZE;
        int dense = 0;
        for (int offset : new int[] {0, last / 2, last}) {
            if (sampleScore(data, offset) <= DENSE_SCORE_LIMIT) {
                dense++;
            }
        }
        return dense >= 2;
    }

    /** Compress data using gzip. */
    public static byte[] compress(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Data cannot be null");
        }

        try (ByteArrayOutputStream baos = new ByteArrayOutputStream();
                GZIPOutputStream gzos = new GZIPOutputStream(baos)) {
            gzos.write(data);
            gzos.finish();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new RuntimeException("Compression failed", e);
        }
    }

    /**
     * Compress data if beneficial, otherwise return original data. Data that already looks
     * compressed or encrypted is not gzipped at all.
     */
    public static CompressionResult compressIfBeneficial(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Data cannot be null");
        }

        if (!shouldCompress(data.length) || looksDense(data)) {
            return new CompressionResult(data, false, null, data.length);
        }

        byte[] compressed = compress(data);

        // Only use compressed if it's actually smaller
        if (compressed.length < data.length) {
            return new CompressionResult(compressed, true, "gzip", data.length);
        }

        return new CompressionResult(data, false, null, data.length);
    }

    /**
     * Decompress gzip data: one or more members back to back, each with a valid trailer, and nothing after
     * the last one.
     */
    public static byte[] decompress(byte[] compressedData) {
        if (compressedData == null) {
            throw new IllegalArgumentException("Compressed data cannot be null");
        }
        try {
            return gunzip(compressedData, Long.MAX_VALUE);
        } catch (IOException e) {
            throw new RuntimeException("Decompression failed", e);
        }
    }

    /**
     * Decompress gzip data whose decompressed size is known.
     *
     * @param compressedData the gzip data: one or more members, each with a valid trailer, and no bytes
     *                       after the last member
     * @param maxOutput      the most bytes the output may have
     * @return the decompressed bytes, at most {@code maxOutput} of them
     * @throws RuntimeException if the data is not gzip, has a truncated trailer or bytes after the last
     *                          member, or its output would be longer than {@code maxOutput};
     *                          decompression stops there, so a small input cannot expand without bound
     */
    public static byte[] decompress(byte[] compressedData, long maxOutput) {
        if (compressedData == null) {
            throw new IllegalArgumentException("Compressed data cannot be null");
        }
        try {
            return gunzip(compressedData, maxOutput);
        } catch (IOException e) {
            throw new RuntimeException("Decompression failed", e);
        }
    }

    private static byte[] gunzip(byte[] data, long maxOutput) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0;
        int position = 0;
        // Bytes that follow a member are the next member, so anything that is not one is refused
        do {
            position = skipMemberHeader(data, position);
            Inflater inflater = new Inflater(true);
            try {
                inflater.setInput(data, position, data.length - position);
                CRC32 crc = new CRC32();
                long memberSize = 0;
                while (!inflater.finished()) {
                    int len = inflater.inflate(buffer);
                    if (len == 0 && (inflater.needsInput() || inflater.needsDictionary())) {
                        throw new IOException("gzip member is truncated");
                    }
                    total += len;
                    if (total > maxOutput) {
                        throw new IOException("decompressed output is longer than the limit");
                    }
                    crc.update(buffer, 0, len);
                    memberSize += len;
                    out.write(buffer, 0, len);
                }
                position = data.length - inflater.getRemaining();
                if (data.length - position < 8) {
                    throw new IOException("gzip trailer is truncated");
                }
                if (readLittleEndian32(data, position) != crc.getValue()
                        || readLittleEndian32(data, position + 4) != (memberSize & 0xFFFFFFFFL)) {
                    throw new IOException("gzip trailer does not match the data");
                }
                position += 8;
            } catch (DataFormatException e) {
                throw new IOException("gzip data is corrupt", e);
            } finally {
                inflater.end();
            }
        } while (position < data.length);
        return out.toByteArray();
    }

    /** The position of the deflate data of the member that starts at {@code start}. */
    private static int skipMemberHeader(byte[] data, int start) throws IOException {
        if (data.length - start < 10 || (data[start] & 0xFF) != 0x1F || (data[start + 1] & 0xFF) != 0x8B
                || data[start + 2] != 8) {
            throw new IOException("not a gzip member");
        }
        int flags = data[start + 3] & 0xFF;
        if ((flags & 0xE0) != 0) {
            throw new IOException("gzip header has reserved flags");
        }
        int position = start + 10;
        if ((flags & 0x04) != 0) {
            if (data.length - position < 2) {
                throw new IOException("gzip header is truncated");
            }
            int extra = (data[position] & 0xFF) | ((data[position + 1] & 0xFF) << 8);
            position += 2;
            if (data.length - position < extra) {
                throw new IOException("gzip header is truncated");
            }
            position += extra;
        }
        for (int flag : new int[] {0x08, 0x10}) {
            if ((flags & flag) != 0) {
                while (position < data.length && data[position] != 0) {
                    position++;
                }
                if (position >= data.length) {
                    throw new IOException("gzip header is truncated");
                }
                position++;
            }
        }
        if ((flags & 0x02) != 0) {
            position += 2;
        }
        if (position > data.length) {
            throw new IOException("gzip header is truncated");
        }
        return position;
    }

    private static long readLittleEndian32(byte[] data, int at) {
        return (data[at] & 0xFFL) | ((data[at + 1] & 0xFFL) << 8) | ((data[at + 2] & 0xFFL) << 16)
                | ((data[at + 3] & 0xFFL) << 24);
    }

    /** Result of compression operation. */
    public static final class CompressionResult {
        private final byte[] data;
        private final boolean wasCompressed;
        private final String compressionAlgorithm;
        private final long originalSize;

        /** @param compressionAlgorithm the algorithm used, or null if not compressed */
        public CompressionResult(byte[] data, boolean wasCompressed, String compressionAlgorithm, long originalSize) {
            this.data = data;
            this.wasCompressed = wasCompressed;
            this.compressionAlgorithm = compressionAlgorithm;
            this.originalSize = originalSize;
        }

        public byte[] getData() {
            return data;
        }

        public boolean wasCompressed() {
            return wasCompressed;
        }

        public String getCompressionAlgorithm() {
            return compressionAlgorithm;
        }

        public long getOriginalSize() {
            return originalSize;
        }
    }
}
