package com.capsara.sdk.internal.upload;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class MultipartBuilderTest {

    @Test
    void build_returnsEachFilePartAsTheArrayItWasGiven() {
        byte[] first = new byte[16];
        byte[] second = new byte[16];
        Arrays.fill(second, (byte) 2);
        MultipartBuilder builder = new MultipartBuilder().addMetadata(1, "party_creator");
        builder.addCapsaMetadata(Map.of("subject", "Files"), 0);
        builder.addFileBinary(first, "file_0.enc").addFileBinary(second, "file_1.enc");

        List<byte[]> pieces = builder.build();

        assertThat(pieces.stream().filter(piece -> piece == first)).hasSize(1);
        assertThat(pieces.stream().filter(piece -> piece == second)).hasSize(1);
    }

    @Test
    void build_framesEachPartAndLengthCountsEveryPiece() {
        MultipartBuilder builder = new MultipartBuilder().addMetadata(1, "party_creator");
        builder.addFileBinary("data".getBytes(StandardCharsets.UTF_8), "file_0.enc");
        String boundary = builder.getBoundary();

        List<byte[]> pieces = builder.build();
        ByteArrayOutputStream joined = new ByteArrayOutputStream();
        pieces.forEach(joined::writeBytes);

        assertThat(joined.toString(StandardCharsets.UTF_8)).isEqualTo(
                "--" + boundary + "\r\n"
                        + "Content-Disposition: form-data; name=\"metadata\"\r\n"
                        + "Content-Type: application/json\r\n\r\n"
                        + "{\"capsaCount\":1,\"creator\":\"party_creator\"}\r\n"
                        + "--" + boundary + "\r\n"
                        + "Content-Disposition: form-data; name=\"file\"; filename=\"file_0.enc\"\r\n"
                        + "Content-Type: application/octet-stream\r\n\r\n"
                        + "data\r\n"
                        + "--" + boundary + "--\r\n");
        assertThat(MultipartBuilder.length(pieces)).isEqualTo(joined.size());
    }
}
