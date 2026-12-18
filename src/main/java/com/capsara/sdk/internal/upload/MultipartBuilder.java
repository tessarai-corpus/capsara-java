package com.capsara.sdk.internal.upload;

import com.capsara.sdk.internal.crypto.SecureMemory;
import com.capsara.sdk.internal.json.JsonMapper;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Multipart form-data builder for capsa uploads (supports 1-500 capsas).
 */
public final class MultipartBuilder {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.getInstance();

    private static final byte[] CRLF = {'\r', '\n'};

    private final String boundary;
    private final List<MultipartPart> parts = new ArrayList<>();
    private boolean metadataSet;

    /**
     * Create a new multipart builder with a random boundary.
     */
    public MultipartBuilder() {
        byte[] randomBytes = SecureMemory.generateRandomBytes(16);
        StringBuilder sb = new StringBuilder("----CapsaBoundary");
        for (byte b : randomBytes) {
            sb.append(String.format("%02x", b & 0xff));
        }
        this.boundary = sb.toString();
    }

    /**
     * The UTF-8 byte length of the metadata part's value for a request, exactly as {@link #addMetadata} writes it.
     *
     * @param capsaCount number of capsas in the request
     * @param creator    creator party ID
     * @return the bytes of the metadata part's value
     */
    public static long metadataBytes(int capsaCount, String creator) {
        MetadataRequest metadata = new MetadataRequest();
        metadata.capsaCount = capsaCount;
        metadata.creator = creator;
        try {
            return OBJECT_MAPPER.writeValueAsString(metadata).getBytes(StandardCharsets.UTF_8).length;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to serialize metadata", e);
        }
    }

    /**
     * Add capsa batch metadata (must be first).
     *
     * @param capsaCount number of capsas in request
     * @param creator    creator party ID
     * @return this builder
     */
    public MultipartBuilder addMetadata(int capsaCount, String creator) {
        if (metadataSet) {
            throw new IllegalStateException("Metadata already set");
        }

        try {
            MetadataRequest metadata = new MetadataRequest();
            metadata.capsaCount = capsaCount;
            metadata.creator = creator;

            MultipartPart part = new MultipartPart();
            part.name = "metadata";
            part.content = OBJECT_MAPPER.writeValueAsString(metadata);
            part.contentType = "application/json";
            parts.add(part);

            metadataSet = true;
        } catch (Exception e) {
            throw new RuntimeException("Failed to serialize metadata", e);
        }

        return this;
    }

    /**
     * Add capsa metadata part with index.
     *
     * @param capsa      capsa upload data
     * @param capsaIndex capsa index in request
     * @return this builder
     */
    public MultipartBuilder addCapsaMetadata(Object capsa, int capsaIndex) {
        if (!metadataSet) {
            throw new IllegalStateException("Must call addMetadata() first");
        }

        try {
            MultipartPart part = new MultipartPart();
            part.name = "capsa_" + capsaIndex;
            part.content = OBJECT_MAPPER.writeValueAsString(capsa);
            part.contentType = "application/json";
            parts.add(part);
        } catch (Exception e) {
            throw new RuntimeException("Failed to serialize capsa metadata", e);
        }

        return this;
    }

    /**
     * Add file binary part with file ID.
     *
     * @param fileData encrypted file data
     * @param fileId   file ID from metadata (should include .enc extension)
     * @return this builder
     */
    public MultipartBuilder addFileBinary(byte[] fileData, String fileId) {
        if (!metadataSet) {
            throw new IllegalStateException("Must call addMetadata() first");
        }

        MultipartPart part = new MultipartPart();
        part.name = "file";
        part.binaryContent = fileData;
        part.contentType = "application/octet-stream";
        part.filename = fileId;
        parts.add(part);

        return this;
    }

    /**
     * Build the multipart body as its pieces, in order. Each file part is the array given to
     * addFileBinary, not a copy, so a request holds its encrypted files once.
     *
     * @return the pieces of the body, to be sent one after another
     */
    public List<byte[]> build() {
        if (!metadataSet) {
            throw new IllegalStateException("Must call addMetadata() first");
        }

        List<byte[]> pieces = new ArrayList<>(parts.size() * 3 + 1);
        for (MultipartPart part : parts) {
            StringBuilder head = new StringBuilder("--").append(boundary).append("\r\n");
            head.append("Content-Disposition: form-data; name=\"").append(part.name).append('"');
            if (part.filename != null && !part.filename.isEmpty()) {
                head.append("; filename=\"").append(part.filename).append('"');
            }
            head.append("\r\n");
            if (part.contentType != null && !part.contentType.isEmpty()) {
                head.append("Content-Type: ").append(part.contentType).append("\r\n");
            }
            head.append("\r\n");
            pieces.add(head.toString().getBytes(StandardCharsets.UTF_8));

            if (part.binaryContent != null) {
                pieces.add(part.binaryContent);
            } else if (part.content != null) {
                pieces.add(part.content.getBytes(StandardCharsets.UTF_8));
            }
            pieces.add(CRLF);
        }
        pieces.add(("--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
        return pieces;
    }

    /**
     * The number of bytes in a body's pieces.
     *
     * @param pieces the pieces of a body
     * @return their total length
     */
    public static long length(List<byte[]> pieces) {
        long total = 0;
        for (byte[] piece : pieces) {
            total += piece.length;
        }
        return total;
    }

    /**
     * Get the Content-Type header value.
     */
    public String getContentType() {
        return "multipart/form-data; boundary=" + boundary;
    }

    /**
     * Get the boundary string.
     */
    public String getBoundary() {
        return boundary;
    }

    @SuppressWarnings("unused") // Fields used by Jackson serialization
    private static final class MetadataRequest {
        public int capsaCount;
        public String creator;
    }

    private static final class MultipartPart {
        String name;
        String content;
        byte[] binaryContent;
        String contentType;
        String filename;
    }
}
