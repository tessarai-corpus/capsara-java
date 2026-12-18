package com.capsara.sdk.models;

import com.capsara.sdk.internal.utils.Arguments;

import java.io.File;
import java.io.InputStream;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.time.OffsetDateTime;

/** Input descriptor for a file to encrypt and send, supporting path, byte array, or stream sources. */
public final class FileInput {

    private String path;
    private byte[] data;
    private InputStream stream;
    private String filename = "";
    private String mimetype;
    private Boolean compress;
    private OffsetDateTime expiresAt;
    private String transform;

    /** Mutually exclusive with data and stream. */
    public String getPath() {
        return path;
    }

    public void setPath(String path) {
        this.path = path;
    }

    /** Mutually exclusive with path and stream. */
    public byte[] getData() {
        return data;
    }

    public void setData(byte[] data) {
        this.data = data;
    }

    /** Mutually exclusive with path and data. */
    public InputStream getStream() {
        return stream;
    }

    public void setStream(InputStream stream) {
        this.stream = stream;
    }

    public String getFilename() {
        return filename;
    }

    public void setFilename(String filename) {
        this.filename = filename;
    }

    /** Auto-detected if not specified. */
    public String getMimetype() {
        return mimetype;
    }

    public void setMimetype(String mimetype) {
        this.mimetype = mimetype;
    }

    public Boolean getCompress() {
        return compress;
    }

    public void setCompress(Boolean compress) {
        this.compress = compress;
    }

    public OffsetDateTime getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(OffsetDateTime expiresAt) {
        this.expiresAt = expiresAt;
    }

    public static FileInput fromPath(String path) {
        return fromPath(path, null, null);
    }

    /** Creates a FileInput from a file path with optional filename and MIME type overrides. */
    public static FileInput fromPath(String path, String filename, String mimetype) {
        Arguments.require("path", path);
        FileInput input = new FileInput();
        input.setPath(path);
        input.setFilename(filename != null ? filename : fileNameOf(path));
        input.setMimetype(mimetype);
        return input;
    }

    /**
     * The last name of a path, empty for a root. A path the platform cannot read (a NUL character, or a character
     * Windows does not allow) is not refused here: its file name is what follows the last separator, and reading
     * it fails when the capsa is built, as in every SDK.
     */
    private static String fileNameOf(String path) {
        try {
            java.nio.file.Path name = Paths.get(path).getFileName();
            return name == null ? "" : name.toString();
        } catch (InvalidPathException e) {
            int end = Math.max(path.lastIndexOf('/'), File.separatorChar == '\\' ? path.lastIndexOf('\\') : -1);
            return path.substring(end + 1);
        }
    }

    public static FileInput fromBytes(byte[] data, String filename) {
        return fromBytes(data, filename, null);
    }

    /** Creates a FileInput from a byte array with a required filename and optional MIME type. */
    public static FileInput fromBytes(byte[] data, String filename, String mimetype) {
        Arguments.require("data", data, "filename", filename);
        FileInput input = new FileInput();
        input.setData(data);
        input.setFilename(filename);
        input.setMimetype(mimetype);
        return input;
    }

    public static FileInput fromStream(InputStream stream, String filename) {
        return fromStream(stream, filename, null);
    }

    /** Creates a FileInput from an InputStream with a required filename and optional MIME type. */
    public static FileInput fromStream(InputStream stream, String filename, String mimetype) {
        Arguments.require("stream", stream, "filename", filename);
        FileInput input = new FileInput();
        input.setStream(stream);
        input.setFilename(filename);
        input.setMimetype(mimetype);
        return input;
    }

    /** Sets the MIME type; a null is refused as a missing argument. */
    public FileInput withMimetype(String mimetype) {
        Arguments.require("mimetype", mimetype);
        this.mimetype = mimetype;
        return this;
    }

    /** Sends the file uncompressed. */
    public FileInput withoutCompression() {
        this.compress = false;
        return this;
    }

    /** Sets the file-level expiration; a null is refused as a missing argument. */
    public FileInput withExpiration(OffsetDateTime expiresAt) {
        Arguments.require("expiresAt", expiresAt);
        this.expiresAt = expiresAt;
        return this;
    }

    /** One-way transform reference (URL or @partyId/id). */
    public String getTransform() {
        return transform;
    }

    public void setTransform(String transform) {
        this.transform = transform;
    }

    /** Sets the transform reference; a null is refused as a missing argument. */
    public FileInput withTransform(String transform) {
        Arguments.require("transform", transform);
        this.transform = transform;
        return this;
    }
}
