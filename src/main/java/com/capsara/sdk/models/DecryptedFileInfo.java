package com.capsara.sdk.models;

import java.util.List;

/** A file written to a stream by downloadFileToAsync: everything but the bytes. */
public final class DecryptedFileInfo {

    private final String filename;
    private final String safeFilename;
    private final long size;
    private final List<String> onBehalfOf;

    DecryptedFileInfo(String filename, String safeFilename, long size, List<String> onBehalfOf) {
        this.filename = filename;
        this.safeFilename = safeFilename;
        this.size = size;
        this.onBehalfOf = onBehalfOf;
    }

    /** The file name exactly as the sender supplied it; untrusted, see {@link DecryptedFileResult#getFilename()}. */
    public String getFilename() {
        return filename;
    }

    /** The file name made safe to write to disk; see {@link DecryptedFileResult#getSafeFilename()}. */
    public String getSafeFilename() {
        return safeFilename;
    }

    /** Bytes written to the stream. */
    public long getSize() {
        return size;
    }

    /** For a delegate: whom the server recorded this download for, as on DecryptedFileResult. */
    public List<String> getOnBehalfOf() {
        return onBehalfOf;
    }
}
