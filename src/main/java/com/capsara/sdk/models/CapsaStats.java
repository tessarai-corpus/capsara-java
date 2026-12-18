package com.capsara.sdk.models;

/** Size figures of a decrypted capsa. */
public final class CapsaStats {

    private final long totalSize;
    private final int fileCount;
    private final String lastAccessedAt;

    CapsaStats(long totalSize, int fileCount, String lastAccessedAt) {
        this.totalSize = totalSize;
        this.fileCount = fileCount;
        this.lastAccessedAt = lastAccessedAt;
    }

    /** Total size of all files in bytes: the sum of the signed file sizes. */
    public long getTotalSize() {
        return totalSize;
    }

    /** How many files the capsa holds. */
    public int getFileCount() {
        return fileCount;
    }

    /** When the capsa was last opened (ISO 8601), when the server states it; else null. */
    public String getLastAccessedAt() {
        return lastAccessedAt;
    }
}
