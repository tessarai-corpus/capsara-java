package com.capsara.sdk.models;

import java.util.List;

/** A capsa opened with getCapsaWithFilesAsync, and its files. */
public final class CapsaWithFiles {

    private final DecryptedCapsa capsa;
    private final List<DecryptedFileResult> files;
    private final List<FailedFile> failedFiles;

    CapsaWithFiles(DecryptedCapsa capsa, List<DecryptedFileResult> files, List<FailedFile> failedFiles) {
        this.capsa = capsa;
        this.files = List.copyOf(files);
        this.failedFiles = List.copyOf(failedFiles);
    }

    /** The capsa, as getCapsaAsync returns it. */
    public DecryptedCapsa getCapsa() {
        return capsa;
    }

    /** Every file downloaded and decrypted, in the capsa's file order. */
    public List<DecryptedFileResult> getFiles() {
        return files;
    }

    /** Every file that could not be, in the capsa's file order. */
    public List<FailedFile> getFailedFiles() {
        return failedFiles;
    }
}
