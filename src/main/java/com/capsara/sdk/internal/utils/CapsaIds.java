package com.capsara.sdk.internal.utils;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.crypto.Suite;

/** Checks for the capsa and file IDs a caller passes in. */
public final class CapsaIds {

    /** Message of the VALIDATION_ERROR for a capsa ID that is not one. */
    public static final String INVALID_CAPSA_ID_MESSAGE =
            "Invalid capsa ID: expected \"capsa_\" followed by 22 URL-safe characters.";

    /** Message of the VALIDATION_ERROR for a file ID that is not one. */
    public static final String INVALID_FILE_ID_MESSAGE = "Invalid file ID: expected \"file_\" followed by "
            + "URL-safe characters and \".enc\", at most 100 characters.";

    private static final int MAX_FILE_ID = 100;

    private CapsaIds() {
    }

    /**
     * Refuse a capsa ID that does not match the ID pattern, before it is placed in a URL path.
     *
     * @param capsaId the ID a caller gave
     * @return null for a capsa ID; otherwise a VALIDATION_ERROR, because a value with "/", "?", "#" or ".."
     *     would address another route
     */
    public static CapsaraException capsaIdProblem(String capsaId) {
        return Suite.matches(Suite.CAPSA_ID, capsaId)
                ? null
                : CapsaraException.validationError(INVALID_CAPSA_ID_MESSAGE, null);
    }

    /**
     * Refuse a file ID that does not match the ID pattern, before it is placed in a URL path.
     *
     * @param fileId the ID a caller gave
     * @return null for a file ID; otherwise a VALIDATION_ERROR
     */
    public static CapsaraException fileIdProblem(String fileId) {
        return Suite.matches(Suite.FILE_ID, fileId) && fileId.length() <= MAX_FILE_ID
                ? null
                : CapsaraException.validationError(INVALID_FILE_ID_MESSAGE, null);
    }
}
