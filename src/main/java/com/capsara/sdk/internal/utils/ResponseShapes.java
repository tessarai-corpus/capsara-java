package com.capsara.sdk.internal.utils;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The shapes of the account and audit answers, in the form of the capsa table: one member per line, its type
 * and whether the server always writes it. The tables are the same text in every SDK, read in order, so that
 * an answer with several faults names the same member everywhere.
 */
public final class ResponseShapes {

    /** GET /api/capsas/{id}/audit. */
    public static final String[] AUDIT_ENTRIES = {
        "auditEntries A required",
        "auditEntries.* O required",
        "auditEntries.*.timestamp S required",
        "auditEntries.*.party S required",
        "auditEntries.*.action S required",
        "auditEntries.*.details O optional",
        "auditEntries.*.ipAddress S optional",
        "auditEntries.*.userAgent S optional",
        "auditEntries.*.onBehalfOf L optional",
        "auditEntries.*.onBehalfOfAll B optional",
        "pagination O optional",
        "pagination.page I optional",
        "pagination.limit I optional",
        "pagination.total I optional",
        "pagination.totalPages I optional",
    };

    /** GET /api/account/key/history. */
    public static final String[] KEY_HISTORY = {
        "keyHistory A required",
        "keyHistory.* O required",
        "keyHistory.*.keyFingerprint S required",
        "keyHistory.*.rotatedAt S required",
        "keyHistory.*.rotatedBy S required",
        "keyHistory.*.reason S optional",
        "keyHistory.*.envelopesAffected I optional",
    };

    /**
     * POST /api/account/key, and GET /api/account/key when it holds a bundle. A GET answer whose bundle is
     * absent or null means the account has no key, and is not read against this table.
     */
    public static final String[] PUBLIC_KEY = {
        "publicKeyBundle O required",
        "publicKeyFingerprint S required",
    };

    /** GET /api/capsas/{id}/files/{fileId}/download; its onBehalfOf member is read by its own rule. */
    public static final String[] DOWNLOAD_URL = {
        "downloadUrl S required",
        "expiresAt S optional",
        "fileId S optional",
    };

    /** Message of the INVALID_RESPONSE for an audit answer that is not what the server sends. */
    public static final String INVALID_AUDIT_RESPONSE_MESSAGE =
            "The server returned an unexpected audit response body.";

    /** Message of the INVALID_RESPONSE for an account answer that is not what the server sends. */
    public static final String INVALID_ACCOUNT_RESPONSE_MESSAGE = "The server returned an unexpected response body.";

    private ResponseShapes() {
    }

    /**
     * The details of an answer with a member at fault.
     *
     * @param member the member's path
     * @return details with reason MALFORMED_RESPONSE and the member
     */
    public static Map<String, Object> malformed(String member) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("reason", "MALFORMED_RESPONSE");
        details.put("member", member);
        return details;
    }
}
