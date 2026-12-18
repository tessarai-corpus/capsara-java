package com.capsara.sdk.exceptions;

import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.http.ApiError;
import com.capsara.sdk.internal.http.ApiErrorParser;

import java.util.HashMap;
import java.util.Map;

/** Exception for capsa-related errors. */
public class CapsaraCapsaException extends CapsaraException {

    public CapsaraCapsaException(String message) {
        super(message, "CAPSA_ERROR", 0, null, null);
    }

    public CapsaraCapsaException(String message, String code, int statusCode,
            Object details, String responseBody) {
        super(message, code, statusCode, details, responseBody);
    }

    /**
     * Constructs a capsa exception with every field.
     *
     * @param message      error message
     * @param code         error code
     * @param statusCode   HTTP status code
     * @param details      additional error details, may be null
     * @param responseBody raw response body
     * @param retryAfter   seconds the server asked the client to wait, may be null
     * @param cause        the cause of the exception, may be null
     */
    public CapsaraCapsaException(String message, String code, int statusCode,
            Object details, String responseBody, Double retryAfter, Throwable cause) {
        super(message, code, statusCode, details, responseBody, retryAfter, cause);
    }

    public CapsaraCapsaException(String message, Throwable cause) {
        super(message, cause);
    }

    private CapsaraCapsaException(ApiError error) {
        super(error);
    }

    private CapsaraCapsaException(Throwable networkCause) {
        super(networkCause);
    }

    /** Creates a capsa exception from a parsed API error. */
    static CapsaraCapsaException fromApiError(ApiError error) {
        return new CapsaraCapsaException(error);
    }

    /**
     * A capsa request failed before the server answered (connection failure or timeout).
     *
     * @param cause the transport failure
     * @return exception with code NETWORK_ERROR, status 0 and {@code details.originalError}
     */
    public static CapsaraCapsaException networkError(Throwable cause) {
        return new CapsaraCapsaException(cause);
    }

    /**
     * The server answered 2xx with a body that is not a JSON object.
     *
     * @param capsaId capsa requested
     * @return exception with code INVALID_RESPONSE, status 0 and {@code details.capsaId}
     */
    /** Message of the INVALID_RESPONSE for a list body that is not what the server sends; same text in every SDK. */
    public static final String INVALID_LIST_RESPONSE_MESSAGE =
            "The server returned an unexpected capsa list response body.";

    /**
     * A 2xx list body, item or pagination that is not what the server sends.
     *
     * @return exception with code INVALID_RESPONSE and status 0
     */
    public static CapsaraCapsaException invalidListResponse() {
        return new CapsaraCapsaException(INVALID_LIST_RESPONSE_MESSAGE, "INVALID_RESPONSE", 0, null, null);
    }

    public static CapsaraCapsaException invalidResponse(String capsaId) {
        return new CapsaraCapsaException("Invalid response from the API for capsa " + capsaId + ".",
                "INVALID_RESPONSE", 0, capsaDetails(capsaId), null);
    }

    /**
     * The download-URL request answered 2xx with a body that is not a JSON object.
     *
     * @param capsaId capsa ID
     * @param fileId  file ID
     * @return exception with code INVALID_RESPONSE, status 0 and details capsaId and fileId
     */
    public static CapsaraCapsaException invalidResponse(String capsaId, String fileId) {
        return new CapsaraCapsaException("The server returned an unexpected download response body for file "
                + fileId + " in capsa " + capsaId + ".", "INVALID_RESPONSE", 0, fileDetails(capsaId, fileId), null);
    }

    /** Creates a capsa exception from an HTTP error response. */
    public static CapsaraCapsaException fromHttpResponse(int statusCode, String responseBody) {
        return fromApiError(ApiErrorParser.parse(statusCode, responseBody));
    }

    /**
     * The capsa's recipient has no registered public key bundle.
     *
     * @param partyId recipient party ID
     * @return exception with code RECIPIENT_KEY_NOT_FOUND
     */
    public static CapsaraCapsaException recipientKeyNotFound(String partyId) {
        Map<String, Object> details = new HashMap<>();
        details.put("partyId", partyId);
        return new CapsaraCapsaException("Recipient " + partyId + " has no registered public key bundle",
                "RECIPIENT_KEY_NOT_FOUND", 0, details, null);
    }

    public static CapsaraCapsaException capsaNotFound(String capsaId) {
        return new CapsaraCapsaException("Capsa not found: " + capsaId, "ENVELOPE_NOT_FOUND", 404, null, null);
    }

    /**
     * The requested file is not part of the capsa.
     *
     * @param capsaId capsa ID
     * @param fileId  file ID
     * @return exception with code FILE_NOT_FOUND, status 0 and details capsaId and fileId
     */
    public static CapsaraCapsaException fileNotFound(String capsaId, String fileId) {
        return new CapsaraCapsaException("File " + fileId + " not found in capsa " + capsaId,
                "FILE_NOT_FOUND", 0, fileDetails(capsaId, fileId), null);
    }

    private static Map<String, Object> fileDetails(String capsaId, String fileId) {
        Map<String, Object> details = capsaDetails(capsaId);
        details.put("fileId", fileId);
        return details;
    }

    public static CapsaraCapsaException accessDenied(Map<String, Object> details) {
        return new CapsaraCapsaException("Access denied to capsa", "ACCESS_DENIED", 403, details, null);
    }

    /** Creates an exception for authenticated-vs-claimed creator identity mismatch. */
    public static CapsaraCapsaException creatorMismatch(String authenticated, String claimed) {
        return new CapsaraCapsaException(
                String.format("Creator mismatch: authenticated as '%s' but creating as '%s'", authenticated, claimed),
                "CREATOR_MISMATCH", 403, null, null
        );
    }

    public static CapsaraCapsaException capsaDeleted(Map<String, Object> details) {
        return new CapsaraCapsaException("Capsa has been deleted", "ENVELOPE_DELETED", 410, details, null);
    }

    public static CapsaraCapsaException capsaExpired(Map<String, Object> details) {
        return new CapsaraCapsaException("Capsa has expired", "ENVELOPE_EXPIRED", 410, details, null);
    }

    public static CapsaraCapsaException invalidContentType() {
        return new CapsaraCapsaException("Invalid content type", "INVALID_CONTENT_TYPE", 400, null, null);
    }

    /** Creates an exception for missing required parameters. */
    public static CapsaraCapsaException missingParams(String... parameters) {
        return new CapsaraCapsaException(
                "Missing required parameters: " + String.join(", ", parameters),
                "MISSING_PARAMS", 400, null, null
        );
    }

    /**
     * Fetching, decrypting or decompressing a file failed after its download URL was issued.
     *
     * @param capsaId capsa ID
     * @param fileId  file ID
     * @param cause   the underlying failure
     * @return exception with code DOWNLOAD_FAILED, status 0 and details capsaId, fileId and originalError
     */
    public static CapsaraCapsaException downloadFailed(String capsaId, String fileId, Throwable cause) {
        String reason = describe(cause);
        Map<String, Object> details = capsaDetails(capsaId);
        details.put("fileId", fileId);
        details.put("originalError", reason);
        return new CapsaraCapsaException(
                "Failed to download file " + fileId + " from capsa " + capsaId + ": " + reason,
                "DOWNLOAD_FAILED", 0, details, null, null, cause);
    }

    /** The one message for a public key bundle that is not valid, in every SDK and on the server. */
    public static final String INVALID_PUBLIC_KEY_MESSAGE = Suite.messageFor(Suite.INVALID_PUBLIC_KEY);

    /** The one message for a stated fingerprint that is not the one computed from the key bundle. */
    public static final String FINGERPRINT_MISMATCH_MESSAGE = Suite.messageFor(Suite.FINGERPRINT_MISMATCH);

    /**
     * A capsa or one of its files broke a rule of the cryptographic suite.
     *
     * @param error   the failure, whose code and fixed message the exception carries
     * @param capsaId capsa being read
     * @param fileId  file being read, or null
     * @return exception with the failure's code, status 0, {@code details.capsaId} and, for a file,
     *     {@code details.fileId}
     */
    static CapsaraCapsaException fromSuite(SuiteException error, String capsaId, String fileId) {
        Map<String, Object> details = capsaDetails(capsaId);
        if (fileId != null) {
            details.put("fileId", fileId);
        }
        if (error.getFingerprint() != null) {
            details.put("fingerprint", error.getFingerprint());
        }
        details.putAll(error.getDetails());
        return new CapsaraCapsaException(error.getMessage(), error.getCode(), 0, details, null, null, error);
    }

    private static Map<String, Object> capsaDetails(String capsaId) {
        Map<String, Object> details = new HashMap<>();
        details.put("capsaId", capsaId);
        return details;
    }
}
