package com.capsara.sdk.exceptions;

import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.http.ApiError;

/** The SDK's own access to the exception factories that take its internal types. */
final class ErrorAccess implements SdkAccess.Errors {

    @Override
    public CapsaraException fromApiError(ApiError error) {
        return CapsaraException.fromApiError(error);
    }

    @Override
    public CapsaraAuthException authFromApiError(ApiError error) {
        return CapsaraAuthException.fromApiError(error);
    }

    @Override
    public CapsaraCapsaException capsaFromApiError(ApiError error) {
        return CapsaraCapsaException.fromApiError(error);
    }

    @Override
    public CapsaraAuditException auditFromApiError(ApiError error) {
        return CapsaraAuditException.fromApiError(error);
    }

    @Override
    public CapsaraAccountException accountFromApiError(ApiError error) {
        return CapsaraAccountException.fromApiError(error);
    }

    @Override
    public CapsaraException fromSuite(SuiteException error, String partyId) {
        return CapsaraException.fromSuite(error, partyId);
    }

    @Override
    public CapsaraCapsaException capsaFromSuite(SuiteException error, String capsaId, String fileId) {
        return CapsaraCapsaException.fromSuite(error, capsaId, fileId);
    }
}
