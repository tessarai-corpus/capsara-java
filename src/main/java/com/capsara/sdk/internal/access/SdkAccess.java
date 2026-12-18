package com.capsara.sdk.internal.access;

import com.capsara.sdk.builder.BuiltCapsa;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraAccountException;
import com.capsara.sdk.exceptions.CapsaraAuditException;
import com.capsara.sdk.exceptions.CapsaraAuthException;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.crypto.LoadedPrivateKeyBundle;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.http.ApiError;
import com.capsara.sdk.models.Capsa;
import com.capsara.sdk.models.CapsaVerification;
import com.capsara.sdk.models.CapsaWithFiles;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.DecryptedFileInfo;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.FailedFile;
import com.capsara.sdk.models.PartyKey;
import com.capsara.sdk.models.SystemLimits;

import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * The SDK's own way to reach members that are not public API: the builder's constructor and
 * build, and the setters of results the SDK fills in. Each class registers its implementation
 * when it is initialized. Not for application use: the package is not exported from the SDK's
 * module, and the result setters refuse a caller from outside the SDK.
 */
public final class SdkAccess {

    /** Builder steps the client and the upload service perform. */
    public interface Builders {
        /** A builder for the signed-in creator. */
        CapsaBuilder create(String creatorId, LoadedPrivateKeyBundle creatorKey, SystemLimits limits);

        /** Builds a capsa, with encryption and signatures, off the calling thread. */
        CompletableFuture<BuiltCapsa> buildAsync(CapsaBuilder builder, PartyKey[] partyKeys);

        /** Throws BUILDER_RELEASED when the builder was released. */
        void requireNotReleased(CapsaBuilder builder);
    }

    /** Result fields the SDK fills in. */
    public interface Results {
        /** A decrypted capsa, filled from its parts. */
        DecryptedCapsa decryptedCapsa(DecryptedCapsaFields fields);

        /** Records the JSON text the server sent for a capsa the SDK fetched. */
        void setJson(Capsa capsa, String text);

        /** What verifying a capsa established. */
        CapsaVerification capsaVerification(String capsaId, String suite, String creator,
                String creatorKeyFingerprint);

        /** The master key a decrypted capsa holds, or null once cleared. */
        byte[] masterKey(DecryptedCapsa capsa);

        /** Records whom the server recorded an open for. */
        void setOnBehalfOf(DecryptedCapsa capsa, List<String> onBehalfOf);

        /** Records whom the server recorded a download for. */
        void setOnBehalfOf(DecryptedFileResult file, List<String> onBehalfOf);

        /** Records the ID of a downloaded file. */
        void setFileId(DecryptedFileResult file, String fileId);

        /** The record of a file written to a stream. */
        DecryptedFileInfo fileInfo(String filename, String safeFilename, long size, List<String> onBehalfOf);

        /** A file that could not be downloaded, and why. */
        FailedFile failedFile(String fileId, String code, String message);

        /** A capsa opened with its files. */
        CapsaWithFiles capsaWithFiles(DecryptedCapsa capsa, List<DecryptedFileResult> files,
                List<FailedFile> failedFiles);
    }

    /** Exception factories that take the SDK's internal types. */
    public interface Errors {
        /** An error of the base domain from a parsed API error. */
        CapsaraException fromApiError(ApiError error);

        /** An auth error from a parsed API error. */
        CapsaraAuthException authFromApiError(ApiError error);

        /** A capsa error from a parsed API error. */
        CapsaraCapsaException capsaFromApiError(ApiError error);

        /** An audit error from a parsed API error. */
        CapsaraAuditException auditFromApiError(ApiError error);

        /** An account error from a parsed API error. */
        CapsaraAccountException accountFromApiError(ApiError error);

        /** A key or suite refusal, naming the party it concerns. */
        CapsaraException fromSuite(SuiteException error, String partyId);

        /** A capsa or file refusal from the suite. */
        CapsaraCapsaException capsaFromSuite(SuiteException error, String capsaId, String fileId);
    }

    private static final String SDK_PACKAGE = "com.capsara.sdk";
    private static final String NOT_FOR_CALLER_MESSAGE = "This call is for the Capsara SDK's own use.";
    private static final StackWalker CALLERS = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static volatile Builders builders;
    private static volatile Results results;
    private static volatile Errors errors;

    private SdkAccess() {
    }

    /**
     * Registers the builder steps. {@link CapsaBuilder} does it, once, when it is initialized.
     *
     * @param implementation the builder steps
     * @throws IllegalStateException when the caller is not the builder, or the steps are already registered
     */
    public static synchronized void register(Builders implementation) {
        requireFirstRegistration(CALLERS.getCallerClass(), CapsaBuilder.class, builders, implementation);
        builders = implementation;
    }

    /**
     * Registers the result setters. {@link DecryptedCapsa} does it, once, when it is initialized.
     *
     * @param implementation the result setters
     * @throws IllegalStateException when the caller is not the decrypted capsa, or the setters are already
     *         registered
     */
    public static synchronized void register(Results implementation) {
        requireFirstRegistration(CALLERS.getCallerClass(), DecryptedCapsa.class, results, implementation);
        results = implementation;
    }

    /**
     * Registers the exception factories. {@link CapsaraException} does it, once, when it is initialized.
     *
     * @param implementation the exception factories
     * @throws IllegalStateException when the caller is not the base exception, or the factories are already
     *         registered
     */
    public static synchronized void register(Errors implementation) {
        requireFirstRegistration(CALLERS.getCallerClass(), CapsaraException.class, errors, implementation);
        errors = implementation;
    }

    /**
     * Refuses a registration that is not the SDK's own first one: the caller must be SDK code, nothing may
     * be registered yet, and the caller must be the one class that owns the implementation. That class
     * registers while it is initialized, so no other code can register before it or in its place.
     */
    private static void requireFirstRegistration(Class<?> caller, Class<?> owner, Object registered,
            Object implementation) {
        requireSdkCaller(caller);
        if (registered != null) {
            throw new IllegalStateException("This part of the Capsara SDK is already registered.");
        }
        if (caller != owner || implementation == null) {
            throw new IllegalStateException(NOT_FOR_CALLER_MESSAGE);
        }
    }

    /**
     * The exception factories.
     *
     * @return the exception factories
     */
    public static Errors errors() {
        if (errors == null) {
            initialize(CapsaraException.class);
        }
        return errors;
    }

    /**
     * The builder steps.
     *
     * @return the builder steps
     */
    public static Builders builders() {
        if (builders == null) {
            initialize(CapsaBuilder.class);
        }
        return builders;
    }

    /**
     * The result setters, which include the master key of a decrypted capsa. Only the SDK's own code may
     * have them: the caller must be a class of the SDK's packages, in the SDK's module.
     *
     * @return the result setters
     * @throws IllegalStateException when the caller is not part of the SDK
     */
    public static Results results() {
        requireSdkCaller(CALLERS.getCallerClass());
        if (results == null) {
            initialize(DecryptedCapsa.class);
        }
        return results;
    }

    /** Refuses a caller that is not a class of the SDK's packages in the SDK's module. */
    private static void requireSdkCaller(Class<?> caller) {
        String name = caller.getPackageName();
        boolean sdkPackage = name.equals(SDK_PACKAGE) || name.startsWith(SDK_PACKAGE + ".");
        if (!sdkPackage || caller.getModule() != SdkAccess.class.getModule()) {
            throw new IllegalStateException(NOT_FOR_CALLER_MESSAGE);
        }
    }

    private static void initialize(Class<?> type) {
        try {
            Class.forName(type.getName(), true, type.getClassLoader());
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException(e);
        }
    }
}
