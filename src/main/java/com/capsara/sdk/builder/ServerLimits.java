package com.capsara.sdk.builder;

/** Server-aligned validation constants, the same in every SDK. */
public final class ServerLimits {

    private ServerLimits() {
    }

    /** Maximum keychain entries (creator, recipients and delegates). */
    public static final int MAX_KEYCHAIN_KEYS = 100;

    /** Maximum base64url-encoded encrypted subject length. */
    public static final int MAX_ENCRYPTED_SUBJECT = 65_536;

    /** Maximum base64url-encoded encrypted body length. */
    public static final int MAX_ENCRYPTED_BODY = 1_048_576;

    /** Maximum base64url-encoded encrypted structured data length. */
    public static final int MAX_ENCRYPTED_STRUCTURED = 1_048_576;

    /** Maximum metadata label length. */
    public static final int MAX_METADATA_LABEL = 512;

    /** Maximum tags per capsa. */
    public static final int MAX_METADATA_TAGS = 100;

    /** Maximum characters per tag. */
    public static final int MAX_TAG_LENGTH = 100;

    /** Maximum metadata notes length. */
    public static final int MAX_METADATA_NOTES = 10_240;

    /** Maximum related packages. */
    public static final int MAX_RELATED_PACKAGES = 50;

    /** Maximum party ID length. */
    public static final int MAX_PARTY_ID_LENGTH = 100;

    /** Maximum characters per related package reference: the length of a capsa ID. */
    public static final int MAX_RELATED_PACKAGE_LENGTH = 28;

    /** Maximum MIME type length. */
    public static final int MAX_MIMETYPE_LENGTH = 255;

    /** Maximum transform reference length. */
    public static final int MAX_TRANSFORM_LENGTH = 2_048;

    /** Maximum base64url-encoded encrypted file name length. */
    public static final int MAX_ENCRYPTED_FILENAME = 2_048;

    /** Maximum UTF-8 bytes of one JSON part in the upload request (the serialized capsa). */
    public static final int MAX_JSON_FIELD = 1_048_576;
}
