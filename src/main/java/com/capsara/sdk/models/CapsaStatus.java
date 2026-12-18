package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/** Lifecycle status of a capsa (active, soft-deleted, or expired), or one this SDK does not know. */
public enum CapsaStatus {
    ACTIVE("active"),
    SOFT_DELETED("soft_deleted"),
    EXPIRED("expired"),
    /** A status this SDK does not know. */
    UNKNOWN("unknown");

    private final String value;

    CapsaStatus(String value) {
        this.value = value;
    }

    @JsonValue
    public String getValue() {
        return value;
    }

    public String toApiString() {
        return value;
    }

    /**
     * Parses a status string into a CapsaStatus enum value. The text is compared exactly: the server
     * writes lower case only, so another casing is a status this SDK does not know.
     *
     * @param value the status text
     * @return the status; null for null, and {@link #UNKNOWN} for any text this SDK does not know
     */
    @JsonCreator
    public static CapsaStatus fromString(String value) {
        if (value == null) {
            return null;
        }
        for (CapsaStatus status : values()) {
            if (status != UNKNOWN && status.value.equals(value)) {
                return status;
            }
        }
        return UNKNOWN;
    }
}
