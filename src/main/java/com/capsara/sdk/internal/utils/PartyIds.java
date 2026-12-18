package com.capsara.sdk.internal.utils;

import com.capsara.sdk.exceptions.CapsaraException;

import java.util.Map;

/** Check for the party IDs a caller passes in. */
public final class PartyIds {

    /** Message of the VALIDATION_ERROR for a party ID that is empty or only white space. */
    public static final String EMPTY_PARTY_ID_MESSAGE = "Party ID cannot be empty.";

    /** Message of the VALIDATION_ERROR for a party ID with a character the server does not allow. */
    public static final String INVALID_PARTY_ID_MESSAGE =
            "Party ID must contain only the characters A-Z, a-z, 0-9, \"_\" and \"-\".";

    /** The most characters a party ID may have. */
    private static final int MAX_PARTY_ID_LENGTH = 100;

    private PartyIds() {
    }

    /**
     * Whether a party ID is null, empty or made only of white space.
     *
     * @param partyId the ID a caller gave
     * @return true when no character of it is anything but Unicode white space
     */
    public static boolean isBlank(String partyId) {
        return partyId == null || partyId.codePoints().allMatch(PartyIds::isWhiteSpace);
    }

    /**
     * Refuse, at the call and before any request, a party ID the server would refuse: one that is empty
     * or only white space, longer than 100 characters, or holding any character other than A-Z, a-z, 0-9,
     * "_" and "-".
     *
     * @param partyId the ID a caller gave
     * @return null for a party ID the server accepts; otherwise a VALIDATION_ERROR with
     *     {@code details.reason} INVALID_PARTY_ID
     */
    public static CapsaraException problem(String partyId) {
        if (isBlank(partyId)) {
            return invalid(EMPTY_PARTY_ID_MESSAGE);
        }
        if (partyId.length() > MAX_PARTY_ID_LENGTH) {
            return invalid(String.format("Party ID (%d chars) exceeds server limit of %d chars.",
                    partyId.length(), MAX_PARTY_ID_LENGTH));
        }
        for (int i = 0; i < partyId.length(); i++) {
            char c = partyId.charAt(i);
            boolean allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '_' || c == '-';
            if (!allowed) {
                return invalid(INVALID_PARTY_ID_MESSAGE);
            }
        }
        return null;
    }

    private static CapsaraException invalid(String message) {
        return CapsaraException.validationError(message, Map.of("reason", "INVALID_PARTY_ID"));
    }

    // The Unicode White_Space characters, the same set in every SDK
    private static boolean isWhiteSpace(int codePoint) {
        return (codePoint >= 0x09 && codePoint <= 0x0D) || codePoint == 0x20 || codePoint == 0x85
                || codePoint == 0xA0 || codePoint == 0x1680 || (codePoint >= 0x2000 && codePoint <= 0x200A)
                || codePoint == 0x2028 || codePoint == 0x2029 || codePoint == 0x202F || codePoint == 0x205F
                || codePoint == 0x3000;
    }
}
