package com.capsara.sdk.internal.utils;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.models.OnBehalfOf;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

/** Whom a delegate acts for in one call, checked and put into a request. */
public final class OnBehalfOfWire {

    /** Message of the VALIDATION_ERROR for an onBehalfOf value that cannot be sent. */
    public static final String INVALID_ON_BEHALF_OF_MESSAGE =
            "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";

    /** The most party IDs one onBehalfOf list may hold, as many as a delegate entry's actingFor. */
    private static final int MAX_ON_BEHALF_OF = 100;

    private OnBehalfOfWire() {
    }

    /**
     * Refuse an onBehalfOf value before any request: an empty list, a value that is not a party ID, a party
     * named twice, or more than 100 parties.
     *
     * @param value the value a caller gave, or null when none
     * @return null when the value can be sent; otherwise a VALIDATION_ERROR
     */
    public static CapsaraException problem(OnBehalfOf value) {
        if (value == null || value.isAll()) {
            return null;
        }
        List<String> parties = value.getParties();
        boolean valid = !parties.isEmpty() && parties.size() <= MAX_ON_BEHALF_OF
                && new HashSet<>(parties).size() == parties.size();
        for (String partyId : parties) {
            valid &= Suite.matches(Suite.PARTY_ID, partyId);
        }
        return valid ? null : CapsaraException.validationError(INVALID_ON_BEHALF_OF_MESSAGE, null);
    }

    /**
     * The query string to append to a GET request: repeated {@code onBehalfOf}, or {@code onBehalfOfAll=true}.
     *
     * @param value a checked value, or null
     * @param first true when it is the first query parameter of the URL
     * @return the text to append, empty when no value is given
     */
    public static String query(OnBehalfOf value, boolean first) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (value.isAll()) {
            sb.append("onBehalfOfAll=true");
        } else {
            for (String partyId : value.getParties()) {
                if (sb.length() > 0) {
                    sb.append('&');
                }
                sb.append("onBehalfOf=").append(URLEncoder.encode(partyId, StandardCharsets.UTF_8));
            }
        }
        return (first ? "?" : "&") + sb;
    }

    /**
     * Whom the server recorded a delegate's open for, from the {@code onBehalfOf} member of its response.
     *
     * @param stated the member's parsed value, or null when the member is absent
     * @return the party IDs, an empty list when it recorded none; null when the member is absent
     * @throws IllegalArgumentException when the member is not a list of party IDs
     */
    public static List<String> recorded(Object stated) {
        if (stated == null) {
            return null;
        }
        if (!(stated instanceof List)) {
            throw new IllegalArgumentException("onBehalfOf is not a list");
        }
        List<String> parties = new ArrayList<>();
        for (Object partyId : (List<?>) stated) {
            if (!(partyId instanceof String) || !Suite.matches(Suite.PARTY_ID, (String) partyId)) {
                throw new IllegalArgumentException("onBehalfOf holds a value that is not a party ID");
            }
            parties.add((String) partyId);
        }
        return parties;
    }

    /**
     * A key that tells two onBehalfOf values apart, for requests that are shared while in flight.
     *
     * @param value the value, or null
     * @return the key; empty when no value is given
     */
    public static String key(OnBehalfOf value) {
        return value == null ? "" : value.key();
    }
}
