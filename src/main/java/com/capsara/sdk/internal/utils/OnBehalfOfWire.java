package com.capsara.sdk.internal.utils;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.crypto.Suite;
import com.capsara.sdk.models.OnBehalfOf;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/** Whom a delegate acts for in one call, checked and put into a request. */
public final class OnBehalfOfWire {

    /** Code of every onBehalfOf refusal, the server's. */
    public static final String INVALID_ON_BEHALF_OF_CODE = "INVALID_ON_BEHALF_OF";

    /** Message of the INVALID_ON_BEHALF_OF for an onBehalfOf on an audit entry that is not attributed. */
    public static final String NOT_ATTRIBUTABLE_MESSAGE = "onBehalfOf applies only to processed entries.";

    /** Message of the INVALID_ON_BEHALF_OF for an onBehalfOf value that cannot be sent. */
    public static final String INVALID_ON_BEHALF_OF_MESSAGE =
            "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";

    /** The most party IDs one onBehalfOf list may hold, as many as a delegate entry's actingFor. */
    private static final int MAX_ON_BEHALF_OF = 100;

    private OnBehalfOfWire() {
    }

    /**
     * Refuse an onBehalfOf value before any request, with the server's code and reason: {@code malformed}
     * for an empty list, a value that is not a party ID or more than 100 parties, then {@code duplicate}
     * for a party named twice.
     *
     * @param value the value a caller gave, or null when none
     * @return null when the value can be sent; otherwise an INVALID_ON_BEHALF_OF
     */
    public static CapsaraException problem(OnBehalfOf value) {
        if (value == null || value.isAll()) {
            return null;
        }
        List<String> parties = value.getPartyIds();
        boolean wellFormed = !parties.isEmpty() && parties.size() <= MAX_ON_BEHALF_OF;
        for (String partyId : parties) {
            wellFormed &= Suite.matches(Suite.PARTY_ID, partyId);
        }
        if (!wellFormed) {
            return invalid("malformed", INVALID_ON_BEHALF_OF_MESSAGE);
        }
        return new HashSet<>(parties).size() == parties.size()
                ? null
                : invalid("duplicate", INVALID_ON_BEHALF_OF_MESSAGE);
    }

    /**
     * Refuse an onBehalfOf on an audit entry of an action the server does not attribute: only a
     * {@code processed} entry says whom it is for.
     *
     * @param value  the value a caller gave, or null when none
     * @param action the action of the audit entry
     * @return null when the entry may carry the value; otherwise an INVALID_ON_BEHALF_OF with reason
     *     {@code not_attributable}
     */
    public static CapsaraException attributionProblem(OnBehalfOf value, String action) {
        return value == null || "processed".equals(action)
                ? null
                : invalid("not_attributable", NOT_ATTRIBUTABLE_MESSAGE);
    }

    private static CapsaraException invalid(String reason, String message) {
        return new CapsaraException(message, INVALID_ON_BEHALF_OF_CODE, 0, Map.of("reason", reason), null);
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
            for (String partyId : value.getPartyIds()) {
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
        return value == null ? "" : value.isAll() ? "*all" : String.join(",", value.getPartyIds());
    }
}
