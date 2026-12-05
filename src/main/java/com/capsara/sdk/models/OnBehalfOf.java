package com.capsara.sdk.models;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Whom a delegate acts for in one call: one or more of the recipients it acts for on the capsa, or all of
 * them. Leave it out to let the server record the action for the delegate's only recipient; a delegate
 * shared by several recipients that leaves it out is seen by none of them.
 * <p>
 * The value is checked before any request: a list must hold one to 100 distinct party IDs. "all" is a
 * value of its own and can never be taken for a party ID.
 */
public final class OnBehalfOf {

    private static final OnBehalfOf ALL = new OnBehalfOf(null);

    private final List<String> parties;

    private OnBehalfOf(List<String> parties) {
        this.parties = parties;
    }

    /**
     * A list of the recipients this call is for.
     *
     * @param partyIds recipient party IDs
     * @return the value
     */
    public static OnBehalfOf parties(String... partyIds) {
        return new OnBehalfOf(partyIds == null
                ? new ArrayList<>()
                : new ArrayList<>(java.util.Arrays.asList(partyIds)));
    }

    /**
     * A list of the recipients this call is for.
     *
     * @param partyIds recipient party IDs
     * @return the value
     */
    public static OnBehalfOf parties(Iterable<String> partyIds) {
        List<String> list = new ArrayList<>();
        if (partyIds != null) {
            for (String partyId : partyIds) {
                list.add(partyId);
            }
        }
        return new OnBehalfOf(list);
    }

    /**
     * All the recipients the delegate acts for on the capsa.
     *
     * @return the value
     */
    public static OnBehalfOf all() {
        return ALL;
    }

    /** @return true for {@link #all()} */
    public boolean isAll() {
        return parties == null;
    }

    /** @return the party IDs given, empty for {@link #all()} */
    public List<String> getParties() {
        return parties == null ? List.of() : Collections.unmodifiableList(parties);
    }

    /** A key that tells two values apart, for requests that are shared while in flight. */
    public String key() {
        return parties == null ? "*all" : String.join(",", parties);
    }
}
