package com.capsara.sdk.models;

import com.fasterxml.jackson.databind.JsonNode;

/** The check a model makes on a member the server always sends, when the model is read from JSON. */
final class RequiredMember {

    private static final long MAX_SIZE = 9_007_199_254_740_991L;

    private RequiredMember() {
    }

    /**
     * Returns the value of a member that must be present.
     *
     * @param value the value read, or null when the JSON gave null
     * @param name  the member's name
     * @param <T>   the member's type
     * @return the value
     * @throws IllegalArgumentException when the value is null
     */
    static <T> T of(T value, String name) {
        if (value == null) {
            throw new IllegalArgumentException(name + " is required");
        }
        return value;
    }

    /**
     * Reads a size: a JSON number that is an integer from the smallest value allowed to 2^53 - 1, however
     * it was written.
     *
     * @param node     the value read
     * @param name     the member's name
     * @param smallest the smallest value allowed
     * @return the size
     * @throws IllegalArgumentException when the value is anything else
     */
    static long size(JsonNode node, String name, long smallest) {
        boolean whole = node != null && node.isNumber() && node.canConvertToLong()
                && (node.isIntegralNumber() || node.asDouble() == Math.rint(node.asDouble()));
        if (!whole || node.asLong() < smallest || node.asLong() > MAX_SIZE) {
            throw new IllegalArgumentException(name + " must be an integer from " + smallest + " to " + MAX_SIZE);
        }
        return node.asLong();
    }
}
