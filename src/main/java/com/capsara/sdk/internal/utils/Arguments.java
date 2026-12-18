package com.capsara.sdk.internal.utils;

import com.capsara.sdk.exceptions.CapsaraException;

import java.util.HashMap;
import java.util.Map;

/** The refusal of a required argument that is null, the same in every SDK. */
public final class Arguments {

    /** The {@code details.reason} of a required argument that is null. */
    public static final String MISSING_ARGUMENT = "MISSING_ARGUMENT";

    private Arguments() {
    }

    /**
     * The refusal of the first required argument, in the order given, that is null: VALIDATION_ERROR with
     * details {@code reason} and {@code argument}.
     *
     * @param namesAndValues each argument's name followed by its value
     * @return the refusal, or null when none is null
     */
    public static CapsaraException problem(Object... namesAndValues) {
        for (int i = 0; i + 1 < namesAndValues.length; i += 2) {
            if (namesAndValues[i + 1] == null) {
                String argument = String.valueOf(namesAndValues[i]);
                Map<String, Object> details = new HashMap<>();
                details.put("reason", MISSING_ARGUMENT);
                details.put("argument", argument);
                return CapsaraException.validationError("Missing required argument: " + argument, details);
            }
        }
        return null;
    }

    /**
     * Refuses the first required argument, in the order given, that is null.
     *
     * @param namesAndValues each argument's name followed by its value
     * @throws CapsaraException VALIDATION_ERROR, reason MISSING_ARGUMENT, when one is null
     */
    public static void require(Object... namesAndValues) {
        CapsaraException problem = problem(namesAndValues);
        if (problem != null) {
            throw problem;
        }
    }
}
