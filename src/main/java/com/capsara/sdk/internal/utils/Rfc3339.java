package com.capsara.sdk.internal.utils;

import java.time.DateTimeException;
import java.time.LocalDate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * RFC 3339 date-times, the one date form the SDKs accept and the server checks: a full date, {@code T},
 * hours, minutes and seconds, an optional fraction, and an explicit UTC offset ({@code Z} or
 * {@code +hh:mm} / {@code -hh:mm}). Nothing else: no date-only forms, no missing seconds, no local time,
 * no lowercase {@code t}/{@code z}, no surrounding whitespace. The same rule, vectors and message are in
 * every SDK (the TypeScript {@code parseRfc3339Ms}).
 */
public final class Rfc3339 {

    /** The sentence every date error ends with; shared text in the parity fixture. */
    public static final String RULE = "Use an RFC 3339 date-time with seconds and an explicit UTC offset "
            + "(Z or +hh:mm/-hh:mm), for example 2030-01-01T00:00:00.000Z.";

    // ASCII digits only ([0-9], never \d), the same in every SDK whatever the platform's \d means
    private static final Pattern FORMAT = Pattern.compile(
            "^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\\.([0-9]+))?"
                    + "(Z|[+-][0-9]{2}:[0-9]{2})$");

    private Rfc3339() {
    }

    /**
     * Whether {@code text} is an RFC 3339 date-time with every field in range (month 1-12, a real day of
     * that month, hour 0-23, minute and second 0-59, offset below 24:00).
     *
     * @param text the caller's string, may be null
     * @return true when the server's date filters and the SDK's own date rule accept it
     */
    public static boolean isValid(String text) {
        if (text == null) {
            return false;
        }
        Matcher match = FORMAT.matcher(text);
        if (!match.matches()) {
            return false;
        }
        int year = Integer.parseInt(match.group(1));
        int month = Integer.parseInt(match.group(2));
        int day = Integer.parseInt(match.group(3));
        int hour = Integer.parseInt(match.group(4));
        int minute = Integer.parseInt(match.group(5));
        int second = Integer.parseInt(match.group(6));
        if (hour > 23 || minute > 59 || second > 59) {
            return false;
        }
        try {
            LocalDate.of(year, month, day);
        } catch (DateTimeException e) {
            return false;
        }
        String zone = match.group(8);
        if (!"Z".equals(zone)) {
            int zoneHour = Integer.parseInt(zone.substring(1, 3));
            int zoneMinute = Integer.parseInt(zone.substring(4, 6));
            if (zoneHour > 23 || zoneMinute > 59) {
                return false;
            }
        }
        return true;
    }
}
