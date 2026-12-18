package com.capsara.sdk.internal.http;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** The idle clock on a clock the test drives: no real time passes here. */
class IdleClockTest {

    private static final long MS = 1_000_000L;

    @Test
    void nothingMovingForTheWindowIsIdle() {
        IdleClock clock = new IdleClock(600 * MS, 0);

        long due = clock.firstDelay();
        assertThat(due).isEqualTo(150 * MS);
        for (long at = due; ; at += 150 * MS) {
            long next = clock.check(at, at);
            if (at >= 600 * MS) {
                assertThat(next).isEqualTo(IdleClock.IDLE);
                break;
            }
            assertThat(next).isPositive();
        }
    }

    @Test
    void bytesThatKeepMovingAreNeverIdle() {
        IdleClock clock = new IdleClock(600 * MS, 0);

        long at = clock.firstDelay();
        for (int i = 0; i < 40; i++) {
            if (i % 2 == 0) {
                clock.touch(at);
            }
            long next = clock.check(at, at);
            assertThat(next).isPositive();
            at += next;
        }
    }

    @Test
    void aPauseOfTheWholeProcessDoesNotCountAsIdle() {
        // Bytes moved at 5 ms; the process then froze from 250 ms to 605 ms, while the next bytes were on their
        // way. The check due at 300 ms runs at 605 ms, before the transport has handed those bytes over.
        IdleClock clock = new IdleClock(600 * MS, 0);
        clock.touch(5 * MS);
        assertThat(clock.check(150 * MS, 150 * MS)).isPositive();

        assertThat(clock.check(300 * MS, 605 * MS)).isPositive();

        clock.touch(606 * MS);
        assertThat(clock.check(755 * MS, 755 * MS)).isPositive();
    }

    @Test
    void aPauseDoesNotHideARealStall() {
        IdleClock clock = new IdleClock(600 * MS, 0);
        assertThat(clock.check(150 * MS, 150 * MS)).isPositive();
        // The 300 ms pause is forgiven; the quiet before and after it still adds up to the window
        assertThat(clock.check(300 * MS, 600 * MS)).isPositive();
        long at = 600 * MS;
        long next = clock.check(at, at);
        while (next != IdleClock.IDLE) {
            at += next;
            next = clock.check(at, at);
        }
        assertThat(at).isEqualTo(900 * MS);
    }

    @Test
    void aLateCheckNeverMovesTheLastActivityPastTheTimeItRuns() {
        IdleClock clock = new IdleClock(600 * MS, 0);
        clock.touch(590 * MS);
        assertThat(clock.check(150 * MS, 700 * MS)).isPositive();
        clock.touch(650 * MS);
        assertThat(clock.check(1_240 * MS, 1_240 * MS)).isPositive();
        assertThat(clock.check(1_300 * MS, 1_300 * MS)).isEqualTo(IdleClock.IDLE);
    }
}
