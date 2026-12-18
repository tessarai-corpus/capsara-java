package com.capsara.sdk.builder;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.SharedKeyFixture;
import com.capsara.sdk.helpers.TestHelpers;
import com.capsara.sdk.models.CapsaMetadata;
import com.capsara.sdk.models.PartyKey;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The builder is set through its with...() calls only: what it holds is read back as a copy, and the builder
 * is made and built by the client.
 */
class CapsaBuilderSettersTest {

    private static final String CREATOR_ID = "party_creator_setters";
    private static final String RECIPIENT_ID = "party_recipient_setters";
    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-11-09T12:00:30Z");

    private static CapsaBuilder builder() {
        CapsaBuilder builder = new CapsaBuilder(CREATOR_ID,
                SharedKeyFixture.getPrimaryKeyBundle().getPrivateKeyBundle(), null);
        builder.setClock(Clock.fixed(NOW.toInstant(), ZoneOffset.UTC));
        builder.addRecipient(RECIPIENT_ID).withSubject("s");
        return builder;
    }

    private static PartyKey[] partyKeys() {
        return new PartyKey[] {
            TestHelpers.createMockPartyKey(CREATOR_ID, SharedKeyFixture.getPrimaryKeyBundle()),
            TestHelpers.createMockPartyKey(RECIPIENT_ID, SharedKeyFixture.getSecondaryKeyBundle()),
        };
    }

    private static void assertValidationError(Throwable thrown) {
        assertThat(thrown).isExactlyInstanceOf(CapsaraException.class);
        assertThat(((CapsaraException) thrown).getCode()).isEqualTo("VALIDATION_ERROR");
        assertThat(((CapsaraException) thrown).getStatusCode()).isZero();
    }

    @Test
    void theBuilder_hasNoPublicSetterConstructorOrBuild() {
        List<String> publicMethods = Arrays.stream(CapsaBuilder.class.getMethods()).map(Method::getName)
                .collect(Collectors.toList());

        assertThat(publicMethods).contains("withSubject", "withBody", "withStructured", "withMetadata",
                "withExpiration", "getSubject", "getBody", "getStructured", "getMetadata", "getExpiresAt");
        assertThat(publicMethods).noneMatch(name -> name.startsWith("set"));
        assertThat(publicMethods).doesNotContain("build", "buildAsync");
        assertThat(CapsaBuilder.class.getConstructors()).isEmpty();
        assertThat(Modifier.isPublic(RecipientConfig.class.getModifiers())).isFalse();
    }

    @Test
    void withSubjectAndWithBody_areReadBack() {
        try (CapsaBuilder builder = builder()) {
            assertThat(builder.withSubject("Subject").withBody("Body")).isSameAs(builder);

            assertThat(builder.getSubject()).isEqualTo("Subject");
            assertThat(builder.getBody()).isEqualTo("Body");
        }
    }

    @Test
    void withMetadata_copiesTheValue_soChangingItAfterwardsChangesNothing() {
        String related = TestHelpers.generateCapsaId();
        CapsaMetadata given = new CapsaMetadata();
        given.setLabel("Claim 42");
        given.setTags(new String[] {"a", "b"});
        given.setRelatedPackages(new String[] {related});
        try (CapsaBuilder builder = builder()) {
            builder.withExpiration(NOW.plusDays(7));
            assertThat(builder.withMetadata(given)).isSameAs(builder);

            given.setLabel("changed");
            given.getTags()[0] = "changed";
            given.getRelatedPackages()[0] = "changed";

            assertThat(builder.getMetadata().getLabel()).isEqualTo("Claim 42");
            assertThat(builder.getMetadata().getTags()).containsExactly("a", "b");
            CapsaMetadata built = builder.build(partyKeys()).getCapsa().getMetadata();
            assertThat(built.getLabel()).isEqualTo("Claim 42");
            assertThat(built.getTags()).containsExactly("a", "b");
            assertThat(built.getRelatedPackages()).containsExactly(related);
        }
    }

    @Test
    void getMetadata_returnsACopy_soChangingItChangesNothing() {
        CapsaMetadata given = new CapsaMetadata();
        given.setLabel("Claim 42");
        given.setTags(new String[] {"a"});
        try (CapsaBuilder builder = builder()) {
            builder.withMetadata(given);

            CapsaMetadata read = builder.getMetadata();
            read.setLabel("changed");
            read.getTags()[0] = "changed";
            read.setNotes("added");

            assertThat(builder.getMetadata()).isNotSameAs(read);
            assertThat(builder.getMetadata().getLabel()).isEqualTo("Claim 42");
            assertThat(builder.getMetadata().getTags()).containsExactly("a");
            assertThat(builder.getMetadata().getNotes()).isNull();
        }
    }

    @Test
    void withMetadata_replacesWhatWasSetBefore_andRefusesNull() {
        CapsaMetadata first = new CapsaMetadata();
        first.setLabel("first");
        first.setNotes("a note");
        CapsaMetadata second = new CapsaMetadata();
        second.setLabel("second");
        try (CapsaBuilder builder = builder()) {
            builder.withMetadata(first).withMetadata(second);

            assertThat(builder.getMetadata().getLabel()).isEqualTo("second");
            assertThat(builder.getMetadata().getNotes()).isNull();
            assertThatThrownBy(() -> builder.withMetadata(null))
                    .satisfies(e -> assertValidationError(e));
            assertThat(builder.getMetadata().getLabel()).isEqualTo("second");
        }
    }

    @Test
    void getStructured_isReadOnly() {
        try (CapsaBuilder builder = builder()) {
            builder.withStructured("claim", 42);

            Map<String, Object> structured = builder.getStructured();

            assertThat(structured).containsEntry("claim", 42);
            assertThatThrownBy(() -> structured.put("other", 1)).isInstanceOf(UnsupportedOperationException.class);
            assertThatThrownBy(structured::clear).isInstanceOf(UnsupportedOperationException.class);
            assertThat(builder.getStructured()).containsOnlyKeys("claim");
        }
    }

    @Test
    void withExpiration_roundsDownToTheMinute_andIsReadBack() {
        try (CapsaBuilder builder = builder()) {
            assertThat(builder.getExpiresAt()).isNull();

            assertThat(builder.withExpiration(OffsetDateTime.parse("2026-11-16T08:15:59.987Z"))).isSameAs(builder);

            assertThat(builder.getExpiresAt()).isEqualTo(OffsetDateTime.parse("2026-11-16T08:15:00Z"));
        }
    }

    @Test
    void withExpiration_refusesNullAtTheCall() {
        try (CapsaBuilder builder = builder()) {
            assertThatThrownBy(() -> builder.withExpiration(null))
                    .satisfies(e -> assertValidationError(e));
        }
    }

    @Test
    void withExpiration_outOfRange_isRefusedAtTheCall_andKeepsTheEarlierValue() {
        OffsetDateTime kept = OffsetDateTime.parse("2026-11-16T08:15:00Z");
        try (CapsaBuilder builder = builder()) {
            builder.withExpiration(kept);

            assertThatThrownBy(() -> builder.withExpiration(NOW.minusDays(1)))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "INVALID_EXPIRATION", "EXPIRATION_IN_PAST"));
            assertThatThrownBy(() -> builder.withExpiration(NOW.plusDays(3651)))
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "EXPIRATION_TOO_FAR", null));

            assertThat(builder.getExpiresAt()).isEqualTo(kept);
            assertThat(builder.build(partyKeys()).getCapsa().getAccessControl().getExpiresAt())
                    .isEqualTo("2026-11-16T08:15:00.000Z");
        }
    }

    @Test
    void aRelatedPackageLongerThanACapsaId_isRefusedWithTheSharedLimit() {
        assertThat(ServerLimits.MAX_RELATED_PACKAGE_LENGTH).isEqualTo(28);
        assertThat(ServerLimits.MAX_JSON_FIELD).isEqualTo(1_048_576);
        CapsaMetadata metadata = new CapsaMetadata();
        metadata.setRelatedPackages(new String[] {TestHelpers.generateCapsaId(), "capsa_" + "a".repeat(23)});
        try (CapsaBuilder builder = builder()) {
            builder.withExpiration(NOW.plusDays(7)).withMetadata(metadata);

            assertThatThrownBy(() -> builder.build(partyKeys()))
                    .hasMessage("Related package reference \"capsa_aaaaaaaaaaaaaa...\" (29 chars) exceeds server "
                            + "limit of 28 chars.")
                    .satisfies(e -> TestHelpers.assertRefusedWith(e, "VALIDATION_ERROR", "RELATED_PACKAGE_TOO_LONG"));
        }
    }
}
