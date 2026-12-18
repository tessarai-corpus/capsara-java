package com.capsara.sdk.internal.access;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** The SDK's own packages have the result setters, however the call is made. */
class SdkAccessTest {

    @Test
    void aCallerInsideTheSdk_hasTheResultSetters() {
        assertThat(SdkAccess.results()).isNotNull();
    }

    @Test
    void aCallerInsideTheSdk_hasThemFromALambdaAndFromAnotherThread() throws Exception {
        Supplier<Object> fromLambda = () -> SdkAccess.results();

        assertThat(fromLambda.get()).isNotNull();
        assertThat(CompletableFuture.supplyAsync(() -> SdkAccess.results()).get()).isNotNull();
    }

    @Test
    void theOtherAccessors_areGiven() {
        assertThat(SdkAccess.builders()).isNotNull();
        assertThat(SdkAccess.errors()).isNotNull();
    }

    @Test
    void aSecondRegistration_isRefusedAndLeavesTheFirstInPlace() {
        SdkAccess.Results results = SdkAccess.results();
        SdkAccess.Builders builders = SdkAccess.builders();
        SdkAccess.Errors errors = SdkAccess.errors();

        Throwable[] thrown = {
            catchThrowable(() -> SdkAccess.register(results)),
            catchThrowable(() -> SdkAccess.register(builders)),
            catchThrowable(() -> SdkAccess.register(errors)),
            catchThrowable(() -> SdkAccess.register((SdkAccess.Results) null)),
        };

        for (Throwable one : thrown) {
            assertThat(one).isExactlyInstanceOf(IllegalStateException.class)
                    .hasMessage("This part of the Capsara SDK is already registered.");
        }
        assertThat(SdkAccess.results()).isSameAs(results);
        assertThat(SdkAccess.builders()).isSameAs(builders);
        assertThat(SdkAccess.errors()).isSameAs(errors);
    }
}
