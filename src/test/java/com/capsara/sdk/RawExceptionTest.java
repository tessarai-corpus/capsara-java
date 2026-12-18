package com.capsara.sdk;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.cache.CapsaCache;
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.FileInput;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** Failures inside the runtime or a library reach the customer as the SDK's own errors, never raw. */
class RawExceptionTest {

    @Test
    void aBaseUrlWithAHostJavaCannotReach_isRefusedAtConstruction() {
        Throwable thrown = catchThrowable(() -> new CapsaraClient("http://capsara_api:3000").close());

        assertThat(thrown).isInstanceOf(CapsaraException.class);
        assertThat(((CapsaraException) thrown).getCode()).isEqualTo("VALIDATION_ERROR");
    }

    @Test
    void aPathTheRuntimeCannotRead_givesItsFileNameAndIsNotRefusedAtTheCall() {
        assertThat(FileInput.fromPath("dir/a\u0000b.txt").getFilename()).isEqualTo("a\u0000b.txt");
    }

    @Test
    void aRootPath_hasAnEmptyFileName() {
        assertThat(FileInput.fromPath("/").getFilename()).isEmpty();
    }

    @Test
    void aCacheLifetimeOfForever_neverEnds() {
        CapsaCache cache = new CapsaCache(Duration.ofSeconds(Long.MAX_VALUE), 10);
        cache.set("capsa_AAAAAAAAAAAAAAAAAAAAAA", new byte[32], new com.capsara.sdk.internal.cache.CachedFileMetadata[0]);

        assertThat(cache.getMasterKey("capsa_AAAAAAAAAAAAAAAAAAAAAA")).isNotNull();
    }

    @Test
    void aTimeoutConfigChangedAfterTheClientWasBuilt_doesNotReachIt() {
        HttpTimeoutConfig timeout = new HttpTimeoutConfig();
        RetryConfig retry = new RetryConfig();
        retry.setMaxRetries(0);
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("access-1");
        options.setTimeout(timeout);
        options.setRetry(retry);
        try (CapsaraClient client = new CapsaraClient("http://127.0.0.1:1", options)) {
            timeout.setApiTimeout(null);
            retry.setBaseDelay(null);

            Throwable thrown = catchThrowable(() -> client.listCapsasAsync(new CapsaListFilters()).join());

            assertThat(thrown).isInstanceOf(java.util.concurrent.CompletionException.class);
            assertThat(((CapsaraException) thrown.getCause()).getCode()).isEqualTo("NETWORK_ERROR");
        }
    }
}
