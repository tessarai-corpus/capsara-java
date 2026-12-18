package com.capsara.sdk.pq1;

import static org.assertj.core.api.Assertions.assertThat;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.CapsaraClientOptions;
import com.capsara.sdk.RetryConfig;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.helpers.StubServer;
import com.capsara.sdk.models.CapsaListResponse;
import com.capsara.sdk.models.CapsaSummary;
import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionException;

/**
 * What {@code listCapsas} makes of the entries of a list response, from the shared vectors: an entry
 * the server always writes must be present with its type, and a refusal names the first member at fault.
 */
class Pq1ListEntriesTest {

    private static JsonNode section() throws IOException {
        return ParityVectors.load().get("listEntries");
    }

    /** What the real client's listCapsas gives when the server answers with this body. */
    private static CapsaListResponse list(JsonNode body) throws IOException {
        CapsaraClientOptions options = new CapsaraClientOptions();
        options.setAccessToken("token");
        options.setRetry(new RetryConfig(0, Duration.ofMillis(1), Duration.ofMillis(1)));
        try (StubServer server = new StubServer(); CapsaraClient client = new CapsaraClient(server.baseUrl(), options)) {
            server.set("/api/capsas", StubServer.json(200, body.toString()));
            return client.listCapsasAsync(null).join();
        }
    }

    @Test
    void refusesEveryMalformedListNamingTheMember() throws Exception {
        JsonNode section = section();
        assertThat(section.get("rejected").size()).isEqualTo(24);
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : section.get("rejected")) {
            String vid = vector.get("id").asText();
            try {
                list(vector.get("body"));
                failures.add(vid + ": the call returned");
            } catch (CompletionException e) {
                CapsaraException error = (CapsaraException) e.getCause();
                Map<String, Object> details = new LinkedHashMap<>();
                details.put("reason", section.get("reason").asText());
                details.put("member", vector.get("member").asText());
                if (!section.get("code").asText().equals(error.getCode())
                        || !section.get("message").asText().equals(error.getMessage())
                        || !details.equals(error.getDetails())) {
                    failures.add(vid + ": " + error.getCode() + ", " + error.getMessage() + ", "
                            + error.getDetails());
                }
            }
        }
        assertThat(failures).as(failures.size() + " of 24 rejected lists failed:\n" + String.join("\n", failures))
                .isEmpty();
    }

    @Test
    void returnsTheEntriesOfEveryAcceptedListWithAnAbsentMemberAsNull() throws Exception {
        JsonNode section = section();
        assertThat(section.get("accepted").size()).isEqualTo(8);
        List<String> failures = new ArrayList<>();
        for (JsonNode vector : section.get("accepted")) {
            String vid = vector.get("id").asText();
            CapsaSummary[] got = list(vector.get("body")).getCapsas();
            JsonNode expected = vector.get("expected");
            if (got.length != expected.size()) {
                failures.add(vid + ": " + got.length + " entries, expected " + expected.size());
                continue;
            }
            for (int i = 0; i < got.length; i++) {
                JsonNode want = expected.get(i);
                String status = got[i].getStatus() == null ? null : got[i].getStatus().getValue();
                if (!same(want.get("id"), got[i].getId()) || !same(want.get("createdAt"), got[i].getCreatedAt())
                        || !same(want.get("creator"), got[i].getCreator()) || !same(want.get("status"), status)
                        || !same(want.get("expiresAt"), got[i].getExpiresAt())) {
                    failures.add(vid + ": entry " + i + " is " + got[i].getId() + ", " + status + ", "
                            + got[i].getExpiresAt());
                }
            }
        }
        assertThat(failures).as(failures.size() + " of 8 accepted lists failed:\n" + String.join("\n", failures))
                .isEmpty();
    }

    /** Whether a member of the vector, where null means it reads as absent, is what the SDK gives. */
    private static boolean same(JsonNode want, String got) {
        return want == null || want.isNull() ? got == null : want.asText().equals(got);
    }
}
