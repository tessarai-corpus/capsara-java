package com.capsara.sdk.pq1;

import static com.capsara.sdk.pq1.Pq1VectorSupport.obj;
import static com.capsara.sdk.pq1.Pq1VectorSupport.str;
import static org.assertj.core.api.Assertions.assertThat;

import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.helpers.ParityVectors;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.models.DecryptedCapsa;
import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The message a capsa refusal carries, for decrypt-capsa vectors of {@code negative.json}: through the decrypt
 * path with the vector's own inputs and through verifyCapsa with the vector's capsa as text.
 */
class Pq1CapsaMessagesTest {

    private static Map<String, Object> negative(String id) {
        for (Object item : Pq1VectorSupport.vectors("negative.json", "negative")) {
            if (id.equals(obj(item).get("id"))) {
                return obj(item);
            }
        }
        throw new AssertionError("no negative vector " + id);
    }

    @Test
    void refusalsCarryTheMessageOfTheRowThroughGetCapsaAndThroughVerifyCapsa() throws Exception {
        JsonNode rows = ParityVectors.load().get("capsaMessages").get("rows");
        assertThat(rows.size()).isEqualTo(3);
        List<String> failures = new ArrayList<>();
        for (JsonNode row : rows) {
            Map<String, Object> vector = negative(row.get("vector").asText());
            Map<String, Object> input = obj(vector.get("input"));
            String requestedId = str(input, "requestedId");
            String text = input.get("capsaText") instanceof String ? (String) input.get("capsaText")
                    : Pq1VectorSupport.toJson(input.get("capsa"));
            String want = row.get("message").asText();
            String code = str(vector, "expectedCode");

            check(row, "getCapsa", () -> {
                // Text is parsed as a response body is, so a refusal of the text is the call's refusal
                Object tree = input.get("capsaText") instanceof String
                        ? CapsaDecryptor.parseCapsaText(text, requestedId)
                        : input.get("capsa");
                try (DecryptedCapsa opened = CapsaDecryptor.decrypt(tree, str(input, "privateKeyBundle"), null,
                        requestedId, str(input, "partyId"), false)) {
                    return opened;
                }
            }, code, want, failures);
            check(row, "verifyCapsa", () -> CapsaraClient.verifyCapsa(text, requestedId), code, want, failures);
        }
        assertThat(failures).as(String.join("\n", failures)).isEmpty();
    }

    private static void check(JsonNode row, String path, java.util.concurrent.Callable<Object> call, String code,
            String message, List<String> failures) {
        try {
            call.call();
            failures.add(row.get("vector").asText() + " through " + path + ": accepted");
        } catch (CapsaraException e) {
            if (!code.equals(e.getCode()) || !message.equals(e.getMessage())) {
                failures.add(row.get("vector").asText() + " through " + path + ": " + e.getCode() + ", "
                        + e.getMessage());
            }
        } catch (Exception e) {
            failures.add(row.get("vector").asText() + " through " + path + ": " + e);
        }
    }
}
