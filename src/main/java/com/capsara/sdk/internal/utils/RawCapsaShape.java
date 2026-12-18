package com.capsara.sdk.internal.utils;

import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.internal.decryptor.CapsaDecryptor;
import com.capsara.sdk.internal.json.StrictJson;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The shape of a capsa as the server returns it, checked before a raw capsa is handed out: every member
 * the server always writes is present with its type, and a member it may leave out is either absent or
 * has its type. The table is the same text in every SDK, read in order, so that a response with several
 * faults names the same member everywhere.
 */
public final class RawCapsaShape {

    /**
     * One member per entry: its path (an asterisk stands for every element of an array), its type and
     * whether the server always writes it. Types: S string, N number, I a size (an integer from 0 to
     * 2^53 - 1), P a file size (an integer from 1 to 2^53 - 1), B boolean, O object, A array, L array of
     * strings. A member under one that is absent is not looked at.
     */
    private static final String[] SHAPE = {
            "id S required",
            "createdAt S required",
            "updatedAt S required",
            "creator S required",
            "keyCommitment S required",
            "status S optional",
            "totalSize I required",
            "signatures A required",
            "signatures.* O required",
            "signatures.*.algorithm S required",
            "signatures.*.signature S required",
            "creatorSigningKeys O optional",
            "creatorSigningKeys.mlDsa87PublicKey S required",
            "creatorSigningKeys.ecdsaP384PublicKey S required",
            "creatorSigningKeys.encryptionKeysHash S required",
            "keychain O required",
            "keychain.keys A required",
            "keychain.keys.* O required",
            "keychain.keys.*.party S required",
            "keychain.keys.*.fingerprint S required",
            "keychain.keys.*.encryptedKey S required",
            "keychain.keys.*.kemCiphertext S required",
            "keychain.keys.*.iv S required",
            "keychain.keys.*.salt S required",
            "keychain.keys.*.permissions L required",
            "keychain.keys.*.actingFor L optional",
            "keychain.keys.*.revoked B optional",
            "keychain.digests L optional",
            "files A required",
            "files.* O required",
            "files.*.fileId S required",
            "files.*.encryptedFilename S required",
            "files.*.filenameIV S required",
            "files.*.filenameAuthTag S required",
            "files.*.iv S required",
            "files.*.authTag S required",
            "files.*.mimetype S required",
            "files.*.hash S required",
            "files.*.hashAlgorithm S required",
            "files.*.size P required",
            "files.*.expiresAt S optional",
            "files.*.compressed B optional",
            "files.*.compressionAlgorithm S optional",
            "files.*.originalSize P optional",
            "files.*.transform S optional",
            "encryptedStructured S optional",
            "structuredIV S optional",
            "structuredAuthTag S optional",
            "encryptedSubject S optional",
            "subjectIV S optional",
            "subjectAuthTag S optional",
            "encryptedBody S optional",
            "bodyIV S optional",
            "bodyAuthTag S optional",
            "accessControl O required",
            "accessControl.expiresAt S optional",
            "metadata O optional",
            "metadata.label S optional",
            "metadata.tags L optional",
            "metadata.notes S optional",
            "metadata.relatedPackages L optional"
    };

    /** The body of a capsa list as the server returns it, in the same form. */
    private static final String[] LIST_SHAPE = {
            "capsas A required",
            "capsas.* O required",
            "capsas.*.id S required",
            "capsas.*.createdAt S required",
            "capsas.*.creator S required",
            "capsas.*.status S optional",
            "capsas.*.expiresAt S optional"
    };

    private static final double MAX_SIZE = 9_007_199_254_740_991d;

    private RawCapsaShape() {
    }

    /**
     * Message of the INVALID_RESPONSE for a capsa the server returned in another shape; the same text in
     * every SDK.
     *
     * @param capsaId the capsa that was requested
     * @return the message
     */
    public static String malformedCapsaMessage(String capsaId) {
        return "The server returned an unexpected response body for capsa " + capsaId + ".";
    }

    /**
     * Refuse a capsa response that is not in the shape the server writes.
     *
     * @param capsa   the parsed response
     * @param capsaId the capsa that was requested
     * @throws CapsaraCapsaException INVALID_RESPONSE with details.reason MALFORMED_CAPSA and details.member,
     *                               the first member at fault; for a capsa of another version or suite,
     *                               the code getCapsa gives it
     */
    public static void check(Object capsa, String capsaId) {
        // A capsa of another version or suite is refused exactly as getCapsa refuses it, before its shape
        // is looked at
        CapsaDecryptor.checkFormat(capsa, capsaId);
        checkMembers(capsa, capsaId);
    }

    /**
     * Refuse a capsa response whose members are not the ones the server writes, with their types.
     *
     * @param capsa   the parsed response
     * @param capsaId the capsa that was requested
     * @throws CapsaraCapsaException INVALID_RESPONSE with details.reason MALFORMED_CAPSA and details.member,
     *                               the first member at fault
     */
    public static void checkMembers(Object capsa, String capsaId) {
        for (String line : SHAPE) {
            String[] rule = line.split(" ");
            String member = fault(capsa, rule[0].split("\\."), rule[1], "required".equals(rule[2]), 0,
                    new ArrayList<>());
            if (member != null) {
                Map<String, Object> details = new HashMap<>();
                details.put("capsaId", capsaId);
                details.put("reason", "MALFORMED_CAPSA");
                details.put("member", member);
                throw new CapsaraCapsaException(malformedCapsaMessage(capsaId), "INVALID_RESPONSE", 0, details,
                        null);
            }
        }
    }

    /**
     * The first member of a capsa list body that is not what the server writes. An entry's ID is never
     * empty.
     *
     * @param body the parsed list response
     * @return the member's path, or null when the capsas and every entry are what the server writes
     */
    public static String listFault(Object body) {
        for (String line : LIST_SHAPE) {
            String[] rule = line.split(" ");
            String member = fault(body, rule[0].split("\\."), rule[1], "required".equals(rule[2]), 0,
                    new ArrayList<>());
            if (member != null) {
                return member;
            }
        }
        List<?> entries = (List<?>) ((Map<?, ?>) body).get("capsas");
        for (int index = 0; index < entries.size(); index++) {
            if ("".equals(((Map<?, ?>) entries.get(index)).get("id"))) {
                return "capsas." + index + ".id";
            }
        }
        return null;
    }

    /**
     * The first member of a body that breaks a rule of a table, read in order.
     *
     * @param body  the parsed body
     * @param table the table, one rule a line
     * @return the member's path, or null when every rule holds
     */
    public static String shapeFault(Object body, String[] table) {
        for (String line : table) {
            String[] rule = line.split(" ");
            String member = fault(body, rule[0].split("\\."), rule[1], "required".equals(rule[2]), 0,
                    new ArrayList<>());
            if (member != null) {
                return member;
            }
        }
        return null;
    }

    private static boolean hasType(Object value, String type) {
        switch (type) {
            case "S":
                return value instanceof String;
            case "N":
                return value instanceof Number || value instanceof StrictJson.Num;
            case "I":
                return isSize(value, 0);
            case "P":
                return isSize(value, 1);
            case "B":
                return value instanceof Boolean;
            case "O":
                return value instanceof Map;
            case "A":
                return value instanceof List;
            default:
                if (!(value instanceof List)) {
                    return false;
                }
                for (Object item : (List<?>) value) {
                    if (!(item instanceof String)) {
                        return false;
                    }
                }
                return true;
        }
    }

    /** Whether a value is a number that is an integer from the smallest allowed to 2^53 - 1, however written. */
    private static boolean isSize(Object value, int smallest) {
        if (!(value instanceof Number || value instanceof StrictJson.Num)) {
            return false;
        }
        // The value the number has as a double decides, as in every SDK
        double number = value instanceof StrictJson.Num
                ? ((StrictJson.Num) value).value()
                : ((Number) value).doubleValue();
        return number >= smallest && number <= MAX_SIZE && number == Math.rint(number);
    }

    /** The path of the first member that breaks a rule under a holder, or null. */
    private static String fault(Object holder, String[] path, String type, boolean required, int depth,
            List<String> at) {
        String step = path[depth];
        boolean last = depth == path.length - 1;
        if ("*".equals(step)) {
            if (!(holder instanceof List)) {
                return null;
            }
            List<?> items = (List<?>) holder;
            for (int index = 0; index < items.size(); index++) {
                List<String> here = new ArrayList<>(at);
                here.add(String.valueOf(index));
                String found;
                if (last) {
                    found = hasType(items.get(index), type) ? null : String.join(".", here);
                } else {
                    found = fault(items.get(index), path, type, required, depth + 1, here);
                }
                if (found != null) {
                    return found;
                }
            }
            return null;
        }
        // A member under an absent one, or under one of another type, is the business of that member's own rule
        if (!(holder instanceof Map)) {
            return null;
        }
        List<String> here = new ArrayList<>(at);
        here.add(step);
        Object value = ((Map<?, ?>) holder).get(step);
        // A JSON null counts as a member that is not there
        if (value == StrictJson.NULL) {
            value = null;
        }
        if (!last) {
            return value instanceof Map || value instanceof List
                    ? fault(value, path, type, required, depth + 1, here)
                    : null;
        }
        if (value == null) {
            return required ? String.join(".", here) : null;
        }
        return hasType(value, type) ? null : String.join(".", here);
    }
}
