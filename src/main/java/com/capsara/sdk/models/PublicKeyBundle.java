package com.capsara.sdk.models;

import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.internal.access.SdkAccess;
import com.capsara.sdk.internal.crypto.KeyBundles;
import com.capsara.sdk.internal.crypto.SuiteException;
import com.capsara.sdk.internal.utils.Arguments;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A party's public key bundle: four public keys of the CAPSARA-PQ1 suite, each as unpadded base64url of its
 * raw bytes. Generate one with {@link com.capsara.sdk.CapsaraClient#generateKeyBundle()}; never assemble one
 * from existing keys.
 *
 * <p>A bundle received from the server is kept exactly as it was sent, so that one with a missing, extra or
 * wrongly typed member is refused where it is used instead of being silently repaired.
 */
public final class PublicKeyBundle {

    /** The suite every bundle of this SDK version belongs to. */
    public static final String SUITE = "CAPSARA-PQ1";

    private final Map<String, Object> members;

    /**
     * Creates a bundle from its four keys.
     *
     * @param mlKem1024PublicKey ML-KEM-1024 public key, 2091 characters
     * @param ecdhP384PublicKey  P-384 key agreement public key, 130 characters
     * @param mlDsa87PublicKey   ML-DSA-87 public key, 3456 characters
     * @param ecdsaP384PublicKey P-384 signature public key, 130 characters
     */
    public PublicKeyBundle(String mlKem1024PublicKey, String ecdhP384PublicKey, String mlDsa87PublicKey,
            String ecdsaP384PublicKey) {
        Arguments.require("mlKem1024PublicKey", mlKem1024PublicKey, "ecdhP384PublicKey", ecdhP384PublicKey,
                "mlDsa87PublicKey", mlDsa87PublicKey, "ecdsaP384PublicKey", ecdsaP384PublicKey);
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("suite", SUITE);
        values.put("mlKem1024PublicKey", mlKem1024PublicKey);
        values.put("ecdhP384PublicKey", ecdhP384PublicKey);
        values.put("mlDsa87PublicKey", mlDsa87PublicKey);
        values.put("ecdsaP384PublicKey", ecdsaP384PublicKey);
        this.members = Collections.unmodifiableMap(values);
    }

    private PublicKeyBundle(Map<String, Object> members) {
        this.members = members;
    }

    /**
     * Reads a bundle from JSON as it stands, whatever its shape.
     *
     * @param json the JSON value given for a bundle
     * @return the bundle; a value that is not a JSON object gives a bundle that fails validation
     */
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    public static PublicKeyBundle fromJson(JsonNode json) {
        Arguments.require("json", json);
        JsonNode node = json;
        if (!node.isObject()) {
            return new PublicKeyBundle((Map<String, Object>) null);
        }
        Map<String, Object> values = new LinkedHashMap<>();
        Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            JsonNode value = field.getValue();
            // A member that is not a string is kept as it is, so validation sees its real type
            values.put(field.getKey(), value.isTextual() ? value.asText() : value);
        }
        return new PublicKeyBundle(Collections.unmodifiableMap(values));
    }

    /**
     * The bundle's JSON members, as they are written on the wire.
     *
     * @return member names to values, or null when the bundle was read from a JSON value that is not an object
     */
    @JsonValue
    public Map<String, Object> toMap() {
        return members;
    }

    /**
     * Validates the bundle and returns its fingerprint: 64 lowercase hex characters computed from the
     * bundle, never taken from a record.
     *
     * @return the fingerprint
     * @throws CapsaraException INVALID_PUBLIC_KEY when the bundle is not a valid public key bundle
     */
    public String fingerprint() {
        try {
            return KeyBundles.fingerprintOf(KeyBundles.validatePublicBundle(members));
        } catch (SuiteException e) {
            throw SdkAccess.errors().fromSuite(e, null);
        }
    }

    private String text(String name) {
        Object value = members == null ? null : members.get(name);
        return value instanceof String ? (String) value : null;
    }

    /** The suite identifier, {@code CAPSARA-PQ1}. */
    public String getSuite() {
        return text("suite");
    }

    /** ML-KEM-1024 public key. */
    public String getMlKem1024PublicKey() {
        return text("mlKem1024PublicKey");
    }

    /** P-384 key agreement public key. */
    public String getEcdhP384PublicKey() {
        return text("ecdhP384PublicKey");
    }

    /** ML-DSA-87 public key. */
    public String getMlDsa87PublicKey() {
        return text("mlDsa87PublicKey");
    }

    /** P-384 signature public key. */
    public String getEcdsaP384PublicKey() {
        return text("ecdsaP384PublicKey");
    }
}
