package com.capsara.sdk.internal.json;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerationException;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.util.JsonGeneratorDelegate;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.type.LogicalType;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.io.IOException;

/**
 * Centralized Jackson ObjectMapper configuration.
 * Mirrors .NET SDK's JsonSerializerOptions with:
 * - Ignore unknown properties on deserialization
 * - Refuse a text with anything after its one JSON value
 * - Skip null values on serialization
 * - Refuse NaN and infinity, which JSON has no form for, rather than write them as text or null
 */
public final class JsonMapper {

    private static final ObjectMapper INSTANCE = createMapper();
    private static final ObjectMapper CAPSA_MODELS = createCapsaModelMapper();

    private JsonMapper() {
        // Utility class
    }

    /**
     * Get the shared ObjectMapper instance.
     * Thread-safe for both serialization and deserialization.
     */
    public static ObjectMapper getInstance() {
        return INSTANCE;
    }

    /**
     * Get the mapper that reads a capsa and a list of capsas. It never turns a value of another JSON type
     * into the type a member has: text is not read as a number or a boolean, and a number or a boolean
     * is not read as text.
     */
    public static ObjectMapper forCapsaModels() {
        return CAPSA_MODELS;
    }

    private static ObjectMapper createCapsaModelMapper() {
        ObjectMapper mapper = configure(com.fasterxml.jackson.databind.json.JsonMapper.builder(finiteFactory())
                .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
                .build());
        mapper.coercionConfigFor(LogicalType.Textual)
                .setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail);
        return mapper;
    }

    private static ObjectMapper createMapper() {
        return configure(new ObjectMapper(finiteFactory()));
    }

    /** The factory of generators that refuse a number JSON cannot hold, whatever value or tree it comes from. */
    private static JsonFactory finiteFactory() {
        return JsonFactory.builder().addDecorator((factory, generator) -> new FiniteNumbers(generator)).build();
    }

    /** A generator that refuses NaN and infinity. */
    private static final class FiniteNumbers extends JsonGeneratorDelegate {

        FiniteNumbers(JsonGenerator delegate) {
            super(delegate, false);
        }

        @Override
        public void writeNumber(double value) throws IOException {
            if (!Double.isFinite(value)) {
                throw new JsonGenerationException("JSON has no form for " + value, this);
            }
            super.writeNumber(value);
        }

        @Override
        public void writeNumber(float value) throws IOException {
            if (!Float.isFinite(value)) {
                throw new JsonGenerationException("JSON has no form for " + value, this);
            }
            super.writeNumber(value);
        }
    }

    private static ObjectMapper configure(ObjectMapper mapper) {
        // Ignore unknown fields during deserialization (like .NET's JsonIgnoreCondition)
        mapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

        // A text is one JSON value: anything after it, such as a second value, makes it unreadable
        mapper.configure(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, true);

        // Skip null values during serialization (like .NET's WhenWritingNull)
        mapper.setSerializationInclusion(JsonInclude.Include.NON_NULL);

        // Support Java 8 date/time types
        mapper.registerModule(new JavaTimeModule());
        mapper.configure(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS, false);

        return mapper;
    }
}
