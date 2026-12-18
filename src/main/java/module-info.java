/**
 * The Capsara SDK. Applications use the client, the builder, the models and the exceptions; the
 * {@code com.capsara.sdk.internal} packages are the SDK's own and are not exported.
 */
module com.capsara.sdk {
    requires java.net.http;
    requires com.fasterxml.jackson.databind;
    requires com.fasterxml.jackson.datatype.jsr310;
    requires org.bouncycastle.provider;

    exports com.capsara.sdk;
    exports com.capsara.sdk.builder;
    exports com.capsara.sdk.exceptions;
    exports com.capsara.sdk.models;

    // JSON binding reads and writes these classes by reflection
    opens com.capsara.sdk.models to com.fasterxml.jackson.databind;
    opens com.capsara.sdk.builder to com.fasterxml.jackson.databind;
    opens com.capsara.sdk.internal.services to com.fasterxml.jackson.databind;
    opens com.capsara.sdk.internal.json to com.fasterxml.jackson.databind;
}
