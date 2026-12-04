package com.capsara.sdk.models;

import com.capsara.sdk.internal.json.JsonMapper;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** A public key bundle keeps the JSON it was given, so a bad one is refused where it is used. */
class PublicKeyBundleTest {

    private static final String FULL = "{\"suite\":\"CAPSARA-PQ1\",\"mlKem1024PublicKey\":\"a\","
            + "\"ecdhP384PublicKey\":\"b\",\"mlDsa87PublicKey\":\"c\",\"ecdsaP384PublicKey\":\"d\"}";

    private static PublicKeyBundle read(String json) throws Exception {
        return JsonMapper.getInstance().readValue(json, PublicKeyBundle.class);
    }

    @Test
    void constructor_setsTheSuiteAndTheFourKeys() {
        PublicKeyBundle bundle = new PublicKeyBundle("a", "b", "c", "d");

        assertThat(bundle.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(bundle.getMlKem1024PublicKey()).isEqualTo("a");
        assertThat(bundle.getEcdhP384PublicKey()).isEqualTo("b");
        assertThat(bundle.getMlDsa87PublicKey()).isEqualTo("c");
        assertThat(bundle.getEcdsaP384PublicKey()).isEqualTo("d");
        assertThat(bundle.toMap().keySet()).containsExactly("suite", "mlKem1024PublicKey", "ecdhP384PublicKey",
                "mlDsa87PublicKey", "ecdsaP384PublicKey");
    }

    @Test
    void json_roundTripsTheFiveMembersInOrder() throws Exception {
        PublicKeyBundle bundle = read(FULL);

        assertThat(bundle.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(bundle.getMlKem1024PublicKey()).isEqualTo("a");
        assertThat(JsonMapper.getInstance().writeValueAsString(bundle)).isEqualTo(FULL);
    }

    @Test
    void json_keepsExtraMembersAsTheyWereSent() throws Exception {
        PublicKeyBundle bundle = read(FULL.replace("}", ",\"extra\":{\"nested\":[1,2]}}"));

        assertThat(bundle.toMap()).containsKey("extra");
        assertThat(JsonMapper.getInstance().writeValueAsString(bundle))
                .isEqualTo(FULL.replace("}", ",\"extra\":{\"nested\":[1,2]}}"));
    }

    @Test
    void json_keepsAMemberThatIsNotAStringAsItsRealType() throws Exception {
        PublicKeyBundle bundle = read(FULL.replace("\"suite\":\"CAPSARA-PQ1\"", "\"suite\":5"));

        assertThat(bundle.getSuite()).isNull();
        assertThat(bundle.toMap().get("suite")).isInstanceOf(JsonNode.class);
        assertThat(JsonMapper.getInstance().writeValueAsString(bundle)).startsWith("{\"suite\":5,");
    }

    @Test
    void json_aValueThatIsNotAnObject_givesABundleWithoutMembers() throws Exception {
        for (String json : new String[]{"\"text\"", "5", "[]", "[1,2]", "true"}) {
            PublicKeyBundle bundle = read(json);

            assertThat(bundle.toMap()).as(json).isNull();
            assertThat(bundle.getSuite()).as(json).isNull();
            assertThat(bundle.getMlKem1024PublicKey()).as(json).isNull();
            assertThat(bundle.getEcdsaP384PublicKey()).as(json).isNull();
        }
    }

    @Test
    void json_aMissingMemberReadsAsNull() throws Exception {
        PublicKeyBundle bundle = read("{\"suite\":\"CAPSARA-PQ1\"}");

        assertThat(bundle.getSuite()).isEqualTo("CAPSARA-PQ1");
        assertThat(bundle.getMlDsa87PublicKey()).isNull();
        assertThat(bundle.toMap()).hasSize(1);
    }

    @Test
    void members_cannotBeChangedThroughTheMap() throws Exception {
        PublicKeyBundle bundle = new PublicKeyBundle("a", "b", "c", "d");

        assertThatThrownBy(() -> bundle.toMap().put("suite", "x"))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> read(FULL).toMap().put("suite", "x"))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
