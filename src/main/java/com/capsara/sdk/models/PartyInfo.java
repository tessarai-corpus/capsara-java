package com.capsara.sdk.models;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Authenticated party profile: identity and kind. The login response carries no key. */
public final class PartyInfo {

    @JsonProperty("id")
    private String id = "";

    @JsonProperty("email")
    private String email = "";

    @JsonProperty("name")
    private String name = "";

    @JsonProperty("kind")
    private String kind = "";

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getKind() {
        return kind;
    }

    public void setKind(String kind) {
        this.kind = kind;
    }
}
