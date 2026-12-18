package com.capsara.sdk.models;

import com.capsara.sdk.internal.utils.Arguments;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/** Only {@link AuditActions#LOG} and {@link AuditActions#PROCESSED} are allowed via API. */
public final class CreateAuditEntryRequest {

    @JsonProperty("action")
    private String action = AuditActions.LOG;

    @JsonProperty("details")
    private Map<String, Object> details;

    @JsonIgnore
    private OnBehalfOf onBehalfOf;

    public CreateAuditEntryRequest() {
    }

    /** Creates an entry; a null action is refused as a missing argument. */
    public CreateAuditEntryRequest(String action, Map<String, Object> details) {
        Arguments.require("action", action);
        this.action = action;
        this.details = details;
    }

    public String getAction() {
        return action;
    }

    public void setAction(String action) {
        this.action = action;
    }

    public Map<String, Object> getDetails() {
        return details;
    }

    /** Required for LOG action. */
    public void setDetails(Map<String, Object> details) {
        this.details = details;
    }

    /**
     * For a delegate: whom this entry is for, one or more of the recipients it acts for on the capsa, or all
     * of them. Left out, the server records the entry for the delegate's only recipient. Sent as onBehalfOf
     * (a list) or onBehalfOfAll.
     */
    public OnBehalfOf getOnBehalfOf() {
        return onBehalfOf;
    }

    public void setOnBehalfOf(OnBehalfOf onBehalfOf) {
        this.onBehalfOf = onBehalfOf;
    }
}
