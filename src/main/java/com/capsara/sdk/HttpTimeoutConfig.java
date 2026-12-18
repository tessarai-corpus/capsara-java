package com.capsara.sdk;

import com.capsara.sdk.internal.utils.Arguments;

import java.time.Duration;

/** HTTP timeout configuration. */
public final class HttpTimeoutConfig {

    private Duration connectTimeout = Duration.ofSeconds(30);
    private Duration apiTimeout = Duration.ofMinutes(12);
    private Duration downloadTimeout = Duration.ofSeconds(60);
    private Duration uploadTimeout = Duration.ofMinutes(15);

    public HttpTimeoutConfig() {
    }

    /** Creates a timeout config with connect and API timeouts; a null one is refused as a missing argument. */
    public HttpTimeoutConfig(Duration connectTimeout, Duration apiTimeout) {
        Arguments.require("connectTimeout", connectTimeout, "apiTimeout", apiTimeout);
        this.connectTimeout = connectTimeout;
        this.apiTimeout = apiTimeout;
    }

    /** Creates a timeout config with connect, API and download timeouts. */
    public HttpTimeoutConfig(Duration connectTimeout, Duration apiTimeout,
            Duration downloadTimeout) {
        Arguments.require("connectTimeout", connectTimeout, "apiTimeout", apiTimeout,
                "downloadTimeout", downloadTimeout);
        this.connectTimeout = connectTimeout;
        this.apiTimeout = apiTimeout;
        this.downloadTimeout = downloadTimeout;
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = connectTimeout;
    }

    public Duration getApiTimeout() {
        return apiTimeout;
    }

    public void setApiTimeout(Duration apiTimeout) {
        this.apiTimeout = apiTimeout;
    }

    public Duration getDownloadTimeout() {
        return downloadTimeout;
    }

    public void setDownloadTimeout(Duration downloadTimeout) {
        this.downloadTimeout = downloadTimeout;
    }

    /** Idle timeout of a capsa upload: the longest wait without sending data or receiving the response. */
    public Duration getUploadTimeout() {
        return uploadTimeout;
    }

    public void setUploadTimeout(Duration uploadTimeout) {
        this.uploadTimeout = uploadTimeout;
    }

    public static HttpTimeoutConfig defaults() {
        return new HttpTimeoutConfig();
    }

    /** A copy, so that changing this config after a client was built does not reach the client. */
    HttpTimeoutConfig copy() {
        HttpTimeoutConfig copy = new HttpTimeoutConfig();
        copy.connectTimeout = connectTimeout;
        copy.apiTimeout = apiTimeout;
        copy.downloadTimeout = downloadTimeout;
        copy.uploadTimeout = uploadTimeout;
        return copy;
    }
}
