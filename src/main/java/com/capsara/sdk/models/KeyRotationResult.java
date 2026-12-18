package com.capsara.sdk.models;

/** Result of a key rotation operation, containing the new key bundle and server-registered info. */
public final class KeyRotationResult {

    private GeneratedKeyBundle keyBundle;
    private PublicKeyInfo serverInfo;

    public GeneratedKeyBundle getKeyBundle() {
        return keyBundle;
    }

    public void setKeyBundle(GeneratedKeyBundle keyBundle) {
        this.keyBundle = keyBundle;
    }

    public PublicKeyInfo getServerInfo() {
        return serverInfo;
    }

    public void setServerInfo(PublicKeyInfo serverInfo) {
        this.serverInfo = serverInfo;
    }
}
