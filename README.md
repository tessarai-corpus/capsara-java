# Capsara SDK - Java

The Capsara SDK for Java sends and receives capsas: zero-knowledge encrypted envelopes for exchanging files and data between parties. All encryption happens in the SDK, so Capsara never sees your content or your keys.

## Install

Requires Java 11 or later.

Maven:

```xml
<dependency>
  <groupId>com.capsara</groupId>
  <artifactId>capsara-sdk</artifactId>
  <version>3.2.0</version>
</dependency>
```

Gradle:

```groovy
implementation 'com.capsara:capsara-sdk:3.2.0'
```

Run the JVM with `-Djdk.httpclient.keepalive.timeout=60`. The JDK's HTTP client reuses an idle connection for 1200 seconds by default on JDK 17, and only this JVM-wide property changes that. The Capsara API closes idle connections after 72 seconds, so a request sent on one fails as a dropped connection.

## Example

Log in, send a capsa with one file to one recipient, then open a capsa and download its file. `privateKeyBundle` is your private key bundle, loaded from your own secure storage.

```java
import com.capsara.sdk.CapsaraClient;
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.models.AuthCredentials;
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.EncryptedFile;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.SendResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;

CapsaraClient client = new CapsaraClient("https://capsara-env-api-url.com");
client.loginAsync(new AuthCredentials("party_...", "...")).join();
client.setPrivateKey(privateKeyBundle);

// Send
CapsaBuilder builder = client.createCapsaBuilderAsync().join();
builder.addRecipient("party_recipient1")
    .addFile(FileInput.fromPath("./documents/policy.pdf"))
    .withSubject("Policy documents")
    .withExpiration(OffsetDateTime.now(ZoneOffset.UTC).plusDays(90));

SendResult result = client.sendCapsasAsync(new CapsaBuilder[]{builder}).join();
System.out.printf("Sent %d capsa(s)%n", result.getSuccessful());

// Receive
try (DecryptedCapsa capsa = client.getCapsaAsync("capsa_abc-123").join()) {
    EncryptedFile file = capsa.getFiles()[0];
    DecryptedFileResult download = client.downloadFileAsync(capsa.getId(), file.getFileId()).join();
    Files.write(Path.of(download.getSafeFilename()), download.getData());
}
```

## Documentation

The SDK docs are in the portal at [www.capsara.com/portal/developers](https://www.capsara.com/portal/developers).

## Support

Email support@tessarai.com.

## License

Capsara SDK License. See [LICENSE](./LICENSE) for details.

Copyright (c) 2024-2026 Tessarai, LLC and Laird Rixford. All rights reserved.
