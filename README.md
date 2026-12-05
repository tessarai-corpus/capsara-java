# Capsara SDK - Java

A **capsa** is a zero-knowledge encrypted envelope for securely exchanging files and data between multiple parties. Each capsa is sealed with its own encryption key and can only be opened by the parties explicitly authorized to access it. Capsara never sees your content, your keys, or your metadata.

## Features

- **AES-256-GCM** encryption with unique keys per capsa
- **CAPSARA-PQ1** cryptographic suite, combining post-quantum and classical algorithms
- **Hybrid key wrap** for multi-party access: ML-KEM-1024 together with ECDH P-384
- **Two digital signatures** on every capsa, ML-DSA-87 and ECDSA P-384; both must verify
- **Compression** with gzip before encryption
- **Encrypted subject, body, and structured data**
- **Batch sending** with automatic chunking

## Requirements

- Java 11 or later

Version 3 of the SDK reads and writes capsas of the CAPSARA-PQ1 suite only. A capsa in an earlier format fails with `UNSUPPORTED_SUITE`, and a server that no longer accepts an older SDK answers it with `SDK_UPGRADE_REQUIRED`.

## Installation

### Maven

```xml
<dependency>
  <groupId>com.capsara</groupId>
  <artifactId>capsara-sdk</artifactId>
  <version>3.1.0</version>
</dependency>
```

### Gradle

```groovy
implementation 'com.capsara:capsara-sdk:3.1.0'
```

### Dependencies

The SDK uses Bouncy Castle (`org.bouncycastle:bcprov-jdk18on:1.87`) for the CAPSARA-PQ1 algorithms, and Maven and Gradle bring it in with the SDK. The SDK does not register it as a JCA provider: it calls the library directly, so nothing else in your application changes.

## Initialize the Client

```java
import com.capsara.sdk.CapsaraClient;

CapsaraClient client = new CapsaraClient("https://capsara-env-api-url.com");
```

## Authentication

Authentication requires two steps: login with your credentials, then set your private key bundle for cryptographic operations.

### Login

```java
import com.capsara.sdk.models.AuthCredentials;

client.loginAsync(new AuthCredentials("party_YourPartyId0000000000", "...")).join();
```

### Set Private Key

After logging in, set your private key bundle for signing and decryption. A party's key is a **key bundle**: a public key bundle that you register with Capsara, and a private key bundle that never leaves your environment. Generate one with `CapsaraClient.generateKeyBundle()`, store the private key bundle, then register the public key bundle with `addPublicKeyAsync()`:

```java
import com.capsara.sdk.models.GeneratedKeyBundle;

GeneratedKeyBundle keyBundle = CapsaraClient.generateKeyBundle();

// Your code to store the private key bundle in secure storage (key vault, HSM, etc.)
storePrivateKeyInSecureStorage(keyBundle.getPrivateKeyBundle());

client.addPublicKeyAsync(keyBundle.getPublicKeyBundle(), keyBundle.getPublicKeyFingerprint(), null).join();
client.setPrivateKey(keyBundle.getPrivateKeyBundle());
```

The private key bundle is plaintext JSON text, which you keep as a file or a secret. The SDK does not encrypt it or protect it with a password: storing it securely is your application's job.

On later runs, load the private key bundle from your secure storage:

```java
// Your code to load the private key bundle from secure storage (key vault, HSM, etc.)
String privateKey = loadPrivateKeyFromSecureStorage();

client.setPrivateKey(privateKey);
```

`setPrivateKey()` throws a `CapsaraException` with code `INVALID_PRIVATE_KEY` if the text is not a valid private key bundle; the key the client already holds is then unchanged.

## Sending Capsas

Use the `CapsaBuilder` to create capsas with recipients and files. Always use `sendCapsasAsync()` even for a single capsa since it handles encryption and batching efficiently.

Every client call returns a `CompletableFuture`. `join()` wraps a failure in a `CompletionException`, so catch that and read the `CapsaraException` from its cause (see [Error Handling](#error-handling)).

```java
import com.capsara.sdk.builder.CapsaBuilder;
import com.capsara.sdk.exceptions.CapsaraException;
import com.capsara.sdk.models.FileInput;
import com.capsara.sdk.models.RecipientKeyFingerprint;
import com.capsara.sdk.models.SendResult;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.CompletionException;

try {
    // Create a builder for each capsa you want to send
    CapsaBuilder builder = client.createCapsaBuilderAsync().join();

    // Add the recipient (one per capsa; their delegates are added automatically)
    builder.addRecipient("party_recipient1");

    // Add files from path or bytes
    builder.addFile(FileInput.fromPath("./documents/policy.pdf"));
    builder.addFile(FileInput.fromData(
        "Policy data here".getBytes(StandardCharsets.UTF_8),
        "policy-data.txt"
    ));

    // Add optional metadata
    builder.withSubject("Policy Documents - Q1 2025");
    builder.withBody("Please review the attached policy documents.");
    builder.withStructured(Map.of(
        "policyNumber", "POL-12345",
        "effectiveDate", "2025-01-01"
    ));

    // Set expiration
    builder.withExpiration(OffsetDateTime.now(ZoneOffset.UTC).plusDays(90));

    // Send
    SendResult result = client.sendCapsasAsync(new CapsaBuilder[]{builder}).join();
    System.out.printf("Sent %d capsa(s)%n", result.getSuccessful());

    // Each created capsa lists the parties it was encrypted to and the fingerprint of each key bundle
    for (SendResult.CreatedCapsa created : result.getCreated()) {
        for (RecipientKeyFingerprint recipient : created.getRecipientKeyFingerprints()) {
            System.out.printf("%s -> %s (%s)%n", created.getPackageId(), recipient.getParty(),
                recipient.getFingerprint());
        }
    }

    if (result.getFailed() > 0) {
        for (SendResult.SendError error : result.getErrors()) {
            System.err.printf("Capsa %d failed: %s %s%n", error.getIndex(), error.getCode(), error.getMessage());
        }
    }
} catch (CompletionException e) {
    if (!(e.getCause() instanceof CapsaraException)) {
        throw e;
    }
    CapsaraException error = (CapsaraException) e.getCause();
    // getCode() is the server's error code, e.g. ENVELOPE_NOT_FOUND or RATE_LIMIT_EXCEEDED
    System.err.println("Failed to send: " + error.getCode() + " " + error.getMessage());
}
```

A **capsa** maps one-to-one with a *matter*, which is a unique combination of sender, client, and action. You can send multiple capsas in one call:

```java
CapsaBuilder matter1 = client.createCapsaBuilderAsync().join();
matter1
    .addRecipient("party_org_b")
    .withSubject("Client 1 - New Home Policy")
    .addFile(FileInput.fromPath("./policy.pdf"));

CapsaBuilder matter2 = client.createCapsaBuilderAsync().join();
matter2
    .addRecipient("party_org_b")
    .withSubject("Client 1 - Auto Endorsement")
    .withBody("Endorsement effective 3/1. No documents required.");

client.sendCapsasAsync(new CapsaBuilder[]{matter1, matter2}).join();
```

A capsa can go to several recipients. Call `addRecipient()` again, or add several at once with `addRecipients(String...)` or `addRecipients(Iterable<String>)`; a recipient added twice counts once. Each recipient's registered delegates are added automatically, each with its own encrypted key. A delegate shared by several recipients gets one entry that acts for all of them. When you are one of several recipients you get your own plain entry and your delegates are not added; they are added only when you are the sole recipient (a send to yourself). A builder with no recipient is rejected before anything is sent.

```java
CapsaBuilder builder = client.createCapsaBuilderAsync().join();
builder.addRecipients("party_recipient1", "party_recipient2")
    .withSubject("Policy Documents - Q1 2025")
    .addFile(FileInput.fromPath("./documents/policy.pdf"))
    .withExpiration(OffsetDateTime.now(ZoneOffset.UTC).plusDays(90));

SendResult result = client.sendCapsasAsync(new CapsaBuilder[]{builder}).join();
if (result.getErrors() != null) {
    for (SendResult.SendError error : result.getErrors()) {
        // getCode() is the reason the capsa was rejected, e.g. KEYCHAIN_PRINCIPAL_REQUIRED (no recipient in the
        // keychain) or DELEGATE_PRINCIPAL_MISMATCH (a delegate acts for a party that is not a recipient)
        System.err.printf("Capsa %d failed: %s (%s)%n", error.getIndex(), error.getMessage(), error.getCode());
    }
}
```

A delegate says whom it acts for with an `OnBehalfOf` value, `OnBehalfOf.parties(...)` or `OnBehalfOf.all()`, when it opens a capsa, downloads a file or records a `processed` audit entry. Left out, the action is recorded for the delegate's only recipient; a delegate shared by several recipients that leaves it out is seen by no recipient, though the creator and the delegate still see it. The opened capsa and the audit entries carry the `onBehalfOf` list.

```java
DecryptedCapsa capsa = client.getDecryptedCapsaAsync(capsaId, OnBehalfOf.parties("party_recipient1")).join();
```

The SDK automatically splits large batches to stay within server limits. Call `getLimitsAsync()` to read the current limits.

## Receiving Capsas

### List Capsas

```java
import com.capsara.sdk.models.CapsaListFilters;
import com.capsara.sdk.models.CapsaListResponse;
import com.capsara.sdk.models.CapsaStatus;
import com.capsara.sdk.models.CapsaSummary;

CapsaListFilters filters = new CapsaListFilters();
filters.setStatus(CapsaStatus.ACTIVE);
filters.setLimit(50);

CapsaListResponse response = client.listCapsasAsync(filters).join();

System.out.printf("Found %d capsas%n", response.getCapsas().length);

for (CapsaSummary capsa : response.getCapsas()) {
    System.out.printf("- %s (%s)%n", capsa.getId(), capsa.getStatus());
    System.out.printf("  Created: %s%n", capsa.getCreatedAt());
    System.out.printf("  From: %s%n", capsa.getCreator());
}

// Pagination
if (response.getPagination().isHasMore()) {
    CapsaListFilters next = new CapsaListFilters();
    next.setAfter(response.getPagination().getNextCursor());
    CapsaListResponse nextPage = client.listCapsasAsync(next).join();
}
```

### Get Capsa and Download Files

A file's `getFilename()` comes from the sender and is untrusted, so write each file under a directory you choose using `getSafeFilename()`, which is always a single, safe path segment (see `DecryptedFileResult.sanitizeFilename` for the rules). The decrypted capsa holds its master key until it is closed, so open it in a try-with-resources block:

```java
import com.capsara.sdk.models.DecryptedCapsa;
import com.capsara.sdk.models.DecryptedFileResult;
import com.capsara.sdk.models.EncryptedFile;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

static void downloadAll(CapsaraClient client) throws IOException {
    Path downloadDir = Path.of("downloads");

    try (DecryptedCapsa capsa = client.getDecryptedCapsaAsync("capsa_abc-123").join()) {
        System.out.println("Subject: " + capsa.getSubject());
        System.out.println("Body: " + capsa.getBody());
        System.out.println("Structured data: " + capsa.getStructured());

        // Fingerprint of the key bundle both signatures were verified against
        System.out.println("Signed with key: " + capsa.getCreatorKeyFingerprint());

        // Download each file
        for (EncryptedFile file : capsa.getFiles()) {
            DecryptedFileResult result = client.downloadFileAsync(
                capsa.getId(), file.getFileId()
            ).join();
            Files.write(downloadDir.resolve(result.getSafeFilename()), result.getData());
        }
    }
}
```

`getDecryptedCapsaAsync()` verifies both signatures before it decrypts anything. `getCreatorKeyFingerprint()` is the fingerprint of the sender's key bundle they were verified against; compare it with a fingerprint you obtained from the sender to know which key signed the capsa.

Each download is checked against the file's signed hash before it is decrypted; bytes that are not the ones the sender signed fail with `FILE_HASH_MISMATCH`. A compressed file is refused with `DOWNLOAD_FAILED` when its signed original size is above the client's `maxDecompressedSize` option, which defaults to 1 GiB:

```java
import com.capsara.sdk.CapsaraClientOptions;

CapsaraClientOptions options = new CapsaraClientOptions();
options.setMaxDecompressedSize(4L * 1024 * 1024 * 1024); // accept files of up to 4 GiB after decompression
CapsaraClient client = new CapsaraClient("https://capsara-env-api-url.com", options);
```

## Delegation

Capsara supports delegation for scenarios where a system acts on behalf of a party. For example, an agency management system (AMS) might process capsas on behalf of the agencies it serves. When a capsa is sent to a delegated recipient, the delegate receives its own copy of the master key, wrapped to its key bundle. If the recipient also has a public key registered in the system, they receive their own encrypted copy as well. Otherwise, only the delegate can decrypt on their behalf.

If you're a delegate, the flow is identical to receiving. To see which party a capsa belongs to, find your own entry in the capsa's keychain: its `getActingFor()` lists the party IDs you act for on that capsa. This lets you route the data to the correct recipient in your system.

```java
import com.capsara.sdk.models.AuthResponse;
import com.capsara.sdk.models.KeychainEntry;

// Authenticate as the delegate (e.g., an AMS)
CapsaraClient client = new CapsaraClient("https://capsara-env-api-url.com");
AuthResponse auth = client.loginAsync(new AuthCredentials("party_AmsPartyId00000000000", "...")).join();
client.setPrivateKey(loadPrivateKeyFromSecureStorage());
String myPartyId = auth.getParty().getId();

// List capsas (includes capsas for all parties you represent)
CapsaListResponse response = client.listCapsasAsync(null).join();

for (CapsaSummary summary : response.getCapsas()) {
    try (DecryptedCapsa capsa = client.getDecryptedCapsaAsync(summary.getId()).join()) {
        // Check who this capsa is for
        String agencyId = null;
        for (KeychainEntry entry : capsa.getKeychain().getKeys()) {
            if (myPartyId.equals(entry.getParty()) && entry.getActingFor() != null
                    && entry.getActingFor().length > 0) {
                agencyId = entry.getActingFor()[0];
            }
        }
        if (agencyId != null) {
            System.out.printf("Capsa %s is for agency %s%n", summary.getId(), agencyId);
            routeToAgency(agencyId, capsa);
        }

        // Download and process files
        for (EncryptedFile file : capsa.getFiles()) {
            DecryptedFileResult result = client.downloadFileAsync(
                summary.getId(), file.getFileId()
            ).join();
            processFile(agencyId, result.getSafeFilename(), result.getData());
        }
    }
}
```

## Error Handling

Every SDK error is a `CapsaraException` (an unchecked exception in `com.capsara.sdk.exceptions`). The subclasses `CapsaraAuthException`, `CapsaraCapsaException`, `CapsaraAuditException` and `CapsaraAccountException` tell you which area failed. A failed future surfaces it as the cause of the `CompletionException` thrown by `join()`, so unwrap it:

```java
import com.capsara.sdk.exceptions.CapsaraAuthException;
import com.capsara.sdk.exceptions.CapsaraCapsaException;
import com.capsara.sdk.exceptions.CapsaraException;
import java.util.concurrent.CompletionException;

try (DecryptedCapsa capsa = client.getDecryptedCapsaAsync("capsa_abc-123").join()) {
    System.out.println("Subject: " + capsa.getSubject());
} catch (CompletionException e) {
    Throwable cause = e.getCause();
    if (cause instanceof CapsaraAuthException) {
        System.err.println("Auth error: " + cause.getMessage() + " (" + ((CapsaraException) cause).getCode() + ")");
    } else if (cause instanceof CapsaraCapsaException) {
        System.err.println("Capsa error: " + cause.getMessage() + " (" + ((CapsaraException) cause).getCode() + ")");
    } else if (cause instanceof CapsaraException) {
        System.err.println("Error: " + cause.getMessage() + " (" + ((CapsaraException) cause).getCode() + ")");
    } else {
        throw e;
    }
}
```

Every `CapsaraException` exposes:

- `getCode()`: the API error code exactly as the server sent it (e.g. `ENVELOPE_NOT_FOUND`, `RATE_LIMIT_EXCEEDED`), or an SDK code for client-side failures. A response without a usable error body gets `HTTP_<status>`.
- `getStatusCode()`: the HTTP status (0 for client-side failures).
- `getDetails()`: the server's details as sent, when provided.
- `getRetryAfter()`: seconds to wait on 429/503, when provided.
- `getRequestId()`: the server request ID, when provided.

Expired and deleted capsas fail with `CapsaraCapsaException` status 410 and code `ENVELOPE_EXPIRED` or `ENVELOPE_DELETED`. Signature problems fail before decryption with `SIGNATURE_KEY_MISSING`, `FINGERPRINT_MISMATCH`, `INVALID_SIGNATURE_SET`, `INVALID_SIGNATURE_ENCODING` or `SIGNATURE_VERIFICATION_FAILED`. A capsa encrypted to a key you have not configured fails with `PRIVATE_KEY_NOT_AVAILABLE`. A keychain entry that is not a valid CAPSARA-PQ1 entry fails with `INVALID_KEM_CIPHERTEXT` or `INVALID_KEYCHAIN`.

These codes are specific to version 3:

- `SDK_UPGRADE_REQUIRED`: the server no longer accepts this SDK version (HTTP 426, or this code in the error body with any status). The request is not retried and no token refresh is attempted; upgrade the SDK.
- `UNSUPPORTED_SUITE`: the capsa uses a format version or cryptographic suite this SDK does not support, such as a capsa created before CAPSARA-PQ1.
- `FILE_HASH_MISMATCH`: a downloaded file is not the one the sender signed. Nothing is decrypted.
- `INVALID_SIGNATURE_SET` and `INVALID_SIGNATURE_ENCODING`: the capsa does not carry exactly one ML-DSA-87 and one ECDSA P-384 signature, or one of them is not in the expected encoding.
- `INVALID_KEM_CIPHERTEXT` and `INVALID_KEYCHAIN`: a keychain entry has a key wrap that is malformed, or an encrypted key without its key encapsulation ciphertext (or the reverse).
- `INVALID_PRIVATE_KEY`: the text given to `setPrivateKey()`, `addPreviousPrivateKey()` or the `previousPrivateKeys` option is not a valid private key bundle.

## Encryption

Every capsa is protected by its own AES-256-GCM key (the "master key"), generated in the SDK at send time. Files, filenames, and the subject, body and structured data are each encrypted with the master key under a fresh random IV, so any change to the ciphertext is detected on decryption. Files are gzip-compressed before encryption by default. The master key is then wrapped for the sender, the recipient and each of the recipient's delegates under the CAPSARA-PQ1 suite: a hybrid key exchange that combines ML-KEM-1024 with ECDH P-384 produces a key that only the holder of the matching private key bundle can derive, and the master key is encrypted under it with AES-256-GCM, bound to the capsa ID, the party and the fingerprint of the party's key bundle. Both parts of the exchange would have to be broken to recover the master key. The sender signs the capsa twice, with ML-DSA-87 and with ECDSA P-384, over a canonical string that binds the capsa ID, the format version, the total size, the suite, the sender's party ID, the fingerprint of the sender's key bundle, a commitment to the master key, every encrypted file with its hash, IVs and other signed members, the encrypted subject, body and structured data, and every keychain entry. The server checks both signatures at upload. On receive, the SDK checks the sender's public key bundle against the sender's keychain fingerprint, rebuilds the canonical string from the capsa it received, and verifies both signatures before decrypting anything; if either one fails, the capsa is refused, so a signature cannot be moved to another capsa or key. A downloaded file is matched against its signed SHA-256 hash before it is decrypted. Key fingerprints are lowercase hex SHA-256 hashes computed over the suite name and the four public keys of a bundle. All encryption, decryption, signing, and verification happen locally in the SDK. Capsara's servers only ever store ciphertext and cannot read your files, your metadata, or your keys.

Capsara uses NIST-standardized algorithms (ML-KEM-1024 from FIPS 203, ML-DSA-87 from FIPS 204, ECDH and ECDSA on P-384, AES-256-GCM, SHA-2 and SHA-3).

## Private Key Security

Your private key bundle is the sole point of access to every capsa encrypted for you. Capsara uses zero-knowledge encryption: your private key bundle never leaves your environment, is never transmitted to Capsara's servers, and is never stored by Capsara. There is no recovery mechanism, no master backdoor, and no support override. If your private key bundle is lost, every capsa encrypted for your party becomes permanently inaccessible. No one (not Capsara, not the sender, not an administrator) can recover your data without your private key bundle.

You are fully responsible for your private key bundle's lifecycle: generation, secure storage, and backup. The private key bundle is plaintext JSON text that you must store securely; the SDK does not encrypt it, so protecting it is your application's job. Store it in a cloud key vault (Azure Key Vault, AWS Secrets Manager, HashiCorp Vault), a hardware security module, or at minimum an encrypted secrets manager. Never store it in source code, configuration files, or logs. Back it up to a secondary secure location so that a single infrastructure failure does not result in permanent data loss.

The SDK provides a `rotateKeyAsync(onKeyBundleGenerated, reason)` method that generates a new key bundle, passes it to your callback so you can store the private key bundle before anything is sent, and then registers the new public key bundle with Capsara. Rotation replaces the whole bundle: every key in it is new. If the callback throws, nothing is registered. After a successful rotation the client uses the new private key bundle and keeps the old one as a previous key. New capsas sent to you will be encrypted to your new key bundle. However, capsas are immutable once created and their keychain and encrypted contents never change: a capsa you already received is never re-wrapped to a new key. Existing capsas remain accessible only with the private key bundle that was active when they were created. Keep earlier private key bundles available for as long as you need access to capsas encrypted under them, and give them to the client with `addPreviousPrivateKey(privateKeyBundleText)` (or `CapsaraClientOptions.setPreviousPrivateKeys`). The SDK picks the private key bundle whose fingerprint matches your keychain entry; if none matches it throws `PRIVATE_KEY_NOT_AVAILABLE`.

```java
import com.capsara.sdk.models.KeyRotationResult;

KeyRotationResult rotation = client.rotateKeyAsync(
    // Store the new private key bundle before it is registered
    generated -> storePrivateKeyInSecureStorage(generated.getPrivateKeyBundle()),
    "scheduled rotation"
).join();
System.out.println("Now using key " + rotation.getServerInfo().getKeyFingerprint());
```

## API Reference

| Method | Description |
|--------|-------------|
| `CapsaraClient.generateKeyBundle()` | Generate a CAPSARA-PQ1 key bundle (static; `generateKeyBundleAsync()` runs it off the calling thread) |
| `loginAsync(credentials)` | Authenticate with party ID and password |
| `logoutAsync()` | Clear tokens and cached data, then revoke the session (fails if the server does not confirm) |
| `isAuthenticated()` | Check whether the client has an access token |
| `setPrivateKey(privateKeyBundleText)` | Set the private key bundle (its JSON text) for signing and decryption |
| `addPreviousPrivateKey(privateKeyBundleText)` | Keep an earlier private key bundle for older capsas |
| `createCapsaBuilderAsync()` | Create a `CapsaBuilder` pre-loaded with server limits |
| `sendCapsasAsync(builders)` | Encrypt and send one or more capsas; each created capsa reports its `getRecipientKeyFingerprints()` |
| `getDecryptedCapsaAsync(capsaId)` | Fetch, verify and decrypt a capsa; the result carries `getCreatorKeyFingerprint()` |
| `getCapsaAsync(capsaId)` | Fetch a capsa without decryption |
| `listCapsasAsync(filters)` | List capsas; `filters` may be `null` |
| `deleteCapsaAsync(capsaId)` | Soft-delete a capsa |
| `downloadFileAsync(capsaId, fileId)` | Download a file, check it against its signed hash and decrypt it |
| `getAuditEntriesAsync(capsaId, filters)` | Get audit trail entries; `filters` may be `null` |
| `createAuditEntryAsync(capsaId, entry)` | Add an audit entry (`log` or `processed`) |
| `getCurrentPublicKeyAsync()` | Get your current registered public key bundle |
| `addPublicKeyAsync(publicKeyBundle, fingerprint, reason)` | Register a public key bundle, replacing the current one |
| `rotateKeyAsync(onKeyBundleGenerated, reason)` | Generate a key bundle, hand it to the callback to store, register it, then switch to it; returns a `KeyRotationResult` |
| `getKeyHistoryAsync()` | Get the fingerprints and rotation dates of previous keys |
| `getLimitsAsync()` | Get server-enforced limits |
| `clearCache()` | Clear cached master keys |
| `close()` | Release resources (`AutoCloseable`) |

## Support

Email support@tessarai.com.

## License

Capsara SDK License. See [LICENSE](./LICENSE) for details.

Copyright (c) 2024-2026 Tessarai, LLC and Laird Rixford. All rights reserved.
