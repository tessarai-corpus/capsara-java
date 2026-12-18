package com.capsara.sdk.builder;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * A local HTTP server that fails on purpose, for the transport rows: each request it serves takes the next entry of
 * the row's script (the last entry repeats) and answers it, or breaks the connection, as the entry says. Faults are
 * real socket events, so the SDK meets them through its own HTTP stack.
 */
final class TransportFaultServer implements AutoCloseable {

    /** The query string every download URL of the fake carries: the signature a caller must never see. */
    static final String SIGNED_QUERY = "sv=2024-01-01&se=2030-01-01T00%3A00%3A00Z&sig=SECRETSIGNATURE";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int PAUSE_LIMIT_MS = 30000;
    /** How long after an early answer with "early": "close" the connection closes. */
    private static final int CLOSE_AFTER_ANSWER_MS = 50;
    private static final int PIECE = 1024;

    private final JsonNode script;
    private final ServerSocket server;
    private final int scriptPort;
    private final List<Socket> sockets = Collections.synchronizedList(new ArrayList<>());
    private final List<String> served = Collections.synchronizedList(new ArrayList<>());
    private final List<String> versions = Collections.synchronizedList(new ArrayList<>());
    private final List<String> idempotencyKeys = Collections.synchronizedList(new ArrayList<>());
    /** The SHA-256 of each served body read in full before the answer, else null. */
    private final List<String> bodyHashes = Collections.synchronizedList(new ArrayList<>());
    private final Object turn = new Object();

    /** An answer outside the script: its status and JSON body. */
    static final class Fixed {
        private final int status;
        private final JsonNode body;

        Fixed(int status, JsonNode body) {
            this.status = status;
            this.body = body;
        }
    }

    private final java.util.Map<String, Fixed> fixed;
    private final String closeAfter;

    TransportFaultServer(JsonNode script) throws IOException {
        this(script, java.util.Map.of(), null);
    }

    /**
     * Starts the server.
     *
     * @param script     the row's script
     * @param fixed      answers outside the script, by "METHOD path", such as a login or the party keys of a send
     * @param closeAfter with a script that refuses: the request after whose answer the server stops listening
     */
    TransportFaultServer(JsonNode script, java.util.Map<String, Fixed> fixed, String closeAfter)
            throws IOException {
        this.fixed = fixed;
        this.closeAfter = closeAfter;
        if (script == null || !script.isArray() || script.size() == 0) {
            throw new IllegalArgumentException("A transport row needs a script");
        }
        for (JsonNode entry : script) {
            validate(entry);
        }
        this.script = script;
        this.server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        // A script that refuses names a port nothing listens on, unless the server itself stops listening
        this.scriptPort = refuses() && closeAfter == null ? deadPort() : server.getLocalPort();
        Thread acceptor = new Thread(this::acceptLoop, "transport-fault-accept");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    private static void validate(JsonNode entry) {
        if (entry.has("fault")) {
            String fault = entry.get("fault").asText();
            switch (fault) {
                case "reset":
                case "close":
                case "refused":
                    return;
                case "trickle":
                    if (!entry.has("every") || !(entry.has("length") || entry.has("body"))) {
                        throw new IllegalArgumentException("The trickle entry needs every and length or body");
                    }
                    return;
                case "pause":
                    if (!entry.has("pauseMs") || !(entry.has("length") || entry.has("body"))) {
                        throw new IllegalArgumentException("The pause entry needs pauseMs and length or body");
                    }
                    return;
                case "drop":
                case "stall":
                    if (!entry.has("length") || !entry.has("after")) {
                        throw new IllegalArgumentException("The " + fault + " entry needs length and after");
                    }
                    return;
                default:
                    throw new IllegalArgumentException("Unknown fault: " + fault);
            }
        }
        if (!entry.has("status")) {
            throw new IllegalArgumentException("Unknown script entry: " + entry);
        }
        if (entry.has("headers") && !entry.get("headers").isObject()) {
            throw new IllegalArgumentException("The headers of a status entry are an object: " + entry);
        }
        if (entry.has("early") && !entry.get("early").isBoolean() && !"close".equals(entry.get("early").asText())) {
            throw new IllegalArgumentException("The early flag of a status entry is a boolean or \"close\": " + entry);
        }
        if (entry.has("text") && !entry.get("text").isTextual()) {
            throw new IllegalArgumentException("The text of a status entry is a string: " + entry);
        }
    }

    /** True when the script refuses every connection: its URLs then name a port nothing listens on. */
    boolean refuses() {
        return "refused".equals(script.get(0).path("fault").asText());
    }

    /** Where the requests outside the script go. */
    String origin() {
        return "http://127.0.0.1:" + server.getLocalPort();
    }

    /** Where the requests of the script go: this server, or a port that refuses them. */
    String scriptOrigin() {
        return "http://127.0.0.1:" + scriptPort;
    }

    /** The signed URL of the blob the script serves. */
    String blobUrl() {
        return scriptOrigin() + "/container/blob.enc?" + SIGNED_QUERY;
    }

    /** The requests the script answered, in order: method and path. */
    List<String> servedRequests() {
        synchronized (served) {
            return new ArrayList<>(served);
        }
    }

    /** The HTTP version of the request line of each request the script answered, in order. */
    List<String> servedVersions() {
        synchronized (versions) {
            return new ArrayList<>(versions);
        }
    }

    /** The Idempotency-Key header of each request the script answered, in order: null when it had none. */
    List<String> servedIdempotencyKeys() {
        synchronized (idempotencyKeys) {
            return new ArrayList<>(idempotencyKeys);
        }
    }

    /** How many requests the script answered. */
    List<String> servedBodyHashes() {
        synchronized (bodyHashes) {
            return new ArrayList<>(bodyHashes);
        }
    }

    int servedCount() {
        return served.size();
    }

    @Override
    public void close() {
        try {
            server.close();
        } catch (IOException e) {
            // The server is going away either way
        }
        synchronized (sockets) {
            for (Socket socket : sockets) {
                try {
                    socket.close();
                } catch (IOException e) {
                    // Already closed
                }
            }
        }
    }

    /** A port on which nothing listens: one taken from the system and released. */
    static int deadPort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return probe.getLocalPort();
        }
    }

    private void acceptLoop() {
        while (!server.isClosed()) {
            try {
                Socket socket = server.accept();
                sockets.add(socket);
                Thread worker = new Thread(() -> serve(socket), "transport-fault-serve");
                worker.setDaemon(true);
                worker.start();
            } catch (IOException e) {
                return;
            }
        }
    }

    /** A fixed body with "$blobUrl" replaced by the signed URL of the blob the script serves. */
    private JsonNode withBlobUrl(JsonNode body) throws IOException {
        return MAPPER.readTree(body.toString().replace("\"$blobUrl\"", MAPPER.writeValueAsString(blobUrl())));
    }

    private void serve(Socket socket) {
        try {
            InputStream in = socket.getInputStream();
            Head head = readHead(in);
            if (head == null) {
                socket.close();
                return;
            }
            String method = head.method;
            String path = head.path;
            JsonNode scripted = null;
            boolean outsideScript = fixed.containsKey(method + " " + path)
                    || ("GET".equals(method) && path.matches("/api/capsas/[^/]+/files/[^/]+/download"))
                    || ("POST".equals(method) && "/api/auth/logout".equals(path));
            if (!outsideScript) {
                synchronized (turn) {
                    scripted = script.get(Math.min(served.size(), script.size() - 1));
                }
            }
            boolean closeEarly = scripted != null && "close".equals(scripted.path("early").asText());
            if (scripted != null && (scripted.path("early").asBoolean(false) || closeEarly) && !refuses()) {
                // The answer goes out as soon as the headers are read; the body is then read to its end
                synchronized (turn) {
                    served.add(method + " " + path);
                    versions.add(head.version);
                    idempotencyKeys.add(head.idempotencyKey);
                    bodyHashes.add(null);
                }
                OutputStream out = socket.getOutputStream();
                writeStatus(out, scripted);
                if (closeEarly) {
                    // "close": the server ends its side after the answer, as after an answer with Connection:
                    // close, reads no more of the body, and closes the connection shortly after; what the
                    // client still sends then is refused (a reset)
                    out.flush();
                    socket.shutdownOutput();
                    pause(CLOSE_AFTER_ANSWER_MS);
                    closeQuietly(socket);
                    return;
                }
                readBody(in, head);
                closeQuietly(socket);
                return;
            }
            // Without "early" the whole request body is read before any answer
            byte[] requestBody = readBody(in, head);
            // A fixed answer wins over the default download answer below
            Fixed fixedAnswer = fixed.get(method + " " + path);
            if (fixedAnswer != null) {
                json(socket, fixedAnswer.status, withBlobUrl(fixedAnswer.body));
                if (refuses() && (method + " " + path).equals(closeAfter)) {
                    // The request under test comes next, on a port nothing accepts any more
                    server.close();
                }
                return;
            }
            // The download URL is not part of the script: it always names the blob the script serves
            if ("GET".equals(method) && path.matches("/api/capsas/[^/]+/files/[^/]+/download")) {
                ObjectNode body = MAPPER.createObjectNode();
                body.put("downloadUrl", blobUrl());
                body.put("expiresAt", "2030-01-01T00:00:00.000Z");
                json(socket, 200, body);
                return;
            }
            // Closing a client logs it out; that is not part of the script either
            if ("POST".equals(method) && "/api/auth/logout".equals(path)) {
                json(socket, 200, MAPPER.createObjectNode());
                return;
            }
            JsonNode entry;
            synchronized (turn) {
                entry = script.get(Math.min(served.size(), script.size() - 1));
                served.add(method + " " + path);
                versions.add(head.version);
                idempotencyKeys.add(head.idempotencyKey);
                bodyHashes.add(sha256(requestBody));
            }
            if (refuses()) {
                // Only the requests outside the script reach this server when the script refuses
                socket.close();
                return;
            }
            answer(socket, entry);
        } catch (IOException e) {
            // The client went away: nothing more to serve
            closeQuietly(socket);
        }
    }

    /** The request line and the headers of one request, and how its body ends. */
    private static final class Head {
        private String method = "";
        private String path = "";
        private String version = "";
        private long length;
        private boolean chunked;
        private String idempotencyKey;
    }

    /** Reads one request's line and headers; null when the client closed first. */
    private static Head readHead(InputStream in) throws IOException {
        ByteArrayOutputStream received = new ByteArrayOutputStream();
        int next;
        while ((next = in.read()) >= 0) {
            received.write(next);
            byte[] bytes = received.toByteArray();
            int size = bytes.length;
            if (size >= 4 && bytes[size - 4] == '\r' && bytes[size - 3] == '\n' && bytes[size - 2] == '\r'
                    && bytes[size - 1] == '\n') {
                Head head = new Head();
                String text = new String(bytes, 0, size - 4, StandardCharsets.ISO_8859_1);
                String[] lines = text.split("\r\n");
                String[] first = lines[0].split(" ");
                head.method = first.length > 0 ? first[0] : "";
                String target = first.length > 1 ? first[1] : "";
                head.version = first.length > 2 ? first[2] : "";
                int query = target.indexOf('?');
                head.path = query < 0 ? target : target.substring(0, query);
                for (int i = 1; i < lines.length; i++) {
                    int colon = lines[i].indexOf(':');
                    String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
                    String value = lines[i].substring(colon + 1).trim();
                    if ("upgrade".equals(name)) {
                        // A request that asks to switch protocols is not plain HTTP/1.1
                        head.version = head.version + " Upgrade: " + value;
                    }
                    if ("idempotency-key".equals(name)) {
                        head.idempotencyKey = value;
                    }
                    if ("content-length".equals(name)) {
                        head.length = Long.parseLong(value);
                    }
                    if ("transfer-encoding".equals(name) && value.toLowerCase(Locale.ROOT).contains("chunked")) {
                        head.chunked = true;
                    }
                }
                return head;
            }
        }
        return null;
    }

    /**
     * Reads the request body to its end: Content-Length bytes, or chunks up to the empty one.
     *
     * @return the body, a chunked one decoded, as far as it arrived
     */
    private static byte[] readBody(InputStream in, Head head) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (head.chunked) {
            byte[] end = "0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
            byte[] last = new byte[end.length];
            long seen = 0;
            int next;
            while ((next = in.read()) >= 0) {
                body.write(next);
                System.arraycopy(last, 1, last, 0, last.length - 1);
                last[last.length - 1] = (byte) next;
                seen++;
                // A chunked request body ends with an empty chunk
                if (seen >= end.length && Arrays.equals(last, end)) {
                    break;
                }
            }
            return dechunk(body.toByteArray());
        }
        byte[] buffer = new byte[8192];
        long left = head.length;
        while (left > 0) {
            int read = in.read(buffer, 0, (int) Math.min(buffer.length, left));
            if (read < 0) {
                break;
            }
            body.write(buffer, 0, read);
            left -= read;
        }
        return body.toByteArray();
    }

    /** A chunked body decoded: the chunks' bytes without their sizes. */
    private static byte[] dechunk(byte[] raw) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int at = 0;
        while (at < raw.length) {
            int lineEnd = at;
            while (lineEnd + 1 < raw.length && !(raw[lineEnd] == '\r' && raw[lineEnd + 1] == '\n')) {
                lineEnd++;
            }
            if (lineEnd + 1 >= raw.length) {
                break;
            }
            String sizeText = new String(raw, at, lineEnd - at, StandardCharsets.ISO_8859_1).split(";")[0].trim();
            int size;
            try {
                size = Integer.parseInt(sizeText, 16);
            } catch (NumberFormatException e) {
                break;
            }
            if (size <= 0 || lineEnd + 2 + size > raw.length) {
                break;
            }
            out.write(raw, lineEnd + 2, size);
            at = lineEnd + 2 + size + 2;
        }
        return out.toByteArray();
    }

    private static String sha256(byte[] bytes) {
        try {
            StringBuilder hex = new StringBuilder();
            for (byte b : java.security.MessageDigest.getInstance("SHA-256").digest(bytes)) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] head(int status, String... headers) {
        StringBuilder text = new StringBuilder("HTTP/1.1 ").append(status).append(status == 200 ? " OK" : " Status")
                .append("\r\nConnection: close");
        for (int i = 0; i < headers.length; i += 2) {
            text.append("\r\n").append(headers[i]).append(": ").append(headers[i + 1]);
        }
        return text.append("\r\n\r\n").toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static void json(Socket socket, int status, JsonNode body) throws IOException {
        byte[] text = body.toString().getBytes(StandardCharsets.UTF_8);
        OutputStream out = socket.getOutputStream();
        out.write(head(status, "Content-Type", "application/json", "Content-Length", String.valueOf(text.length)));
        out.write(text);
        out.flush();
        socket.close();
    }

    /** Writes `length` bytes of 0x41 in pieces, stopping quietly when the client goes away. */
    private static void writeBody(OutputStream out, int length, boolean chunked) throws IOException {
        int sent = 0;
        while (sent < length) {
            int size = Math.min(PIECE, length - sent);
            byte[] bytes = new byte[size];
            Arrays.fill(bytes, (byte) 0x41);
            sent += size;
            if (chunked) {
                out.write((Integer.toHexString(size) + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
                out.write(bytes);
                out.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
            } else {
                out.write(bytes);
            }
        }
        if (chunked) {
            out.write("0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        }
        out.flush();
    }

    private static void reset(Socket socket) {
        try {
            socket.setSoLinger(true, 0);
        } catch (IOException e) {
            // Closing is all that is left
        }
        closeQuietly(socket);
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            // Already closed
        }
    }

    /**
     * The headers a status entry sends besides its own, such as Location on a 3xx, with "$blobUrl" in a value
     * replaced by the signed URL of the blob the script serves.
     */
    private String[] extraHeaders(JsonNode entry) {
        List<String> headers = new ArrayList<>();
        entry.path("headers").fields().forEachRemaining(header -> {
            headers.add(header.getKey());
            headers.add(header.getValue().asText().replace("$blobUrl", blobUrl()));
        });
        return headers.toArray(new String[0]);
    }

    private static String[] join(String[] first, String... second) {
        String[] all = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, all, first.length, second.length);
        return all;
    }

    /** Writes the answer of a status entry, leaving the connection open. */
    private void writeStatus(OutputStream out, JsonNode entry) throws IOException {
        int status = entry.get("status").asInt();
        String[] extra = extraHeaders(entry);
        if (entry.has("text")) {
            // The body exactly as written, as a page from a gateway or proxy would be
            byte[] text = entry.get("text").asText().getBytes(StandardCharsets.UTF_8);
            out.write(head(status, join(new String[] {"Content-Type", "text/html", "Content-Length",
                String.valueOf(text.length)}, extra)));
            out.write(text);
            out.flush();
            return;
        }
        if (entry.has("body")) {
            byte[] text = entry.get("body").toString().getBytes(StandardCharsets.UTF_8);
            out.write(head(status, join(new String[] {"Content-Type", "application/json", "Content-Length",
                String.valueOf(text.length)}, extra)));
            out.write(text);
            out.flush();
            return;
        }
        int length = entry.path("length").asInt(0);
        boolean chunked = entry.path("chunked").asBoolean(false);
        out.write(chunked ? head(status, join(new String[] {"Transfer-Encoding", "chunked"}, extra))
                : head(status, join(new String[] {"Content-Length", String.valueOf(length)}, extra)));
        writeBody(out, length, chunked);
    }

    private void answer(Socket socket, JsonNode entry) throws IOException {
        if (!entry.has("fault")) {
            writeStatus(socket.getOutputStream(), entry);
            socket.close();
            return;
        }
        switch (entry.get("fault").asText()) {
            case "reset":
                reset(socket);
                return;
            case "close":
                socket.close();
                return;
            case "drop": {
                OutputStream out = socket.getOutputStream();
                out.write(head(200, "Content-Length", entry.get("length").asText()));
                out.write(filled(entry.get("after").asInt()));
                out.flush();
                // The body breaks off: the connection is closed, not reset, after `after` bytes. A reset can
                // discard bytes the client has not read yet, and a client that read none would see no answer
                socket.shutdownOutput();
                closeQuietly(socket);
                return;
            }
            case "trickle": {
                // The body in four pieces, one every `every` ms: slow as a whole, never idle for long
                byte[] bytes = entry.has("body") ? entry.get("body").toString().getBytes(StandardCharsets.UTF_8)
                        : filled(entry.get("length").asInt());
                OutputStream out = socket.getOutputStream();
                out.write(head(200, "Content-Type", "application/json", "Content-Length",
                        String.valueOf(bytes.length)));
                int size = (bytes.length + 3) / 4;
                for (int offset = 0; offset < bytes.length; offset += size) {
                    out.write(bytes, offset, Math.min(size, bytes.length - offset));
                    out.flush();
                    if (offset + size < bytes.length) {
                        pause(entry.get("every").asInt());
                    }
                }
                socket.close();
                return;
            }
            case "pause": {
                // Half the body, then nothing for `pauseMs`, then the rest: only a timeout that also
                // bounds each wait inside the body abandons it
                byte[] bytes = entry.has("body") ? entry.get("body").toString().getBytes(StandardCharsets.UTF_8)
                        : filled(entry.get("length").asInt());
                int half = bytes.length / 2;
                OutputStream out = socket.getOutputStream();
                out.write(head(200, "Content-Type", "application/json", "Content-Length",
                        String.valueOf(bytes.length)));
                out.write(bytes, 0, half);
                out.flush();
                pause(entry.get("pauseMs").asInt());
                try {
                    out.write(bytes, half, bytes.length - half);
                    out.flush();
                } catch (IOException e) {
                    // The client gave up
                }
                closeQuietly(socket);
                return;
            }
            case "stall": {
                OutputStream out = socket.getOutputStream();
                out.write(head(200, "Content-Length", entry.get("length").asText()));
                out.write(filled(entry.get("after").asInt()));
                out.flush();
                // Nothing more is sent: the connection stays open until the client gives up
                socket.setSoTimeout(PAUSE_LIMIT_MS);
                try {
                    socket.getInputStream().read();
                } catch (IOException e) {
                    // The client went away, or the limit passed
                }
                closeQuietly(socket);
                return;
            }
            default:
                throw new IllegalStateException("Unknown fault: " + entry.get("fault").asText());
        }
    }

    private static byte[] filled(int size) {
        byte[] bytes = new byte[size];
        Arrays.fill(bytes, (byte) 0x41);
        return bytes;
    }

    private static void pause(int millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
