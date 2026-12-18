package com.capsara.sdk.helpers;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * A local HTTP server that answers each path from a queue of canned responses and
 * records every request it receives.
 */
public final class StubServer implements AutoCloseable {

    /** A canned response. A status of -1 drops the connection without answering. */
    public static final class Reply {
        final int status;
        final byte[] body;
        final Map<String, String> headers;
        final CountDownLatch gate;
        final boolean hang;

        Reply(int status, String body, Map<String, String> headers) {
            this(status, body.getBytes(StandardCharsets.UTF_8), headers, null, false);
        }

        Reply(int status, byte[] body, Map<String, String> headers, CountDownLatch gate, boolean hang) {
            this.status = status;
            this.body = body;
            this.headers = headers;
            this.gate = gate;
            this.hang = hang;
        }
    }

    /** A request the server received. */
    public static final class Recorded {
        public final String method;
        public final String path;
        public final String body;
        public final Map<String, List<String>> headers;
        public final String query;

        Recorded(String method, String path, String body, Map<String, List<String>> headers, String query) {
            this.method = method;
            this.path = path;
            this.body = body;
            this.headers = headers;
            this.query = query;
        }

        public String header(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty()) {
                    return e.getValue().get(0);
                }
            }
            return null;
        }
    }

    private static final long HANG_GUARD_SECONDS = 60;

    private final HttpServer server;
    private final ExecutorService executor = Executors.newCachedThreadPool(runnable -> {
        Thread thread = new Thread(runnable, "stub-server");
        thread.setDaemon(true);
        return thread;
    });
    private final CountDownLatch closed = new CountDownLatch(1);
    private final Map<String, Deque<Reply>> replies = new HashMap<>();
    private final Map<String, Reply> lastReply = new HashMap<>();
    private final List<Recorded> requests = Collections.synchronizedList(new ArrayList<>());

    public StubServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(executor);
        server.createContext("/", this::handle);
        server.start();
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public static Reply json(int status, String body) {
        return new Reply(status, body, Map.of("Content-Type", "application/json"));
    }

    public static Reply json(int status, String body, Map<String, String> headers) {
        Map<String, String> all = new HashMap<>(headers);
        all.put("Content-Type", "application/json");
        return new Reply(status, body, all);
    }

    /** A response with a raw body, for bytes that are not text (an encrypted file, invalid UTF-8). */
    public static Reply bytes(int status, byte[] body) {
        return new Reply(status, body, Map.of("Content-Type", "application/octet-stream"), null, false);
    }

    /** A JSON response whose body is given as bytes. */
    public static Reply jsonBytes(int status, byte[] body) {
        return new Reply(status, body, Map.of("Content-Type", "application/json"), null, false);
    }

    public static Reply text(int status, String body) {
        return new Reply(status, body, Map.of("Content-Type", "text/plain"));
    }

    public static Reply redirect(String location) {
        return new Reply(302, "", Map.of("Location", location));
    }

    public static Reply dropConnection() {
        return new Reply(-1, "", Map.of());
    }

    /**
     * Holds a response back until the test releases the latch, so a request stays in flight without any
     * waiting on time. The request is recorded before it is held.
     */
    public static Reply gated(Reply reply, CountDownLatch release) {
        return new Reply(reply.status, reply.body, reply.headers, release, false);
    }

    /**
     * A request that is never answered until the server closes; the client's own timeout ends it. The
     * request is recorded before it hangs.
     */
    public static Reply hang() {
        return new Reply(-1, new byte[0], Map.of(), null, true);
    }

    /** Queue responses for a path; the last one repeats once the queue is drained. */
    public synchronized StubServer on(String path, Reply... queued) {
        Deque<Reply> deque = replies.computeIfAbsent(path, k -> new ArrayDeque<>());
        Collections.addAll(deque, queued);
        return this;
    }

    /** Replace every queued and repeating response of a path with these, whatever was queued before. */
    public synchronized StubServer set(String path, Reply... replacements) {
        replies.remove(path);
        lastReply.remove(path);
        return on(path, replacements);
    }

    public List<Recorded> requests() {
        synchronized (requests) {
            return new ArrayList<>(requests);
        }
    }

    /**
     * Blocks until at least this many requests to a path have been recorded, so a test never reads the
     * count before a request that is still on its way has arrived. The bound only stops a broken test
     * from hanging.
     *
     * @param path  the path
     * @param count how many requests to wait for
     * @return true if that many arrived
     */
    public boolean awaitRequestsTo(String path, int count) {
        synchronized (requests) {
            for (int guard = 0; requestsTo(path).size() < count; guard++) {
                if (guard >= HANG_GUARD_SECONDS) {
                    return false;
                }
                try {
                    requests.wait(1000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return true;
        }
    }

    public List<Recorded> requestsTo(String path) {
        List<Recorded> result = new ArrayList<>();
        for (Recorded r : requests()) {
            if (r.path.equals(path)) {
                result.add(r);
            }
        }
        return result;
    }

    private synchronized Reply next(String path) {
        Deque<Reply> deque = replies.get(path);
        if (deque != null && !deque.isEmpty()) {
            Reply reply = deque.poll();
            lastReply.put(path, reply);
            return reply;
        }
        Reply last = lastReply.get(path);
        return last != null ? last : json(404, "{\"error\":{\"code\":\"NOT_STUBBED\",\"message\":\"" + path + "\"}}");
    }

    private void handle(HttpExchange exchange) throws IOException {
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String path = exchange.getRequestURI().getPath();
        Map<String, List<String>> headers = new HashMap<>(exchange.getRequestHeaders());
        synchronized (requests) {
            requests.add(new Recorded(exchange.getRequestMethod(), path, body, headers,
                    exchange.getRequestURI().getRawQuery()));
            requests.notifyAll();
        }

        Reply reply = next(path);
        awaitEvent(reply.hang ? closed : reply.gate);
        if (reply.status < 0) {
            exchange.close();
            return;
        }
        byte[] bytes = reply.body;
        reply.headers.forEach((k, v) -> exchange.getResponseHeaders().add(k, v));
        exchange.sendResponseHeaders(reply.status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        }
        exchange.close();
    }

    // The bound only stops a broken test from hanging; no test waits for time to pass here
    private static void awaitEvent(CountDownLatch latch) {
        if (latch == null) {
            return;
        }
        try {
            latch.await(HANG_GUARD_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public void close() {
        closed.countDown();
        server.stop(0);
        executor.shutdownNow();
    }
}
