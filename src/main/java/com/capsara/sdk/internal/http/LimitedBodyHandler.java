package com.capsara.sdk.internal.http;

import java.io.ByteArrayOutputStream;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

/**
 * Reads a successful response body as bytes, counting them as they arrive. The moment the count passes the
 * limit the transfer is abandoned: nothing longer is ever buffered. An error response from blob storage is
 * read whole, so that its body can still be reported; an answer from the Capsara API is read under
 * {@link #API_BODY_LIMIT} whatever its status.
 */
public final class LimitedBodyHandler implements HttpResponse.BodyHandler<byte[]> {

    /** The largest body of any answer from the Capsara API, success or error, in bytes. */
    public static final long API_BODY_LIMIT = 4194304;

    /** The message of the INVALID_RESPONSE for an API answer whose body passes {@link #API_BODY_LIMIT}. */
    public static final String API_BODY_TOO_LARGE_MESSAGE = "The server's response is larger than 4194304 bytes.";

    private final long maxLength;
    private final boolean everyStatus;

    /**
     * Creates a handler that accepts at most a given number of bytes.
     *
     * @param maxLength the largest 2xx body accepted, in bytes
     */
    public LimitedBodyHandler(long maxLength) {
        this(maxLength, false);
    }

    private LimitedBodyHandler(long maxLength, boolean everyStatus) {
        this.maxLength = maxLength;
        this.everyStatus = everyStatus;
    }

    /**
     * The handler for an answer from the Capsara API: the body of every status is read under
     * {@link #API_BODY_LIMIT}, and one that passes it fails with {@link ApiBodyTooLargeException}.
     *
     * @return the handler
     */
    public static HttpResponse.BodyHandler<byte[]> forApi() {
        return new LimitedBodyHandler(API_BODY_LIMIT, true);
    }

    /**
     * The handler for an answer from the Capsara API read as UTF-8 text, under the same limit as
     * {@link #forApi()}.
     *
     * @return the handler
     */
    public static HttpResponse.BodyHandler<String> forApiText() {
        HttpResponse.BodyHandler<byte[]> bytes = forApi();
        return info -> HttpResponse.BodySubscribers.mapping(bytes.apply(info),
                body -> new String(body, StandardCharsets.UTF_8));
    }

    /**
     * Whether a failure is an API answer whose body passed {@link #API_BODY_LIMIT}.
     *
     * @param failure the failure, possibly wrapped
     * @return true when it, or one of its causes, is an {@link ApiBodyTooLargeException}
     */
    public static boolean isApiBodyTooLarge(Throwable failure) {
        for (Throwable t = failure; t != null && t != t.getCause(); t = t.getCause()) {
            if (t instanceof ApiBodyTooLargeException) {
                return true;
            }
        }
        return false;
    }

    /**
     * The parsed error an API answer past {@link #API_BODY_LIMIT} is reported as: INVALID_RESPONSE, status 0,
     * no details.
     *
     * @return the error
     */
    public static ApiError apiBodyTooLargeError() {
        return new ApiError(0, "INVALID_RESPONSE", API_BODY_TOO_LARGE_MESSAGE, null, null, null, null, null);
    }

    /** A response body longer than the limit it was read under. */
    public static final class BodyTooLongException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        BodyTooLongException(long limit) {
            super("The response body is longer than " + limit + " bytes");
        }
    }

    /** An API answer whose body passed {@link #API_BODY_LIMIT}; the rest of it was never read. */
    public static final class ApiBodyTooLargeException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ApiBodyTooLargeException(long limit) {
            super("The response body is longer than " + limit + " bytes");
        }
    }

    @Override
    public HttpResponse.BodySubscriber<byte[]> apply(HttpResponse.ResponseInfo responseInfo) {
        int status = responseInfo.statusCode();
        return everyStatus || (status >= 200 && status < 300)
                ? new LimitedSubscriber(maxLength, everyStatus)
                : HttpResponse.BodySubscribers.ofByteArray();
    }

    private static final class LimitedSubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final long maxLength;
        private final boolean api;
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream received = new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        private long count;

        LimitedSubscriber(long maxLength, boolean api) {
            this.maxLength = maxLength;
            this.api = api;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer buffer : buffers) {
                count += buffer.remaining();
                if (count > maxLength) {
                    subscription.cancel();
                    result.completeExceptionally(api
                            ? new ApiBodyTooLargeException(maxLength)
                            : new BodyTooLongException(maxLength));
                    return;
                }
                byte[] chunk = new byte[buffer.remaining()];
                buffer.get(chunk);
                received.write(chunk, 0, chunk.length);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            result.complete(received.toByteArray());
        }
    }
}
