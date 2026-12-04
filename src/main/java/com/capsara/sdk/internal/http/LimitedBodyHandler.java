package com.capsara.sdk.internal.http;

import java.io.ByteArrayOutputStream;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

/**
 * Reads a successful response body as bytes, counting them as they arrive. The moment the count passes the
 * limit the transfer is abandoned: nothing longer is ever buffered. An error response is read whole, so that
 * its body can still be reported.
 */
public final class LimitedBodyHandler implements HttpResponse.BodyHandler<byte[]> {

    private final long maxLength;

    /**
     * Creates a handler that accepts at most a given number of bytes.
     *
     * @param maxLength the largest 2xx body accepted, in bytes
     */
    public LimitedBodyHandler(long maxLength) {
        this.maxLength = maxLength;
    }

    /** A response body longer than the limit it was read under. */
    public static final class BodyTooLongException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        BodyTooLongException(long limit) {
            super("The response body is longer than " + limit + " bytes");
        }
    }

    @Override
    public HttpResponse.BodySubscriber<byte[]> apply(HttpResponse.ResponseInfo responseInfo) {
        int status = responseInfo.statusCode();
        return status >= 200 && status < 300
                ? new LimitedSubscriber(maxLength)
                : HttpResponse.BodySubscribers.ofByteArray();
    }

    private static final class LimitedSubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final long maxLength;
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream received = new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        private long count;

        LimitedSubscriber(long maxLength) {
            this.maxLength = maxLength;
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
                    result.completeExceptionally(new BodyTooLongException(maxLength));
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
