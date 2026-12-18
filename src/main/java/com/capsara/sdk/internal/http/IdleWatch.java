package com.capsara.sdk.internal.http;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Flow;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * An idle timeout for one attempt of a request: it fails the attempt when no bytes have moved for the timeout,
 * counting the request body as it is sent and the response body as it arrives. A transfer that keeps moving is
 * never cut off, however long it takes.
 */
final class IdleWatch implements HttpRetry.ExchangeTracker {

    private static final ScheduledExecutorService TIMER = timer();

    private final IdleClock clock;
    private volatile boolean expired;
    private volatile ScheduledFuture<?> check;
    private final Set<Flow.Subscription> reading = ConcurrentHashMap.newKeySet();
    private final Set<WatchedBody> sending = ConcurrentHashMap.newKeySet();
    private final Set<CompletableFuture<?>> exchanges = ConcurrentHashMap.newKeySet();

    IdleWatch(Duration idle) {
        this.clock = new IdleClock(nanosOf(idle), System.nanoTime());
    }

    /** A limit in nanoseconds; one too long for a long (some 292 years, a "forever") is the longest one. */
    private static long nanosOf(Duration idle) {
        try {
            return idle.toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    private static ScheduledExecutorService timer() {
        ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1, runnable -> {
            Thread thread = new Thread(runnable, "capsara-idle-timeout");
            thread.setDaemon(true);
            return thread;
        });
        executor.setRemoveOnCancelPolicy(true);
        return executor;
    }

    /** Records that bytes moved. */
    void touch() {
        clock.touch(System.nanoTime());
    }

    /**
     * Records an exchange the attempt started. When the attempt times out, every exchange it started is
     * cancelled, which aborts it and closes its connection; one started after that is cancelled at once.
     *
     * @param exchange the future the HTTP client returned for the exchange
     */
    @Override
    public void started(CompletableFuture<?> exchange) {
        exchanges.add(exchange);
        exchange.whenComplete((response, error) -> exchanges.remove(exchange));
        if (expired) {
            exchange.cancel(true);
        }
    }

    /**
     * The attempt's outcome, failed with a timeout when nothing moves for the idle time. Every exchange of the
     * attempt is aborted then, and the outcome is settled only once the attempt itself has ended, so whatever
     * waits on it (the concurrency permit among them) is let go only when the exchange is over.
     *
     * @param sent the attempt
     * @param <T>  response body type
     * @return the outcome
     */
    <T> CompletableFuture<HttpResponse<T>> guard(CompletableFuture<HttpResponse<T>> sent) {
        CompletableFuture<HttpResponse<T>> result = new CompletableFuture<>();
        touch();
        schedule(sent, clock.firstDelay());
        sent.whenComplete((response, error) -> {
            // The check holds the attempt, and through it the request body: it goes as soon as the attempt ends
            ScheduledFuture<?> pending = check;
            if (pending != null) {
                pending.cancel(false);
            }
            if (expired) {
                result.completeExceptionally(new HttpTimeoutException("request timed out"));
            } else if (error != null) {
                result.completeExceptionally(error);
            } else {
                result.complete(response);
            }
        });
        return result;
    }

    /** Whether a check of this watch is still waiting to run; none is once the attempt has ended. */
    boolean checkPending() {
        ScheduledFuture<?> pending = check;
        return pending != null && !pending.isDone();
    }

    private <T> void schedule(CompletableFuture<HttpResponse<T>> sent, long delayNanos) {
        long due = System.nanoTime() + delayNanos;
        check = TIMER.schedule(() -> {
            if (sent.isDone()) {
                return;
            }
            long next = clock.check(due, System.nanoTime());
            if (next == IdleClock.IDLE) {
                expired = true;
                exchanges.forEach(exchange -> exchange.cancel(true));
                // A body that is being sent fails, and one that is being read is abandoned: either closes its
                // exchange on a Java version whose client does not abort a cancelled exchange
                sending.forEach(WatchedBody::abort);
                reading.forEach(Flow.Subscription::cancel);
                sent.cancel(true);
            } else {
                schedule(sent, next);
            }
        }, delayNanos, TimeUnit.NANOSECONDS);
        if (sent.isDone()) {
            check.cancel(false);
        }
    }

    /**
     * A copy of the request with no deadline of its own, whose body counts as activity while it is sent.
     *
     * @param request the request
     * @return the copy
     */
    HttpRequest watched(HttpRequest request) {
        HttpRequest.BodyPublisher body = request.bodyPublisher().orElseGet(HttpRequest.BodyPublishers::noBody);
        // A retry is watched by its own watch only, never by the one of the attempt before it
        if (body instanceof WatchedPublisher) {
            body = ((WatchedPublisher) body).inner;
        }
        HttpRequest.Builder builder = HttpRequest.newBuilder(request.uri())
                .method(request.method(), new WatchedPublisher(body))
                .expectContinue(request.expectContinue());
        request.version().ifPresent(builder::version);
        request.headers().map().forEach((name, values) -> values.forEach(value -> builder.header(name, value)));
        return builder.build();
    }

    /**
     * The handler whose response counts as activity: the headers, then each piece of the body.
     *
     * @param handler the handler
     * @param <T>     response body type
     * @return the watched handler
     */
    <T> HttpResponse.BodyHandler<T> watched(HttpResponse.BodyHandler<T> handler) {
        return info -> {
            touch();
            return new WatchedSubscriber<>(handler.apply(info));
        };
    }

    /**
     * A request body that counts each piece handed to the transport. When the attempt times out while the body
     * is still being sent, the body fails with the timeout, which makes the client abort the exchange and close
     * its connection, whatever the Java version.
     */
    private final class WatchedPublisher implements HttpRequest.BodyPublisher {
        private final HttpRequest.BodyPublisher inner;

        WatchedPublisher(HttpRequest.BodyPublisher inner) {
            this.inner = inner;
        }

        @Override
        public long contentLength() {
            return inner.contentLength();
        }

        @Override
        public void subscribe(Flow.Subscriber<? super ByteBuffer> subscriber) {
            inner.subscribe(new WatchedBody(subscriber));
        }
    }

    /** One sending of a request body, which the watch can fail when the attempt times out. */
    private final class WatchedBody implements Flow.Subscriber<ByteBuffer> {
        private final Flow.Subscriber<? super ByteBuffer> downstream;
        private Flow.Subscription upstream;
        private boolean ended;

        WatchedBody(Flow.Subscriber<? super ByteBuffer> downstream) {
            this.downstream = downstream;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            synchronized (this) {
                upstream = subscription;
            }
            sending.add(this);
            downstream.onSubscribe(new Flow.Subscription() {
                @Override
                public void request(long n) {
                    subscription.request(n);
                }

                @Override
                public void cancel() {
                    sending.remove(WatchedBody.this);
                    subscription.cancel();
                }
            });
            if (expired) {
                abort();
            }
        }

        @Override
        public void onNext(ByteBuffer item) {
            synchronized (this) {
                if (ended) {
                    return;
                }
                touch();
                downstream.onNext(item);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            if (end()) {
                downstream.onError(throwable);
            }
        }

        @Override
        public void onComplete() {
            if (end()) {
                touch();
                downstream.onComplete();
            }
        }

        /** Marks the body ended; true only for the first end, so the transport hears of one end alone. */
        private boolean end() {
            synchronized (this) {
                if (ended) {
                    return false;
                }
                ended = true;
            }
            sending.remove(this);
            return true;
        }

        /** Stops the body and fails it with the timeout; a body that has not started is failed when it does. */
        void abort() {
            Flow.Subscription subscription;
            synchronized (this) {
                subscription = upstream;
            }
            if (subscription == null || !end()) {
                return;
            }
            subscription.cancel();
            downstream.onError(new HttpTimeoutException("request timed out"));
        }
    }

    /** A response body that counts each piece as it arrives. */
    private final class WatchedSubscriber<T> implements HttpResponse.BodySubscriber<T> {
        private final HttpResponse.BodySubscriber<T> inner;

        WatchedSubscriber(HttpResponse.BodySubscriber<T> inner) {
            this.inner = inner;
        }

        @Override
        public CompletionStage<T> getBody() {
            return inner.getBody();
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            reading.add(subscription);
            if (expired) {
                subscription.cancel();
            }
            inner.onSubscribe(subscription);
        }

        @Override
        public void onNext(List<ByteBuffer> item) {
            touch();
            inner.onNext(item);
        }

        @Override
        public void onError(Throwable throwable) {
            inner.onError(throwable);
        }

        @Override
        public void onComplete() {
            inner.onComplete();
        }
    }
}
