package com.otilm.core.util;

import com.github.tomakehurst.wiremock.extension.Parameters;
import com.github.tomakehurst.wiremock.extension.ServeEventListener;
import com.github.tomakehurst.wiremock.http.Request;
import com.github.tomakehurst.wiremock.stubbing.ServeEvent;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Holds the connector's answer until the test releases it, so a competing write provably commits while the operation
 * waits on the connector. Register it with {@code LoopbackWireMock.options().extensions(gate)}.
 */
public final class WireMockResponseGate implements ServeEventListener {

    private static final String ANY_PATH = ".*";

    private volatile Predicate<Request> heldRequests;
    private volatile CountDownLatch release;
    private volatile boolean timedOut;
    private final Semaphore held = new Semaphore(0);

    public CountDownLatch hold() {
        return hold(ANY_PATH);
    }

    /** Holds only the answers to requests whose URL path matches, so the operation's earlier connector calls pass. */
    public CountDownLatch hold(String urlPathPattern) {
        Pattern heldPath = Pattern.compile(urlPathPattern);
        return hold(request -> heldPath.matcher(request.getUrl().split("\\?")[0]).matches());
    }

    /** Holds only the answers to the requests the predicate picks, so concurrent calls to the same path pass. */
    public CountDownLatch hold(Predicate<Request> requests) {
        heldRequests = requests;
        timedOut = false;
        held.drainPermits();
        release = new CountDownLatch(1);
        return release;
    }

    /** Waits until a response has taken the gate in place, so a later {@link #hold()} no longer releases it. */
    public void awaitHeld() throws InterruptedException {
        if (!held.tryAcquire(10, TimeUnit.SECONDS)) {
            throw new IllegalStateException("No response reached the gate");
        }
    }

    /** Whether a held answer went out once the gate's wait ran out, before the test released it. */
    public boolean timedOut() {
        return timedOut;
    }

    @Override
    public void beforeResponseSent(ServeEvent serveEvent, Parameters parameters) {
        CountDownLatch gate = release;
        if (gate == null || !heldRequests.test(serveEvent.getRequest())) {
            return;
        }
        held.release();
        try {
            if (!gate.await(10, TimeUnit.SECONDS)) {
                timedOut = true;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public String getName() {
        return "responseGate";
    }
}
