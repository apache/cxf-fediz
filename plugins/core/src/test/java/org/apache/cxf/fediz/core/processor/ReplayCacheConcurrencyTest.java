/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.cxf.fediz.core.processor;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.core.config.jaxb.ContextConfig;
import org.apache.cxf.fediz.core.exception.ProcessingException;
import org.apache.cxf.fediz.core.exception.ProcessingException.TYPE;
import org.apache.wss4j.common.cache.ReplayCache;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * Concurrent requests must not be able to get the same token past the replay cache.
 */
public class ReplayCacheConcurrencyTest {

    private static final long DELAY_MS = 300L;

    @Test
    public void testConcurrentReplayIsDetected() throws Exception {
        FedizContext context = createContext(SlowContainsReplayCache.class);
        FederationProcessorImpl processor = new FederationProcessorImpl();
        Instant expires = Instant.now().plusSeconds(60L);

        int threads = 2;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger replays = new AtomicInteger();
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(executor.submit(() -> {
                    start.await();
                    try {
                        processor.testForReplayAttack("token-1", context, expires);
                        accepted.incrementAndGet();
                    } catch (ProcessingException ex) {
                        assertEquals(TYPE.TOKEN_REPLAY, ex.getType());
                        replays.incrementAndGet();
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> future : futures) {
                future.get(10L, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
            context.close();
        }

        assertEquals(1, accepted.get(), "the token must be accepted exactly once");
        assertEquals(1, replays.get(), "the second use of the token must be detected as a replay");
    }

    @Test
    public void testReplayCacheIsCreatedOnce() throws Exception {
        SlowCreatedReplayCache.INSTANCES.set(0);
        FedizContext context = createContext(SlowCreatedReplayCache.class);

        int threads = 4;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<ReplayCache>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(executor.submit(() -> {
                    start.await();
                    return context.getTokenReplayCache();
                }));
            }
            start.countDown();
            ReplayCache first = futures.get(0).get(10L, TimeUnit.SECONDS);
            for (Future<ReplayCache> future : futures) {
                assertSame(first, future.get(10L, TimeUnit.SECONDS));
            }
        } finally {
            executor.shutdownNow();
            context.close();
        }

        assertEquals(1, SlowCreatedReplayCache.INSTANCES.get(), "only one replay cache must be created");
    }

    private static FedizContext createContext(Class<? extends ReplayCache> replayCacheClass) {
        ContextConfig config = new ContextConfig();
        config.setName("REPLAY_CONCURRENCY");
        config.setTokenReplayCache(replayCacheClass.getName());
        return new FedizContext(config);
    }

    private static void pause() {
        try {
            Thread.sleep(DELAY_MS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * A replay cache whose lookup is slow, to widen the window between the check and the add.
     */
    public static class SlowContainsReplayCache implements ReplayCache {
        private final Set<String> ids = ConcurrentHashMap.newKeySet();

        @Override
        public void add(String id) {
            ids.add(id);
        }

        @Override
        public void add(String id, Instant expiry) {
            ids.add(id);
        }

        @Override
        public boolean contains(String id) {
            boolean contains = ids.contains(id);
            pause();
            return contains;
        }

        @Override
        public void close() {
            ids.clear();
        }
    }

    /**
     * A replay cache that is slow to create, to widen the window of the lazy initialization.
     */
    public static class SlowCreatedReplayCache extends SlowContainsReplayCache {
        static final AtomicInteger INSTANCES = new AtomicInteger();

        public SlowCreatedReplayCache() {
            INSTANCES.incrementAndGet();
            pause();
        }

        @Override
        public boolean contains(String id) {
            return false;
        }
    }
}
