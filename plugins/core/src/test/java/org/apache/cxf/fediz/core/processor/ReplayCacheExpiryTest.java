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

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.core.config.jaxb.ContextConfig;
import org.apache.wss4j.common.cache.ReplayCache;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Test for how long a token is kept in the replay cache.
 */
public class ReplayCacheExpiryTest {

    private static final Duration MAX_TTL = Duration.ofHours(3);

    @Test
    public void testTokenWithExpiry() throws Exception {
        Instant expires = Instant.now().plusSeconds(60L);
        assertEquals(expires, addToken(LimitedReplayCache.class, expires));
        assertEquals(expires, addToken(RecordingReplayCache.class, expires));
    }

    @Test
    public void testTokenWithoutExpiry() throws Exception {
        // It must be remembered for as long as possible
        Instant before = Instant.now();
        Instant expires = addToken(LimitedReplayCache.class, null);
        assertFalse(expires.isBefore(before.plus(MAX_TTL)));
        assertFalse(expires.isAfter(Instant.now().plus(MAX_TTL)));

        // The cache has no known limit, so it has to decide
        assertNull(addToken(RecordingReplayCache.class, null));
    }

    private static Instant addToken(Class<? extends RecordingReplayCache> replayCacheClass, Instant expires)
        throws Exception {
        ContextConfig config = new ContextConfig();
        config.setName("REPLAY_EXPIRY");
        config.setTokenReplayCache(replayCacheClass.getName());
        FedizContext context = new FedizContext(config);
        try {
            new FederationProcessorImpl().testForReplayAttack("token-1", context, expires);
            return ((RecordingReplayCache)context.getTokenReplayCache()).getExpiry("token-1");
        } finally {
            context.close();
        }
    }

    public static class RecordingReplayCache implements ReplayCache {
        private final Map<String, Instant> tokens = new HashMap<>();

        @Override
        public void add(String identifier) {
            tokens.put(identifier, null);
        }

        @Override
        public void add(String identifier, Instant expiry) {
            tokens.put(identifier, expiry);
        }

        @Override
        public boolean contains(String identifier) {
            return tokens.containsKey(identifier);
        }

        @Override
        public void close() {
            // nothing to close
        }

        Instant getExpiry(String identifier) {
            return tokens.get(identifier);
        }
    }

    public static class LimitedReplayCache extends RecordingReplayCache {
        @Override
        public Duration getMaxTTL() {
            return MAX_TTL;
        }
    }
}
