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
package org.apache.cxf.fediz.jetty9;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;

import org.apache.cxf.fediz.core.processor.FedizResponse;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class FederationLoginServiceTest {

    private static FederationUserIdentity createUserIdentity(Instant expires) {
        FedizResponse response = new FedizResponse("alice", "issuer", Collections.emptyList(),
            Collections.emptyList(), null, null, expires, null, "token-id");
        return new FederationUserIdentity(null, null, null, response);
    }

    @Test
    public void testValidateTokenWithoutExpiry() {
        Assertions.assertTrue(new FederationLoginService().validate(createUserIdentity(null)));
    }

    @Test
    public void testValidateUnexpiredToken() {
        Instant expires = Instant.now().plus(1, ChronoUnit.HOURS);
        Assertions.assertTrue(new FederationLoginService().validate(createUserIdentity(expires)));
    }

    @Test
    public void testValidateExpiredToken() {
        Instant expires = Instant.now().minus(1, ChronoUnit.HOURS);
        Assertions.assertFalse(new FederationLoginService().validate(createUserIdentity(expires)));
    }
}
