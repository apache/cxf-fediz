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
package org.apache.cxf.fediz.service.idp.protocols;

import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.domain.TrustedIdp;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class TrustedIdpWSFedProtocolHandlerTest {

    private static final String UNSOLICITED = "Unsolicited response from the trusted IdP";

    /**
     * A response from a trusted IdP that does not belong to a sign-in started by this IdP in this session
     * (no sign-in parameters were restored for its wctx) must be rejected before the token is processed
     */
    @Test
    public void testUnsolicitedResponseIsRejected() {
        MockRequestContext context = newResponseContext();

        IllegalStateException ex = assertThrows(IllegalStateException.class,
            () -> new TrustedIdpWSFedProtocolHandler().mapSignInResponse(context, new Idp(), new TrustedIdp()));
        assertEquals(UNSOLICITED, ex.getMessage());
    }

    @Test
    public void testSolicitedResponseGetsPastTheCheck() {
        MockRequestContext context = newResponseContext();
        context.getFlowScope().put(IdpConstants.SIGNIN_PARAMS_RESTORED, Boolean.TRUE);

        // The response is then processed (and fails here, as the trusted IdP is not configured)
        IllegalStateException ex = assertThrows(IllegalStateException.class,
            () -> new TrustedIdpWSFedProtocolHandler().mapSignInResponse(context, new Idp(), new TrustedIdp()));
        assertNotEquals(UNSOLICITED, ex.getMessage());
    }

    /**
     * The replay cache must outlive a single response
     */
    @Test
    public void testReplayCacheIsLongLived() throws Exception {
        TrustedIdpWSFedProtocolHandler handler = new TrustedIdpWSFedProtocolHandler();
        try {
            assertSame(handler.getReplayCache(), handler.getReplayCache());
        } finally {
            handler.getReplayCache().close();
        }
    }

    private static MockRequestContext newResponseContext() {
        MockRequestContext context = new MockRequestContext();
        context.getFlowScope().put(IdpConstants.HOME_REALM, "urn:org:apache:cxf:fediz:idp:realm-B");
        context.getFlowScope().put(FederationConstants.PARAM_RESULT, "<RequestSecurityTokenResponse/>");
        return context;
    }
}
