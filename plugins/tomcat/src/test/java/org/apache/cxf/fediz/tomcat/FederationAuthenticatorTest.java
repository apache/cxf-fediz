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

package org.apache.cxf.fediz.tomcat;

import java.time.Instant;
import java.util.Collections;

import javax.servlet.http.HttpSession;

import org.apache.catalina.Session;
import org.apache.catalina.connector.Request;
import org.apache.cxf.fediz.core.processor.FedizResponse;

import org.easymock.EasyMock;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class FederationAuthenticatorTest {

    /**
     * Session notes are not serialized, so the FedizResponse note can be missing although the session has a
     * principal (e.g. after session replication). The token must then be treated as invalid, not cause an NPE.
     */
    @Test
    public void testValidateTokenWithoutFederationNote() {
        Session session = EasyMock.createMock(Session.class);
        EasyMock.expect(session.getNote(FederationAuthenticator.FEDERATION_NOTE)).andReturn(null);
        session.setPrincipal(null);
        EasyMock.expectLastCall();

        HttpSession httpSession = EasyMock.createMock(HttpSession.class);
        httpSession.removeAttribute(FederationAuthenticator.SECURITY_TOKEN);
        EasyMock.expectLastCall();

        Request request = EasyMock.createMock(Request.class);
        EasyMock.expect(request.getSessionInternal()).andReturn(session);
        EasyMock.expect(request.getSession()).andReturn(httpSession).anyTimes();
        EasyMock.replay(session, httpSession, request);

        Assertions.assertFalse(new FederationAuthenticator().validateToken(request, null, null));
        EasyMock.verify(session, httpSession, request);
    }

    @Test
    public void testValidateTokenNotExpired() {
        FedizResponse fedizResponse = new FedizResponse("alice", "issuer", Collections.emptyList(),
            Collections.emptyList(), "audience", Instant.now(), Instant.now().plusSeconds(300), null, "id");

        Session session = EasyMock.createMock(Session.class);
        EasyMock.expect(session.getNote(FederationAuthenticator.FEDERATION_NOTE)).andReturn(fedizResponse);

        Request request = EasyMock.createMock(Request.class);
        EasyMock.expect(request.getSessionInternal()).andReturn(session);
        EasyMock.replay(session, request);

        Assertions.assertTrue(new FederationAuthenticator().validateToken(request, null, null));
        EasyMock.verify(session, request);
    }

    /**
     * The saved request URI is used as a redirect target after sign-in, so it must not be a protocol-relative
     * URL pointing to another host (e.g. a request to "//evil.example.com/" at the ROOT context)
     */
    @Test
    public void testSafeRedirectPath() {
        assertSafeRedirectPath("/evil.example.com/x", "//evil.example.com/x");
        assertSafeRedirectPath("/evil.example.com/", "///evil.example.com/");
        assertSafeRedirectPath("/evil.example.com", "/\\evil.example.com");
        assertSafeRedirectPath("/evil.example.com", "\\/evil.example.com");
        assertSafeRedirectPath("/", "//");

        assertSafeRedirectPath("/", "/");
        assertSafeRedirectPath("/app/page", "/app/page");
        assertSafeRedirectPath("/app//page", "/app//page");
        Assertions.assertNull(FederationAuthenticator.getSafeRedirectPath(null));
    }

    private static void assertSafeRedirectPath(String expected, String uri) {
        Assertions.assertEquals(expected, FederationAuthenticator.getSafeRedirectPath(uri), uri);
    }
}
