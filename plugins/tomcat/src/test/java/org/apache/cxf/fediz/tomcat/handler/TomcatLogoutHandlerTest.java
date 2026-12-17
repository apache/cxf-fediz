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

package org.apache.cxf.fediz.tomcat.handler;

import java.io.StringReader;

import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.apache.catalina.Session;
import org.apache.catalina.connector.Request;
import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.core.config.FedizConfigurator;
import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.tomcat.FederationAuthenticator;

import org.easymock.EasyMock;
import org.junit.jupiter.api.Test;

public class TomcatLogoutHandlerTest {

    private static final String CONFIG =
        "<FedizConfig>"
        + "<contextConfig name=\"ROOT\">"
        + "<audienceUris><audienceItem>https://localhost/secure</audienceItem></audienceUris>"
        + "<protocol xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\""
        + " xsi:type=\"federationProtocolType\" version=\"1.2\">"
        + "<realm>target realm</realm>"
        + "<issuer>https://localhost/idp</issuer>"
        + "</protocol>"
        + "</contextConfig>"
        + "</FedizConfig>";

    /**
     * An RP-initiated sign-out must end the local HTTP session, and not only remove the principal from it
     */
    @Test
    public void testSignoutInvalidatesSession() throws Exception {
        FedizConfigurator configurator = new FedizConfigurator();
        configurator.loadConfig(new StringReader(CONFIG));
        FedizContext config = configurator.getFedizContext("ROOT");

        Session session = EasyMock.createMock(Session.class);
        session.removeNote(FederationAuthenticator.FEDERATION_NOTE);
        EasyMock.expectLastCall();
        session.setPrincipal(null);
        EasyMock.expectLastCall();

        HttpSession httpSession = EasyMock.createMock(HttpSession.class);
        httpSession.invalidate();
        EasyMock.expectLastCall();

        Request request = EasyMock.createNiceMock(Request.class);
        EasyMock.expect(request.getParameter(FederationConstants.PARAM_ACTION))
            .andReturn(FederationConstants.ACTION_SIGNOUT).anyTimes();
        EasyMock.expect(request.getSessionInternal(false)).andReturn(session).anyTimes();
        EasyMock.expect(request.getSessionInternal()).andReturn(session).anyTimes();
        EasyMock.expect(request.getSession(false)).andReturn(httpSession).anyTimes();
        EasyMock.expect(request.getRequestURL())
            .andReturn(new StringBuffer("https://localhost/secure/page")).anyTimes();
        EasyMock.expect(request.getRequestURI()).andReturn("/secure/page").anyTimes();
        EasyMock.expect(request.getContextPath()).andReturn("/secure").anyTimes();

        HttpServletResponse response = EasyMock.createMock(HttpServletResponse.class);
        response.sendRedirect(EasyMock.startsWith("https://localhost/idp?wa=wsignout1.0"));
        EasyMock.expectLastCall();

        EasyMock.replay(session, httpSession, request, response);

        TomcatLogoutHandler handler = new TomcatLogoutHandler(config, "/secure", request);
        handler.handleRequest(request, response);

        EasyMock.verify(session, httpSession, response);
    }
}
