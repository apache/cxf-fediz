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
package org.apache.cxf.fediz.core.federation;

import java.io.File;
import java.net.URL;
import java.util.Collections;

import javax.security.auth.callback.CallbackHandler;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import org.apache.cxf.fediz.common.STSUtil;
import org.apache.cxf.fediz.common.SecurityTestUtil;
import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.core.KeystoreCallbackHandler;
import org.apache.cxf.fediz.core.RequestState;
import org.apache.cxf.fediz.core.SAML2CallbackHandler;
import org.apache.cxf.fediz.core.config.FedizConfigurator;
import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.crypto.CryptoFactory;
import org.apache.wss4j.common.ext.WSPasswordCallback;
import org.apache.wss4j.common.saml.SAMLCallback;
import org.apache.wss4j.common.saml.SAMLUtil;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.saml.bean.AudienceRestrictionBean;
import org.apache.wss4j.common.saml.bean.ConditionsBean;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.apache.wss4j.common.util.DOM2Writer;
import org.apache.wss4j.common.util.XMLUtils;

import org.easymock.EasyMock;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Check that a WS-Federation sign-in response is only accepted if the received wctx matches a
 * request state saved in the session when the sign-in request was created (login CSRF protection).
 */
public class SigninHandlerRequestStateTest {

    private static final String TEST_AUDIENCE = "https://localhost/fedizhelloworld";
    private static final String TEST_REQUEST_URL = "https://localhost/fedizhelloworld/";
    private static final String CONTEXT = "saved-wctx";
    private static final String STATE_KEY = FederationConstants.SESSION_SAVED_REQUEST_STATE_PREFIX + CONTEXT;

    private static Crypto crypto;
    private static CallbackHandler cbPasswordHandler;
    private static FedizContext config;

    @BeforeAll
    public static void init() throws Exception {
        crypto = CryptoFactory.getInstance("signature.properties");
        cbPasswordHandler = new KeystoreCallbackHandler();
        FedizConfigurator configurator = new FedizConfigurator();
        URL resource = Thread.currentThread().getContextClassLoader().getResource("fediz_test_config_aud.xml");
        configurator.loadConfig(new File(resource.toURI()));
        config = configurator.getFedizContext("AUD1");
    }

    @AfterAll
    public static void cleanup() {
        SecurityTestUtil.cleanup();
    }

    @Test
    public void testMatchingRequestStateAccepted() throws Exception {
        RequestState requestState = new RequestState();
        requestState.setState(CONTEXT);
        HttpSession session = EasyMock.createMock(HttpSession.class);
        EasyMock.expect(session.getAttribute(STATE_KEY)).andReturn(requestState);
        session.removeAttribute(STATE_KEY);
        EasyMock.expectLastCall();
        EasyMock.replay(session);

        Assertions.assertNotNull(new TestSigninHandler(config).handleRequest(createRequest(CONTEXT, session),
            EasyMock.createMock(HttpServletResponse.class)));
        // The saved state is consumed
        EasyMock.verify(session);
    }

    @Test
    public void testUnknownContextRejected() throws Exception {
        HttpSession session = EasyMock.createNiceMock(HttpSession.class);
        EasyMock.expect(session.getAttribute(FederationConstants.SESSION_SAVED_REQUEST_STATE_PREFIX + "attacker-wctx"))
            .andReturn(null);
        EasyMock.replay(session);

        Assertions.assertNull(new TestSigninHandler(config).handleRequest(createRequest("attacker-wctx", session),
            EasyMock.createMock(HttpServletResponse.class)));
    }

    @Test
    public void testNoSessionRejected() throws Exception {
        Assertions.assertNull(new TestSigninHandler(config).handleRequest(createRequest(CONTEXT, null),
            EasyMock.createMock(HttpServletResponse.class)));
    }

    private static HttpServletRequest createRequest(String wctx, HttpSession session) throws Exception {
        HttpServletRequest req = EasyMock.createNiceMock(HttpServletRequest.class);
        EasyMock.expect(req.getMethod()).andReturn("POST").anyTimes();
        EasyMock.expect(req.getRequestURL()).andReturn(new StringBuffer(TEST_REQUEST_URL)).anyTimes();
        EasyMock.expect(req.getParameter(FederationConstants.PARAM_RESULT)).andReturn(createToken()).anyTimes();
        EasyMock.expect(req.getParameter(FederationConstants.PARAM_ACTION))
            .andReturn(FederationConstants.ACTION_SIGNIN).anyTimes();
        EasyMock.expect(req.getParameter(FederationConstants.PARAM_CONTEXT)).andReturn(wctx).anyTimes();
        EasyMock.expect(req.getSession(false)).andReturn(session).anyTimes();
        EasyMock.replay(req);
        return req;
    }

    private static String createToken() throws Exception {
        SAML2CallbackHandler callbackHandler = new SAML2CallbackHandler();
        callbackHandler.setStatement(SAML2CallbackHandler.Statement.ATTR);
        callbackHandler.setConfirmationMethod(SAML2Constants.CONF_BEARER);
        callbackHandler.setIssuer("FedizSTSIssuer");
        callbackHandler.setSubjectName("alice");
        ConditionsBean cp = new ConditionsBean();
        AudienceRestrictionBean audienceRestriction = new AudienceRestrictionBean();
        audienceRestriction.getAudienceURIs().add(TEST_AUDIENCE);
        cp.setAudienceRestrictions(Collections.singletonList(audienceRestriction));
        callbackHandler.setConditions(cp);

        SAMLCallback samlCallback = new SAMLCallback();
        SAMLUtil.doSAMLCallback(callbackHandler, samlCallback);
        SamlAssertionWrapper assertion = new SamlAssertionWrapper(samlCallback);

        WSPasswordCallback[] cb = {new WSPasswordCallback("mystskey", WSPasswordCallback.SIGNATURE)};
        cbPasswordHandler.handle(cb);
        assertion.signAssertion("mystskey", cb[0].getPassword(), crypto, false);

        Document doc = STSUtil.toSOAPPart(STSUtil.SAMPLE_RSTR_COLL_MSG);
        Element token = assertion.toDOM(doc);
        Element e = XMLUtils.findElement(doc, "RequestedSecurityToken", FederationConstants.WS_TRUST_13_NS);
        e.appendChild(token);
        return DOM2Writer.nodeToString(doc);
    }
}
