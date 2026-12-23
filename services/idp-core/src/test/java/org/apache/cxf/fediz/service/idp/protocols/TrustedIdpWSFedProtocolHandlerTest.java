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

import java.net.URL;
import java.util.Collections;
import java.util.List;

import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.domain.TrustedIdp;
import org.apache.cxf.helpers.DOMUtils;
import org.apache.cxf.ws.security.tokenstore.SecurityToken;
import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.crypto.CryptoFactory;
import org.apache.wss4j.common.saml.SAMLCallback;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.saml.bean.AudienceRestrictionBean;
import org.apache.wss4j.common.saml.bean.AuthenticationStatementBean;
import org.apache.wss4j.common.saml.bean.ConditionsBean;
import org.apache.wss4j.common.saml.bean.SubjectBean;
import org.apache.wss4j.common.saml.bean.Version;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.apache.wss4j.common.util.DOM2Writer;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class TrustedIdpWSFedProtocolHandlerTest {

    private static final String REALM_A = "urn:org:apache:cxf:fediz:idp:realm-A";
    private static final String REALM_B = "urn:org:apache:cxf:fediz:idp:realm-B";
    private static final String UNSOLICITED = "Unsolicited response from the trusted IdP";
    private static final String WRONG_AUDIENCE = "The token of the trusted IdP was not issued for this IdP";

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

    @Test
    public void testTokenForThisIdp() throws Exception {
        assertEquals("alice", signIn(Collections.singletonList(REALM_A)));
        assertEquals("alice", signIn(List.of("https://app.example.com/", REALM_A)));
    }

    /**
     * A token that the trusted IdP issued for another application must not be accepted
     */
    @Test
    public void testTokenForAnotherAudienceIsRejected() {
        for (String audience : new String[] {"https://app.example.com/", REALM_A + "2", REALM_A + "/", REALM_B}) {
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> signIn(Collections.singletonList(audience)), audience);
            assertEquals(WRONG_AUDIENCE, ex.getMessage());
        }
    }

    @Test
    public void testTokenWithoutAudienceIsRejected() {
        IllegalStateException ex =
            assertThrows(IllegalStateException.class, () -> signIn(Collections.emptyList()));
        assertEquals(WRONG_AUDIENCE, ex.getMessage());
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

    /**
     * Sign in with a valid token of the trusted IdP for these audiences, and return the user name
     */
    private static String signIn(List<String> audiences) throws Exception {
        MockRequestContext context = newResponseContext();
        context.getFlowScope().put(IdpConstants.SIGNIN_PARAMS_RESTORED, Boolean.TRUE);
        context.getFlowScope().put(FederationConstants.PARAM_RESULT, createResponse(audiences));

        Idp idp = new Idp();
        idp.setRealm(REALM_A);
        idp.setIdpUrl(new URL("https://idp.example.com/fediz-idp/federation"));
        TrustedIdp trustedIdp = new TrustedIdp();
        trustedIdp.setRealm(REALM_B);
        trustedIdp.setName("Realm B");
        trustedIdp.setCertificate("realma.cert");

        TrustedIdpWSFedProtocolHandler handler = new TrustedIdpWSFedProtocolHandler();
        try {
            SecurityToken token = handler.mapSignInResponse(context, idp, trustedIdp);
            return new SamlAssertionWrapper(token.getToken()).getSaml2().getSubject().getNameID().getValue();
        } finally {
            handler.getReplayCache().close();
        }
    }

    private static String createResponse(List<String> audiences) throws Exception {
        SAMLCallback callback = new SAMLCallback();
        callback.setSamlVersion(Version.SAML_20);
        callback.setIssuer("STS Realm B");
        callback.setSubject(new SubjectBean("alice", "", SAML2Constants.CONF_BEARER));
        ConditionsBean conditions = new ConditionsBean();
        if (!audiences.isEmpty()) {
            AudienceRestrictionBean audienceRestriction = new AudienceRestrictionBean();
            audienceRestriction.setAudienceURIs(audiences);
            conditions.setAudienceRestrictions(Collections.singletonList(audienceRestriction));
        }
        callback.setConditions(conditions);
        AuthenticationStatementBean authnStatement = new AuthenticationStatementBean();
        authnStatement.setAuthenticationMethod("Password");
        callback.setAuthenticationStatementData(Collections.singletonList(authnStatement));

        Crypto crypto = CryptoFactory.getInstance("stsKeystoreA.properties");
        SamlAssertionWrapper assertion = new SamlAssertionWrapper(callback);
        assertion.signAssertion("realma", "realma", crypto, false);
        return "<RequestSecurityTokenResponse xmlns=\"http://docs.oasis-open.org/ws-sx/ws-trust/200512\">"
            + "<RequestedSecurityToken>"
            + DOM2Writer.nodeToString(assertion.toDOM(DOMUtils.newDocument()))
            + "</RequestedSecurityToken></RequestSecurityTokenResponse>";
    }

    private static MockRequestContext newResponseContext() {
        MockRequestContext context = new MockRequestContext();
        context.getFlowScope().put(IdpConstants.HOME_REALM, "urn:org:apache:cxf:fediz:idp:realm-B");
        context.getFlowScope().put(FederationConstants.PARAM_RESULT, "<RequestSecurityTokenResponse/>");
        return context;
    }
}
