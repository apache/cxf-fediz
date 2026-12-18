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
package org.apache.cxf.fediz.service.oidc;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.util.Arrays;
import java.util.Collections;

import javax.ws.rs.core.MultivaluedHashMap;
import javax.ws.rs.core.MultivaluedMap;
import javax.ws.rs.core.SecurityContext;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import org.apache.cxf.fediz.core.Claim;
import org.apache.cxf.fediz.core.ClaimCollection;
import org.apache.cxf.fediz.core.ClaimTypes;
import org.apache.cxf.fediz.core.FedizPrincipal;
import org.apache.cxf.jaxrs.ext.MessageContext;
import org.apache.cxf.rs.security.oauth2.utils.OAuthConstants;
import org.apache.cxf.rs.security.oidc.common.IdToken;
import org.apache.wss4j.common.saml.OpenSAMLUtil;
import org.apache.wss4j.common.saml.SAMLCallback;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.saml.bean.AuthenticationStatementBean;
import org.apache.wss4j.common.saml.bean.SubjectBean;
import org.apache.wss4j.common.saml.bean.Version;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.joda.time.DateTime;
import org.springframework.mock.web.MockHttpServletRequest;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

public class FedizSubjectCreatorTest {

    private static Element samlToken;

    @BeforeAll
    public static void createSamlToken() throws Exception {
        OpenSAMLUtil.initSamlEngine();
        SAMLCallback callback = new SAMLCallback();
        callback.setSamlVersion(Version.SAML_20);
        callback.setIssuer("https://localhost/idp");
        callback.setSubject(new SubjectBean("alice", null, SAML2Constants.CONF_BEARER));
        AuthenticationStatementBean authnStatement = new AuthenticationStatementBean();
        authnStatement.setAuthenticationMethod("Password");
        authnStatement.setAuthenticationInstant(new DateTime());
        callback.setAuthenticationStatementData(Collections.singletonList(authnStatement));
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().newDocument();
        samlToken = new SamlAssertionWrapper(callback).toDOM(doc);
    }

    /**
     * The "openid" scope (which needs no consent by default) must not give the client the user's name or
     * email, also not when it asks for them with the "claims" parameter
     */
    @Test
    public void testNoProfileOrEmailClaimsWithOpenIdScope() {
        IdToken idToken = createIdToken(new FedizSubjectCreator(), "openid", null);
        assertEquals("alice", idToken.getPreferredUserName());
        assertNull(idToken.getGivenName());
        assertNull(idToken.getFamilyName());
        assertNull(idToken.getName());
        assertNull(idToken.getEmail());

        idToken = createIdToken(new FedizSubjectCreator(), "openid", "given_name family_name name email");
        assertNull(idToken.getGivenName());
        assertNull(idToken.getFamilyName());
        assertNull(idToken.getName());
        assertNull(idToken.getEmail());
    }

    @Test
    public void testProfileScope() {
        IdToken idToken = createIdToken(new FedizSubjectCreator(), "openid profile", null);
        assertEquals("Alice", idToken.getGivenName());
        assertEquals("Smith", idToken.getFamilyName());
        assertEquals("Alice Smith", idToken.getName());
        assertNull(idToken.getEmail());
    }

    @Test
    public void testEmailScope() {
        IdToken idToken = createIdToken(new FedizSubjectCreator(), "openid email", null);
        assertNull(idToken.getGivenName());
        assertNull(idToken.getFamilyName());
        assertNull(idToken.getName());
        assertEquals("alice@realma.org", idToken.getEmail());
    }

    @Test
    public void testAlwaysIncludeProfileClaims() {
        FedizSubjectCreator subjectCreator = new FedizSubjectCreator();
        subjectCreator.setAlwaysIncludeProfileClaims(true);
        IdToken idToken = createIdToken(subjectCreator, "openid", null);
        assertEquals("Alice", idToken.getGivenName());
        assertEquals("Smith", idToken.getFamilyName());
        assertEquals("Alice Smith", idToken.getName());
        assertEquals("alice@realma.org", idToken.getEmail());
    }

    private static IdToken createIdToken(FedizSubjectCreator subjectCreator, String scope, String claims) {
        subjectCreator.setIdTokenIssuer("accounts.fediz.com");

        ClaimCollection claimCollection = new ClaimCollection(Arrays.asList(
            claim(ClaimTypes.FIRSTNAME, "Alice"),
            claim(ClaimTypes.LASTNAME, "Smith"),
            claim(ClaimTypes.EMAILADDRESS, "alice@realma.org")));
        FedizPrincipal principal = proxy(FedizPrincipal.class, (method, args) -> {
            switch (method) {
            case "getName":
                return "alice";
            case "getClaims":
                return claimCollection;
            case "getLoginToken":
                return samlToken;
            case "getRoleClaims":
                return Collections.emptyList();
            default:
                return null;
            }
        });
        SecurityContext sc = proxy(SecurityContext.class, (method, args) ->
            "getUserPrincipal".equals(method) ? principal : null);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MessageContext mc = proxy(MessageContext.class, (method, args) -> {
            switch (method) {
            case "getSecurityContext":
                return sc;
            case "getHttpServletRequest":
                return request;
            default:
                return null;
            }
        });

        MultivaluedMap<String, String> params = new MultivaluedHashMap<>();
        params.putSingle(OAuthConstants.SCOPE, scope);
        if (claims != null) {
            params.putSingle("claims", claims);
        }
        return subjectCreator.createUserSubject(mc, params).getIdToken();
    }

    private static Claim claim(URI type, String value) {
        Claim claim = new Claim();
        claim.setClaimType(type);
        claim.setValue(value);
        return claim;
    }

    private interface Handler {
        Object invoke(String method, Object[] args);
    }

    private static <T> T proxy(Class<T> type, Handler handler) {
        return type.cast(Proxy.newProxyInstance(FedizSubjectCreatorTest.class.getClassLoader(),
            new Class<?>[] {type}, (p, method, args) -> handler.invoke(method.getName(), args)));
    }
}
