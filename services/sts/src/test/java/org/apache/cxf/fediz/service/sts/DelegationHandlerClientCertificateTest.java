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
package org.apache.cxf.fediz.service.sts;

import java.io.InputStream;
import java.io.StringReader;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import javax.security.auth.x500.X500Principal;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import org.apache.cxf.helpers.DOMUtils;
import org.apache.cxf.security.transport.TLSSessionInfo;
import org.apache.cxf.staxutils.StaxUtils;
import org.apache.cxf.sts.request.ReceivedToken;
import org.apache.cxf.sts.request.ReceivedToken.STATE;
import org.apache.cxf.sts.token.delegation.TokenDelegationParameters;
import org.apache.wss4j.dom.WSConstants;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * Tests the TLS client certificate requirement of the Fediz delegation handlers.
 */
public class DelegationHandlerClientCertificateTest {

    @Test
    public void testX509DelegationRequiresClientCertificateByDefault() throws Exception {
        FedizX509DelegationHandler handler = new FedizX509DelegationHandler();
        Assertions.assertTrue(handler.isRequireClientCertificate());

        Assertions.assertFalse(
            handler.isDelegationAllowed(createParameters(new HashMap<>())).isDelegationAllowed());
    }

    @Test
    public void testX509DelegationAllowedWithClientCertificate() throws Exception {
        FedizX509DelegationHandler handler = new FedizX509DelegationHandler();

        Map<String, Object> messageContext = new HashMap<>();
        messageContext.put(TLSSessionInfo.class.getName(),
            new TLSSessionInfo("TLS_AES_128_GCM_SHA256", null, new Certificate[] {new DummyCertificate()}));

        Assertions.assertTrue(
            handler.isDelegationAllowed(createParameters(messageContext)).isDelegationAllowed());
    }

    @Test
    public void testX509DelegationWithoutClientCertificateRequirement() throws Exception {
        FedizX509DelegationHandler handler = new FedizX509DelegationHandler();
        handler.setRequireClientCertificate(false);

        Assertions.assertTrue(
            handler.isDelegationAllowed(createParameters(new HashMap<>())).isDelegationAllowed());
    }

    @Test
    public void testSAMLDelegationRequiresClientCertificateByDefault() throws Exception {
        FedizSAMLDelegationHandler handler = new FedizSAMLDelegationHandler();
        Assertions.assertTrue(handler.isRequireClientCertificate());

        // Rejected before the token is even looked at
        Assertions.assertFalse(
            handler.isDelegationAllowed(createParameters(new HashMap<>())).isDelegationAllowed());
    }

    @Test
    public void testX509DelegationAllowedSubjects() throws Exception {
        FedizX509DelegationHandler handler = new FedizX509DelegationHandler();
        // Formatting differences must not matter
        handler.setAllowedClientCertificateSubjects(Collections.singletonList("cn=LOCALHOST"));

        Assertions.assertTrue(
            handler.isDelegationAllowed(createParameters(createContext("idpcert"))).isDelegationAllowed());
        Assertions.assertFalse(
            handler.isDelegationAllowed(createParameters(createContext("alice"))).isDelegationAllowed());
        // Only the certificate of the caller counts, not the rest of the chain
        Assertions.assertFalse(
            handler.isDelegationAllowed(createParameters(createContext("alice", "idpcert"))).isDelegationAllowed());
        Assertions.assertFalse(
            handler.isDelegationAllowed(createParameters(new HashMap<>())).isDelegationAllowed());

        // The list also applies if a client certificate is not required otherwise
        handler.setRequireClientCertificate(false);
        Assertions.assertFalse(
            handler.isDelegationAllowed(createParameters(new HashMap<>())).isDelegationAllowed());

        // An empty list allows nobody
        handler.setAllowedClientCertificateSubjects(Collections.emptyList());
        Assertions.assertFalse(
            handler.isDelegationAllowed(createParameters(createContext("idpcert"))).isDelegationAllowed());
    }

    @Test
    public void testSAMLDelegationAllowedSubjects() throws Exception {
        FedizSAMLDelegationHandler handler = new FedizSAMLDelegationHandler();
        Assertions.assertTrue(
            handler.isDelegationAllowed(createSAMLParameters(createContext("alice"))).isDelegationAllowed());

        handler.setAllowedClientCertificateSubjects(Collections.singletonList("CN=localhost"));
        Assertions.assertTrue(
            handler.isDelegationAllowed(createSAMLParameters(createContext("idpcert"))).isDelegationAllowed());
        Assertions.assertFalse(
            handler.isDelegationAllowed(createSAMLParameters(createContext("alice"))).isDelegationAllowed());
    }

    @Test
    public void testInvalidAllowedSubject() {
        FedizX509DelegationHandler handler = new FedizX509DelegationHandler();
        Assertions.assertThrows(IllegalArgumentException.class,
            () -> handler.setAllowedClientCertificateSubjects(Collections.singletonList("not a DN")));
    }

    private static Map<String, Object> createContext(String... aliases) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream in = DelegationHandlerClientCertificateTest.class.getResourceAsStream("/ststrust.jks")) {
            keyStore.load(in, "storepass".toCharArray());
        }
        Certificate[] certificates = new Certificate[aliases.length];
        for (int i = 0; i < aliases.length; i++) {
            certificates[i] = keyStore.getCertificate(aliases[i]);
            Assertions.assertNotNull(certificates[i]);
        }
        Map<String, Object> messageContext = new HashMap<>();
        messageContext.put(TLSSessionInfo.class.getName(),
            new TLSSessionInfo("TLS_AES_128_GCM_SHA256", null, certificates));
        return messageContext;
    }

    private static TokenDelegationParameters createSAMLParameters(Map<String, Object> messageContext)
        throws Exception {
        String assertion = "<saml2:Assertion xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_1\""
            + " IssueInstant=\"2026-01-01T00:00:00Z\" Version=\"2.0\"><saml2:Issuer>sts</saml2:Issuer>"
            + "<saml2:Subject><saml2:NameID>bob</saml2:NameID><saml2:SubjectConfirmation"
            + " Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"/></saml2:Subject></saml2:Assertion>";
        ReceivedToken token =
            new ReceivedToken(StaxUtils.read(new StringReader(assertion)).getDocumentElement());
        token.setState(STATE.VALID);
        token.setPrincipal(new X500Principal("CN=bob"));

        TokenDelegationParameters parameters = new TokenDelegationParameters();
        parameters.setToken(token);
        parameters.setMessageContext(messageContext);
        return parameters;
    }

    private static TokenDelegationParameters createParameters(Map<String, Object> messageContext)
        throws Exception {
        Document doc = DOMUtils.createDocument();
        Element x509Data = doc.createElementNS(WSConstants.SIG_NS, "ds:" + WSConstants.X509_DATA_LN);
        ReceivedToken token = new ReceivedToken(x509Data);
        token.setState(STATE.VALID);
        token.setPrincipal(new X500Principal("CN=alice"));

        TokenDelegationParameters parameters = new TokenDelegationParameters();
        parameters.setToken(token);
        parameters.setMessageContext(messageContext);
        return parameters;
    }

    private static final class DummyCertificate extends Certificate {
        DummyCertificate() {
            super("X.509");
        }

        @Override
        public byte[] getEncoded() {
            return new byte[0];
        }

        @Override
        public void verify(java.security.PublicKey key) {
        }

        @Override
        public void verify(java.security.PublicKey key, String sigProvider) {
        }

        @Override
        public String toString() {
            return "DummyCertificate";
        }

        @Override
        public java.security.PublicKey getPublicKey() {
            return null;
        }
    }
}
