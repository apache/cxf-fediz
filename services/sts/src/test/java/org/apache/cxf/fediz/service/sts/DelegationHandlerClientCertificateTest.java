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

import java.security.cert.Certificate;
import java.util.HashMap;
import java.util.Map;

import javax.security.auth.x500.X500Principal;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import org.apache.cxf.helpers.DOMUtils;
import org.apache.cxf.security.transport.TLSSessionInfo;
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
