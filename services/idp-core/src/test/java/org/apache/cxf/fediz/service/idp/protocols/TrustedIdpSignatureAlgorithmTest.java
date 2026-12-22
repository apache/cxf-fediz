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

import java.io.StringReader;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;

import org.w3c.dom.Element;

import org.apache.cxf.fediz.core.util.CertsUtils;
import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.domain.TrustedIdp;
import org.apache.cxf.helpers.DOMUtils;
import org.apache.cxf.jaxrs.json.basic.JsonMapObject;
import org.apache.cxf.staxutils.StaxUtils;
import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.saml.SAMLKeyInfo;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.util.DOM2Writer;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.webflow.context.servlet.ServletExternalContext;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Check the algorithms that the IdP uses to sign the requests to a trusted SAML SSO IdP, and the assertions that it
 * creates for the STS after a login at a trusted OpenId Connect (or Facebook) IdP
 */
public class TrustedIdpSignatureAlgorithmTest {

    private static final String RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    private static final String RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    private static final String ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    private static final String SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

    @Test
    public void testSamlRequestDefaultAlgorithm() throws Exception {
        checkSamlRequest(createRSAIdp(), null, RSA_SHA256, "SHA256withRSA");
    }

    @Test
    public void testSamlRequestConfiguredAlgorithm() throws Exception {
        checkSamlRequest(createRSAIdp(), RSA_SHA1, RSA_SHA1, "SHA1withRSA");
    }

    @Test
    public void testSamlRequestUnknownAlgorithm() throws Exception {
        assertThrows(IllegalStateException.class, () -> createSamlRequest(createRSAIdp(), "unknown"));
    }

    @Test
    public void testAssertionRSA() throws Exception {
        checkAssertion(createRSAIdp(), RSA_SHA256);
    }

    @Test
    public void testAssertionEC() throws Exception {
        checkAssertion(createIdp("idpKeystoreEC.properties", "idpecpass"), ECDSA_SHA256);
    }

    private static void checkSamlRequest(Idp idp, String configuredAlgorithm, String expectedAlgorithm,
                                         String jceAlgorithm) throws Exception {
        String query = createSamlRequest(idp, configuredAlgorithm).getQuery();

        int index = query.indexOf("&Signature=");
        String signedContent = query.substring(0, index);
        String sigAlg = signedContent.substring(signedContent.indexOf("&SigAlg=") + "&SigAlg=".length());
        assertEquals(expectedAlgorithm, URLDecoder.decode(sigAlg, "UTF-8"));

        Crypto crypto = CertsUtils.getCryptoFromCertificate(idp.getCertificate());
        Signature signature = Signature.getInstance(jceAlgorithm);
        signature.initVerify(CertsUtils.getX509CertificateFromCrypto(crypto, crypto.getDefaultX509Identifier()));
        signature.update(signedContent.getBytes(StandardCharsets.UTF_8));
        String encodedSignature = URLDecoder.decode(query.substring(index + "&Signature=".length()), "UTF-8");
        assertTrue(signature.verify(Base64.getDecoder().decode(encodedSignature)));
    }

    private static URL createSamlRequest(Idp idp, String configuredAlgorithm) {
        TrustedIdp trustedIdp = new TrustedIdp();
        trustedIdp.setUrl("https://remote.example.com/saml");
        if (configuredAlgorithm != null) {
            trustedIdp.setParameters(Collections.singletonMap(
                TrustedIdpSAMLProtocolHandler.SIGNATURE_ALGORITHM, configuredAlgorithm));
        }
        MockRequestContext context = new MockRequestContext();
        context.setExternalContext(new ServletExternalContext(
            new MockServletContext(), new MockHttpServletRequest(), new MockHttpServletResponse()));
        context.getFlowScope().put(IdpConstants.TRUSTED_IDP_CONTEXT, "1234");
        return new TrustedIdpSAMLProtocolHandler().mapSignInRequest(context, idp, trustedIdp);
    }

    private static void checkAssertion(Idp idp, String expectedAlgorithm) throws Exception {
        SamlAssertionWrapper assertion = new TrustedIdpOIDCProtocolHandler().createSamlAssertion(
            idp, new TrustedIdp(), new JsonMapObject(), "alice", null, Instant.now().plusSeconds(60));
        String assertionStr = DOM2Writer.nodeToString(assertion.toDOM(DOMUtils.newDocument()));
        Element element = StaxUtils.read(new StringReader(assertionStr)).getDocumentElement();

        SamlAssertionWrapper parsedAssertion = new SamlAssertionWrapper(element);
        assertEquals(expectedAlgorithm, parsedAssertion.getSignature().getSignatureAlgorithm());
        Element digestMethod = (Element)element.getElementsByTagNameNS(
            "http://www.w3.org/2000/09/xmldsig#", "DigestMethod").item(0);
        assertEquals(SHA256, digestMethod.getAttribute("Algorithm"));

        Crypto crypto = CertsUtils.getCryptoFromCertificate(idp.getCertificate());
        parsedAssertion.verifySignature(new SAMLKeyInfo(new java.security.cert.X509Certificate[] {
            CertsUtils.getX509CertificateFromCrypto(crypto, crypto.getDefaultX509Identifier())}));
    }

    private static Idp createRSAIdp() throws Exception {
        return createIdp("stsKeystoreA.properties", "realma");
    }

    private static Idp createIdp(String certificate, String password) throws Exception {
        Idp idp = new Idp();
        idp.setRealm("urn:org:apache:cxf:fediz:idp:realm-A");
        idp.setCertificate(certificate);
        idp.setCertificatePassword(password);
        idp.setIdpUrl(new URL("https://idp.example.com/fediz-idp/saml"));
        return idp;
    }
}
