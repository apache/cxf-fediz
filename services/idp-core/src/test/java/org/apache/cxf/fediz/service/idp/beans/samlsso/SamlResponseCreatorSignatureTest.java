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
package org.apache.cxf.fediz.service.idp.beans.samlsso;

import java.io.StringReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.w3c.dom.Element;

import org.apache.cxf.fediz.core.util.CertsUtils;
import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.samlsso.SAMLAuthnRequest;
import org.apache.cxf.staxutils.StaxUtils;
import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.saml.OpenSAMLUtil;
import org.opensaml.saml.common.SignableSAMLObject;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.LogoutResponse;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureValidator;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.webflow.context.servlet.ServletExternalContext;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Check the algorithms that the IdP uses to sign the assertion and the LogoutResponse
 */
public class SamlResponseCreatorSignatureTest {

    private static final String RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    private static final String RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    private static final String ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    private static final String SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1";
    private static final String SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    private static final String CONSUMER_URL = "https://sp.example.com/racs";

    @BeforeAll
    public static void init() {
        OpenSAMLUtil.initSamlEngine();
    }

    @Test
    public void testDefaultAlgorithmRSA() throws Exception {
        checkAlgorithms("stsKeystoreA.properties", "realma", null, RSA_SHA256, SHA256);
    }

    @Test
    public void testDefaultAlgorithmEC() throws Exception {
        checkAlgorithms("idpKeystoreEC.properties", "idpecpass", null, ECDSA_SHA256, SHA256);
    }

    @Test
    public void testConfiguredAlgorithm() throws Exception {
        checkAlgorithms("stsKeystoreA.properties", "realma", RSA_SHA1, RSA_SHA1, SHA1);
    }

    private static void checkAlgorithms(String certificate, String password, String configuredAlgorithm,
                                        String signatureAlgorithm, String digestAlgorithm) throws Exception {
        Idp idp = new Idp();
        idp.setCertificate(certificate);
        idp.setCertificatePassword(password);
        idp.setIdpUrl(new URL("https://idp.example.com/fediz-idp/saml"));

        SamlResponseCreator creator = new SamlResponseCreator();
        creator.setSignatureAlgorithm(configuredAlgorithm);

        LogoutResponse logoutResponse = (LogoutResponse)parse(
            creator.createSAMLLogoutResponse(null, idp, "https://sp.example.com/logout", "_request"));
        checkSignature(logoutResponse, certificate, signatureAlgorithm, digestAlgorithm);

        Response response = (Response)parse(
            creator.createSAMLResponse(createContext(), idp, createRpToken(), CONSUMER_URL, "_request",
                                       "https://sp.example.com"));
        checkSignature(response.getAssertions().get(0), certificate, signatureAlgorithm, digestAlgorithm);
    }

    private static MockRequestContext createContext() throws Exception {
        MockRequestContext context = new MockRequestContext();
        context.setExternalContext(new ServletExternalContext(
            new MockServletContext(), new MockHttpServletRequest(), new MockHttpServletResponse()));
        AuthnRequest authnRequest = (AuthnRequest)OpenSAMLUtil.fromDom(StaxUtils.read(new StringReader(
            "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_request\" "
            + "Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"><saml:Issuer "
            + "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">https://sp.example.com</saml:Issuer>"
            + "</samlp:AuthnRequest>")).getDocumentElement());
        context.getFlowScope().put(IdpConstants.SAML_AUTHN_REQUEST, new SAMLAuthnRequest(authnRequest));
        return context;
    }

    // The response of the STS
    private static Element createRpToken() throws Exception {
        return StaxUtils.read(new StringReader(
            "<RequestSecurityTokenResponse><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
            + "ID=\"_sts\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"><saml:Issuer>sts</saml:Issuer>"
            + "<saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject></saml:Assertion>"
            + "</RequestSecurityTokenResponse>")).getDocumentElement();
    }

    private static Object parse(String encodedResponse) throws Exception {
        String response = new String(Base64.getMimeDecoder().decode(encodedResponse), StandardCharsets.UTF_8);
        return OpenSAMLUtil.fromDom(StaxUtils.read(new StringReader(response)).getDocumentElement());
    }

    private static void checkSignature(SignableSAMLObject object, String certificate, String signatureAlgorithm,
                                       String digestAlgorithm) throws Exception {
        Signature signature = object.getSignature();
        Assertions.assertNotNull(signature);
        Assertions.assertEquals(signatureAlgorithm, signature.getSignatureAlgorithm());

        Element digestMethod = (Element)signature.getDOM().getElementsByTagNameNS(
            "http://www.w3.org/2000/09/xmldsig#", "DigestMethod").item(0);
        Assertions.assertEquals(digestAlgorithm, digestMethod.getAttribute("Algorithm"));

        Crypto crypto = CertsUtils.getCryptoFromCertificate(certificate);
        SignatureValidator.validate(signature, new BasicX509Credential(
            CertsUtils.getX509CertificateFromCrypto(crypto, crypto.getDefaultX509Identifier())));
    }
}
