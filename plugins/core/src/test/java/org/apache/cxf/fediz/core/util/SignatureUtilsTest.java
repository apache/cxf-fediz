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
package org.apache.cxf.fediz.core.util;

import java.security.cert.X509Certificate;
import java.util.Properties;

import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.crypto.CryptoFactory;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The metadata signature algorithm must follow the type of the signing key, not the algorithm the
 * issuing CA used to sign the certificate.
 */
public class SignatureUtilsTest {

    private static final String KEYSTORE_PASSWORD = "mdspass";
    private static final String MD_NS = "urn:oasis:names:tc:SAML:2.0:metadata";

    private static Crypto crypto;

    @BeforeAll
    public static void init() throws Exception {
        Properties properties = new Properties();
        properties.put("org.apache.wss4j.crypto.provider", "org.apache.wss4j.common.crypto.Merlin");
        properties.put("org.apache.wss4j.crypto.merlin.keystore.type", "jks");
        properties.put("org.apache.wss4j.crypto.merlin.keystore.password", KEYSTORE_PASSWORD);
        properties.put("org.apache.wss4j.crypto.merlin.keystore.file", "metadatasigning.jks");
        crypto = CryptoFactory.getInstance(properties);
    }

    @Test
    public void testRsaKeyWithSha512WithRsaCertificate() throws Exception {
        signAndVerify("rsa-sha512", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                      "http://www.w3.org/2001/04/xmlenc#sha256");
    }

    @Test
    public void testRsaKeyWithDsaSignedCertificate() throws Exception {
        signAndVerify("rsa-dsaca", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                      "http://www.w3.org/2001/04/xmlenc#sha256");
    }

    @Test
    public void testEcKey() throws Exception {
        signAndVerify("ec", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
                      "http://www.w3.org/2001/04/xmlenc#sha256");
    }

    private static void signAndVerify(String alias, String expectedSignatureMethod,
                                      String expectedDigestMethod) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().newDocument();
        Element root = doc.createElementNS(MD_NS, "md:EntityDescriptor");
        root.setAttributeNS(null, "ID", "_metadata");
        root.setAttributeNS(null, "entityID", "https://localhost/fediz");
        root.appendChild(doc.createElementNS(MD_NS, "md:RoleDescriptor"));
        doc.appendChild(root);

        SignatureUtils.signMetaInfo(crypto, alias, KEYSTORE_PASSWORD, doc, "_metadata");

        NodeList signatures = doc.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        Assertions.assertEquals(1, signatures.getLength());
        Element signatureMethod =
            (Element) doc.getElementsByTagNameNS(XMLSignature.XMLNS, "SignatureMethod").item(0);
        Assertions.assertEquals(expectedSignatureMethod, signatureMethod.getAttributeNS(null, "Algorithm"));
        Element digestMethod = (Element) doc.getElementsByTagNameNS(XMLSignature.XMLNS, "DigestMethod").item(0);
        Assertions.assertEquals(expectedDigestMethod, digestMethod.getAttributeNS(null, "Algorithm"));

        // The signature must verify with the signing certificate
        X509Certificate cert = CertsUtils.getX509CertificateFromCrypto(crypto, alias);
        DOMValidateContext validateContext = new DOMValidateContext(cert.getPublicKey(), signatures.item(0));
        validateContext.setIdAttributeNS(root, null, "ID");
        XMLSignature signature = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(validateContext);
        Assertions.assertTrue(signature.validate(validateContext));
    }
}
