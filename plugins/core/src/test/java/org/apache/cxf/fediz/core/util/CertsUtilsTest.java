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

import java.io.InputStream;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Base64;

import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.crypto.CryptoType;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class CertsUtilsTest {

    private static X509Certificate loadCertificate() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream is = CertsUtilsTest.class.getClassLoader().getResourceAsStream("stsstore.jks")) {
            keyStore.load(is, "stsspass".toCharArray());
        }
        return (X509Certificate) keyStore.getCertificate("mystskey");
    }

    private static String toPem(X509Certificate cert, String lineSeparator) throws Exception {
        String body = lineSeparator == null
            ? Base64.getEncoder().encodeToString(cert.getEncoded())
            : Base64.getMimeEncoder(64, lineSeparator.getBytes()).encodeToString(cert.getEncoded());
        String sep = lineSeparator == null ? "" : lineSeparator;
        return "-----BEGIN CERTIFICATE-----" + sep + body + sep + "-----END CERTIFICATE-----" + sep;
    }

    @Test
    public void testParseSingleLinePem() throws Exception {
        X509Certificate cert = loadCertificate();
        Assertions.assertEquals(cert, CertsUtils.parseX509Certificate(toPem(cert, null)));
    }

    @Test
    public void testParseMultiLinePem() throws Exception {
        X509Certificate cert = loadCertificate();
        Assertions.assertEquals(cert, CertsUtils.parseX509Certificate(toPem(cert, "\n")));
        Assertions.assertEquals(cert, CertsUtils.parseX509Certificate(toPem(cert, "\r\n")));
    }

    @Test
    public void testCryptoFromMultiLinePem() throws Exception {
        X509Certificate cert = loadCertificate();
        Crypto crypto = CertsUtils.getCryptoFromCertificate(toPem(cert, "\n"));
        CryptoType cryptoType = new CryptoType(CryptoType.TYPE.SUBJECT_DN);
        cryptoType.setSubjectDN(cert.getSubjectX500Principal().getName());
        X509Certificate[] certs = crypto.getX509Certificates(cryptoType);
        Assertions.assertNotNull(certs);
        Assertions.assertEquals(cert, certs[0]);
    }
}
