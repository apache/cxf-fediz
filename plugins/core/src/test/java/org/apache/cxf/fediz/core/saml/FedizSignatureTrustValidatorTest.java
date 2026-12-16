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

package org.apache.cxf.fediz.core.saml;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import org.apache.cxf.fediz.core.saml.FedizSignatureTrustValidator.TrustType;
import org.apache.wss4j.common.crypto.Merlin;
import org.apache.wss4j.common.ext.WSSecurityException;
import org.apache.wss4j.dom.handler.RequestData;
import org.apache.wss4j.dom.validate.Credential;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Tests for the certificate trust types of FedizSignatureTrustValidator, using a signing certificate
 * issued by a CA.
 */
public class FedizSignatureTrustValidatorTest {

    private static X509Certificate caCert;
    private static X509Certificate signingCert;

    @BeforeAll
    public static void createCertificates() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair caKeyPair = kpg.generateKeyPair();
        KeyPair signingKeyPair = kpg.generateKeyPair();

        X500Name caName = new X500Name("CN=Test CA,O=Apache");
        caCert = createCertificate(caName, caName, BigInteger.ONE, caKeyPair.getPublic(), caKeyPair, true);
        signingCert = createCertificate(caName, new X500Name("CN=Test IdP Signer,O=Apache"),
                                        BigInteger.valueOf(2), signingKeyPair.getPublic(), caKeyPair, false);
    }

    @Test
    public void testPeerTrustRejectsCertIssuedByTrustedCA() throws Exception {
        // Only the issuing CA is in the truststore, so peer trust must reject the signing certificate
        FedizSignatureTrustValidator validator = createValidator(TrustType.PEER_TRUST);
        Assertions.assertThrows(WSSecurityException.class,
            () -> validator.validate(createCredential(), createRequestData(caCert)));
    }

    @Test
    public void testChainTrustAcceptsCertIssuedByTrustedCA() throws Exception {
        FedizSignatureTrustValidator validator = createValidator(TrustType.CHAIN_TRUST);
        validator.validate(createCredential(), createRequestData(caCert));
    }

    @Test
    public void testPeerTrustAcceptsCertInTruststore() throws Exception {
        FedizSignatureTrustValidator validator = createValidator(TrustType.PEER_TRUST);
        validator.validate(createCredential(), createRequestData(caCert, signingCert));
    }

    @Test
    public void testPeerTrustPublicKeyOnly() throws Exception {
        // A key-only credential is trusted under peer trust only if the key matches a stored certificate
        Credential credential = new Credential();
        credential.setPublicKey(signingCert.getPublicKey());

        FedizSignatureTrustValidator validator = createValidator(TrustType.PEER_TRUST);
        Assertions.assertThrows(WSSecurityException.class,
            () -> validator.validate(credential, createRequestData(caCert)));
        validator.validate(credential, createRequestData(caCert, signingCert));
    }

    @Test
    public void testChainTrustConstraintsRejectsPublicKeyOnly() throws Exception {
        // A subject constraint can only be checked against a certificate, so a key-only credential must be
        // rejected where subject constraints apply, even if the key matches a stored certificate (whose
        // subject happens to match)
        Credential credential = new Credential();
        credential.setPublicKey(signingCert.getPublicKey());

        FedizSignatureTrustValidator validator = createValidator(TrustType.CHAIN_TRUST_CONSTRAINTS);
        validator.setSubjectConstraints(Collections.singletonList(Pattern.compile(".*CN=Test IdP Signer.*")));
        Assertions.assertThrows(WSSecurityException.class,
            () -> validator.validate(credential, createRequestData(caCert, signingCert)));

        // The same signer is accepted with its certificate
        validator.validate(createCredential(), createRequestData(caCert, signingCert));
    }

    @Test
    public void testChainTrustConstraintsRejectsNonMatchingCert() throws Exception {
        FedizSignatureTrustValidator validator = createValidator(TrustType.CHAIN_TRUST_CONSTRAINTS);
        validator.setSubjectConstraints(Collections.singletonList(Pattern.compile(".*CN=Another Signer.*")));
        Assertions.assertThrows(WSSecurityException.class,
            () -> validator.validate(createCredential(), createRequestData(caCert)));
    }

    @Test
    public void testChainTrustPublicKeyOnlyWithoutConstraints() throws Exception {
        // Without subject constraints, a key-only credential is still trusted if the key matches a stored
        // certificate
        Credential credential = new Credential();
        credential.setPublicKey(signingCert.getPublicKey());

        FedizSignatureTrustValidator validator = createValidator(TrustType.CHAIN_TRUST_CONSTRAINTS);
        validator.validate(credential, createRequestData(caCert, signingCert));
        createValidator(TrustType.CHAIN_TRUST).validate(credential, createRequestData(caCert, signingCert));
        Assertions.assertThrows(WSSecurityException.class,
            () -> validator.validate(credential, createRequestData(caCert)));
    }

    private static FedizSignatureTrustValidator createValidator(TrustType trustType) {
        FedizSignatureTrustValidator validator = new FedizSignatureTrustValidator();
        validator.setSignatureTrustType(trustType);
        return validator;
    }

    private static Credential createCredential() {
        Credential credential = new Credential();
        credential.setCertificates(new X509Certificate[] {signingCert});
        credential.setPublicKey(signingCert.getPublicKey());
        return credential;
    }

    private static RequestData createRequestData(X509Certificate... trustedCerts) throws Exception {
        KeyStore truststore = KeyStore.getInstance(KeyStore.getDefaultType());
        truststore.load(null, null);
        for (int i = 0; i < trustedCerts.length; i++) {
            truststore.setCertificateEntry("cert" + i, trustedCerts[i]);
        }
        Merlin crypto = new Merlin();
        crypto.setTrustStore(truststore);

        RequestData data = new RequestData();
        data.setSigVerCrypto(crypto);
        return data;
    }

    private static X509Certificate createCertificate(X500Name issuer, X500Name subject, BigInteger serial,
                                                     PublicKey publicKey, KeyPair issuerKeyPair, boolean ca)
        throws Exception {
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
            issuer, serial, new Date(now - TimeUnit.HOURS.toMillis(1)),
            new Date(now + TimeUnit.DAYS.toMillis(1)), subject, publicKey);
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true, ca
            ? new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign) : new KeyUsage(KeyUsage.digitalSignature));
        return new JcaX509CertificateConverter().getCertificate(
            builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKeyPair.getPrivate())));
    }
}
