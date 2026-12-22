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
package org.apache.cxf.fediz.service.idp.util;

import java.security.PublicKey;

import org.apache.wss4j.common.crypto.Crypto;
import org.apache.wss4j.common.ext.WSSecurityException;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.opensaml.xmlsec.signature.support.SignatureConstants;

/**
 * Select the algorithms that the IdP uses to sign SAML messages and assertions
 */
public final class SamlSignatureUtils {

    private SamlSignatureUtils() {
    }

    /**
     * Get the signature algorithm (URI) to use.
     * @param publicKey the public key of the signing certificate
     * @param configuredAlgorithm the configured signature algorithm (URI). If it is not set, an algorithm that
     * matches the type of the key is used, with SHA-256 for RSA and EC keys.
     */
    public static String getSignatureAlgorithm(PublicKey publicKey, String configuredAlgorithm) {
        if (configuredAlgorithm != null && !configuredAlgorithm.trim().isEmpty()) {
            return configuredAlgorithm.trim();
        }
        String keyAlgorithm = publicKey.getAlgorithm();
        if ("DSA".equalsIgnoreCase(keyAlgorithm)) {
            return SignatureConstants.ALGO_ID_SIGNATURE_DSA;
        } else if ("EC".equalsIgnoreCase(keyAlgorithm)) {
            return SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256;
        }
        return SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
    }

    /**
     * Get the digest algorithm (URI) to use with a signature algorithm: SHA-1 with a SHA-1 signature algorithm,
     * as the recipient may not support anything else, and otherwise SHA-256.
     */
    public static String getDigestAlgorithm(String signatureAlgorithm) {
        if (signatureAlgorithm.endsWith("sha1")) {
            return SignatureConstants.ALGO_ID_DIGEST_SHA1;
        }
        return SignatureConstants.ALGO_ID_DIGEST_SHA256;
    }

    /**
     * Sign an assertion with the default key of the Crypto instance. The signature is created when the assertion
     * is converted to DOM.
     */
    public static void signAssertion(SamlAssertionWrapper assertion, Crypto crypto, PublicKey publicKey,
                                     String keyPassword, String configuredAlgorithm) throws WSSecurityException {
        String signatureAlgorithm = getSignatureAlgorithm(publicKey, configuredAlgorithm);
        assertion.signAssertion(crypto.getDefaultX509Identifier(), keyPassword, crypto, false,
                                SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS, signatureAlgorithm,
                                getDigestAlgorithm(signatureAlgorithm));
        // WSS4J ignores the given signature algorithm for EC and DSA keys, and uses SHA-1
        assertion.getSignature().setSignatureAlgorithm(signatureAlgorithm);
    }
}
