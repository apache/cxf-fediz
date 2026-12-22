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
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.security.auth.x500.X500Principal;

import org.apache.cxf.security.transport.TLSSessionInfo;
import org.apache.cxf.sts.token.delegation.TokenDelegationParameters;

/**
 * Helper for the Fediz delegation handlers.
 */
final class DelegationUtils {

    private DelegationUtils() {
    }

    /**
     * OnBehalfOf/ActAs delegation is only allowed for callers that authenticated with a TLS client
     * certificate (e.g. the IdP). Otherwise any user able to authenticate to the STS (for example with a
     * username/password or Kerberos) could exchange another user's token for a new token.
     */
    static boolean isCallerAuthenticatedWithClientCertificate(TokenDelegationParameters tokenParameters) {
        return getCallerCertificate(tokenParameters) != null;
    }

    /**
     * Whether the subject of the TLS client certificate of the caller is one of the given subjects.
     */
    static boolean isCallerSubjectAllowed(TokenDelegationParameters tokenParameters,
                                          Set<X500Principal> allowedSubjects) {
        Certificate certificate = getCallerCertificate(tokenParameters);
        return certificate instanceof X509Certificate
            && allowedSubjects.contains(((X509Certificate)certificate).getSubjectX500Principal());
    }

    /**
     * Parse the subject DNs, so that they are compared independently of case and whitespace.
     * @throws IllegalArgumentException if a subject is not a valid distinguished name
     */
    static Set<X500Principal> parseSubjects(List<String> subjects) {
        if (subjects == null) {
            return null;
        }
        Set<X500Principal> principals = new HashSet<>();
        for (String subject : subjects) {
            principals.add(new X500Principal(subject));
        }
        return principals;
    }

    private static Certificate getCallerCertificate(TokenDelegationParameters tokenParameters) {
        Map<String, Object> messageContext = tokenParameters.getMessageContext();
        if (messageContext == null) {
            return null;
        }
        Object tlsInfo = messageContext.get(TLSSessionInfo.class.getName());
        if (!(tlsInfo instanceof TLSSessionInfo)) {
            return null;
        }
        Certificate[] peerCertificates = ((TLSSessionInfo)tlsInfo).getPeerCertificates();
        // The first certificate is the one of the caller, any others are its issuers
        return peerCertificates != null && peerCertificates.length > 0 ? peerCertificates[0] : null;
    }
}
