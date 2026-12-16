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
import java.util.Map;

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
        Map<String, Object> messageContext = tokenParameters.getMessageContext();
        if (messageContext == null) {
            return false;
        }
        Object tlsInfo = messageContext.get(TLSSessionInfo.class.getName());
        if (!(tlsInfo instanceof TLSSessionInfo)) {
            return false;
        }
        Certificate[] peerCertificates = ((TLSSessionInfo)tlsInfo).getPeerCertificates();
        return peerCertificates != null && peerCertificates.length > 0;
    }
}
