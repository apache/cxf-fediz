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

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.security.auth.x500.X500Principal;

import org.apache.cxf.sts.token.delegation.TokenDelegationParameters;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Decides which callers may use OnBehalfOf/ActAs delegation. It is shared by the Fediz delegation handlers.
 */
final class DelegationCallerPolicy {

    private static final Logger LOG = LoggerFactory.getLogger(DelegationCallerPolicy.class);

    private final AtomicBoolean warned = new AtomicBoolean();
    private boolean requireClientCertificate = true;
    private Set<X500Principal> allowedSubjects;

    boolean isCallerAllowed(TokenDelegationParameters tokenParameters) {
        if (allowedSubjects != null) {
            if (DelegationUtils.isCallerSubjectAllowed(tokenParameters, allowedSubjects)) {
                return true;
            }
            LOG.warn("Delegation is not allowed, as the subject of the TLS client certificate of the caller"
                     + " is not in \"allowedClientCertificateSubjects\"");
            return false;
        }

        if (!requireClientCertificate) {
            return true;
        }
        if (!DelegationUtils.isCallerAuthenticatedWithClientCertificate(tokenParameters)) {
            LOG.debug("Delegation is not allowed, as the caller did not authenticate with a TLS client certificate");
            return false;
        }
        if (warned.compareAndSet(false, true)) {
            LOG.warn("Any caller with a trusted TLS client certificate may obtain tokens on behalf of other users."
                     + " Set \"allowedClientCertificateSubjects\" on the delegation handlers in fediz-sts.xml"
                     + " to restrict delegation to the IdP");
        }
        return true;
    }

    boolean isRequireClientCertificate() {
        return requireClientCertificate;
    }

    void setRequireClientCertificate(boolean requireClientCertificate) {
        this.requireClientCertificate = requireClientCertificate;
    }

    void setAllowedClientCertificateSubjects(List<String> subjects) {
        this.allowedSubjects = DelegationUtils.parseSubjects(subjects);
    }
}
