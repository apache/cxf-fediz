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

package org.apache.cxf.fediz.service.sts.realms;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

import org.apache.cxf.sts.token.realm.SAMLRealmCodec;
import org.apache.wss4j.common.saml.SAMLKeyInfo;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class SamlRealmCodec implements SAMLRealmCodec {

    private static final Logger LOG = LoggerFactory.getLogger(SamlRealmCodec.class);

    private boolean uppercase = true;

    @Override
    public String getRealmFromToken(SamlAssertionWrapper assertion) {
        SAMLKeyInfo ki = assertion.getSignatureKeyInfo();
        X509Certificate[] certs = ki.getCerts();
        String realm = parseCNValue(certs[0].getSubjectX500Principal().getName());
        LOG.info("Realm parsed in certificate: " + realm);
        return realm;
    }

    /**
     * Get the realm from the (most specific) CN of the given distinguished name.
     * @return the realm, or null if the name is not a valid DN or has no CN
     */
    protected String parseCNValue(String name) {
        final List<Rdn> rdns;
        try {
            rdns = new LdapName(name).getRdns();
        } catch (InvalidNameException ex) {
            LOG.warn("Can't parse the realm from an invalid subject DN: {}", name);
            return null;
        }

        // The RDNs are ordered from the least to the most specific
        for (int i = rdns.size() - 1; i >= 0; i--) {
            Rdn rdn = rdns.get(i);
            if ("CN".equalsIgnoreCase(rdn.getType())) {
                String realm = rdn.getValue().toString();
                return uppercase ? realm.toUpperCase(Locale.ENGLISH) : realm;
            }
        }

        LOG.warn("Can't parse the realm from a subject DN without a CN: {}", name);
        return null;
    }

    public boolean isUppercase() {
        return uppercase;
    }

    public void setUppercase(boolean uppercase) {
        this.uppercase = uppercase;
    }

}
