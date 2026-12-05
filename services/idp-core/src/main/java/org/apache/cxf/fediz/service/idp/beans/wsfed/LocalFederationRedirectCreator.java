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
package org.apache.cxf.fediz.service.idp.beans.wsfed;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;

import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.util.WebUtils;
import org.springframework.stereotype.Component;
import org.springframework.webflow.execution.RequestContext;

/**
 * Create the (URL-encoded) URL used to redirect a WS-Federation sign-in request to the local IdP
 */
@Component
public class LocalFederationRedirectCreator {

    public String createRedirectURL(RequestContext context, Idp idp) throws UnsupportedEncodingException {
        StringBuilder redirectURL = new StringBuilder(idp.getIdpUrl().toString());
        redirectURL.append("?wa=").append(FederationConstants.ACTION_SIGNIN);
        appendParameter(redirectURL, context, FederationConstants.PARAM_REPLY);
        appendParameter(redirectURL, context, FederationConstants.PARAM_TREALM);
        appendParameter(redirectURL, context, FederationConstants.PARAM_CONTEXT);
        appendParameter(redirectURL, context, FederationConstants.PARAM_FRESHNESS);
        appendParameter(redirectURL, context, FederationConstants.PARAM_HOME_REALM);
        appendParameter(redirectURL, context, FederationConstants.PARAM_REQUEST);
        return redirectURL.toString();
    }

    private static void appendParameter(StringBuilder redirectURL, RequestContext context, String name)
        throws UnsupportedEncodingException {
        Object value = WebUtils.getAttributeFromFlowScope(context, name);
        if (value != null) {
            redirectURL.append('&').append(name).append('=').append(URLEncoder.encode(value.toString(), "UTF-8"));
        }
    }
}
