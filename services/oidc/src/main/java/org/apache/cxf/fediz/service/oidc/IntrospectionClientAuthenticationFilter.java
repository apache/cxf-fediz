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
package org.apache.cxf.fediz.service.oidc;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Principal;
import java.util.Collections;
import java.util.List;
import java.util.logging.Logger;

import javax.annotation.Priority;
import javax.ws.rs.Priorities;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.container.ContainerRequestFilter;
import javax.ws.rs.container.ResourceInfo;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.HttpHeaders;
import javax.ws.rs.core.SecurityContext;

import org.apache.cxf.common.logging.LogUtils;
import org.apache.cxf.common.security.SimplePrincipal;
import org.apache.cxf.common.util.Base64Exception;
import org.apache.cxf.common.util.Base64Utility;
import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.provider.OAuthDataProvider;
import org.apache.cxf.rs.security.oauth2.provider.OAuthServiceException;
import org.apache.cxf.rs.security.oauth2.services.TokenIntrospectionService;
import org.apache.cxf.rs.security.oauth2.utils.AuthorizationUtils;
import org.apache.cxf.rs.security.oauth2.utils.OAuthConstants;

/**
 * Authenticates the caller of the token introspection endpoint (RFC 7662, section 2.1).
 *
 * The caller must be a registered confidential client presenting its client_id and client_secret
 * via HTTP Basic authentication. On success the client_id is set as the request principal, so that
 * TokenIntrospectionService (with blockUnauthorizedRequests=true) accepts the request. Requests to
 * other resources on the same endpoint are not affected.
 */
@Priority(Priorities.AUTHENTICATION)
public class IntrospectionClientAuthenticationFilter implements ContainerRequestFilter {

    private static final Logger LOG = LogUtils.getL7dLogger(IntrospectionClientAuthenticationFilter.class);
    private static final String BASIC_SCHEME = "Basic";

    @Context
    private ResourceInfo resourceInfo;

    private OAuthDataProvider dataProvider;

    @Override
    public void filter(ContainerRequestContext requestContext) {
        if (resourceInfo == null || resourceInfo.getResourceClass() == null
            || !TokenIntrospectionService.class.isAssignableFrom(resourceInfo.getResourceClass())) {
            return;
        }

        String[] credentials = getBasicAuthCredentials(requestContext);
        if (credentials == null) {
            LOG.warning("Token introspection request without client credentials");
            throwUnauthorized();
        }

        Client client = null;
        try {
            client = dataProvider.getClient(credentials[0]);
        } catch (OAuthServiceException ex) {
            // fall through
        }
        if (!isAuthenticated(client, credentials[0], credentials[1])) {
            LOG.warning("Token introspection request with invalid client credentials");
            throwUnauthorized();
        }

        requestContext.setSecurityContext(
            new ClientSecurityContext(new SimplePrincipal(client.getClientId()),
                                      requestContext.getSecurityContext()));
    }

    private static String[] getBasicAuthCredentials(ContainerRequestContext requestContext) {
        List<String> headers = requestContext.getHeaders().get(HttpHeaders.AUTHORIZATION);
        if (headers == null || headers.size() != 1) {
            return null;
        }
        String header = headers.get(0).trim();
        int sep = header.indexOf(' ');
        if (sep < 0 || !BASIC_SCHEME.equalsIgnoreCase(header.substring(0, sep))) {
            return null;
        }
        final String decoded;
        try {
            decoded = new String(Base64Utility.decode(header.substring(sep + 1).trim()), StandardCharsets.UTF_8);
        } catch (Base64Exception ex) {
            return null;
        }
        int colon = decoded.indexOf(':');
        if (colon <= 0) {
            return null;
        }
        return new String[] {decoded.substring(0, colon), decoded.substring(colon + 1)};
    }

    private static boolean isAuthenticated(Client client, String clientId, String clientSecret) {
        if (client == null || !client.isConfidential() || !clientId.equals(client.getClientId())
            || client.getClientSecret() == null) {
            return false;
        }
        String authMethod = client.getTokenEndpointAuthMethod();
        if (authMethod != null && !OAuthConstants.TOKEN_ENDPOINT_AUTH_BASIC.equals(authMethod)) {
            return false;
        }
        return MessageDigest.isEqual(client.getClientSecret().getBytes(StandardCharsets.UTF_8),
                                     clientSecret.getBytes(StandardCharsets.UTF_8));
    }

    private static void throwUnauthorized() {
        AuthorizationUtils.throwAuthorizationFailure(Collections.singleton(BASIC_SCHEME));
    }

    public void setDataProvider(OAuthDataProvider dataProvider) {
        this.dataProvider = dataProvider;
    }

    private static final class ClientSecurityContext implements SecurityContext {
        private final Principal principal;
        private final SecurityContext delegate;

        ClientSecurityContext(Principal principal, SecurityContext delegate) {
            this.principal = principal;
            this.delegate = delegate;
        }

        @Override
        public Principal getUserPrincipal() {
            return principal;
        }

        @Override
        public boolean isUserInRole(String role) {
            return false;
        }

        @Override
        public boolean isSecure() {
            return delegate != null && delegate.isSecure();
        }

        @Override
        public String getAuthenticationScheme() {
            return BASIC_AUTH;
        }
    }
}
