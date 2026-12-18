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

package org.apache.cxf.fediz.service.idp;

public final class IdpConstants {

    public static final String IDP_CONFIG = "idpConfig";

    /**
     * A flow-scope key holding the passive requestor endpoint guessed for an application that does not
     * configure one explicitly. It is scoped to the current flow and never written back into the
     * application configuration.
     */
    public static final String GUESSED_PASSIVE_REQUESTOR_ENDPOINT = "guessed_passive_requestor_endpoint";

    /**
     * A key used to store context/state when communicating with a trusted third party IdP.
     */
    public static final String TRUSTED_IDP_CONTEXT = "trusted_idp_context";

    /**
     * A key used to store the application realm for the given request.
     */
    public static final String REALM = "realm";

    /**
     * A key used to store the home realm for the given request.
     */
    public static final String HOME_REALM = "home_realm";

    /**
     * The SAML Authn Request
     */
    public static final String SAML_AUTHN_REQUEST = "saml_authn_request";
    
    /**
     * The SAML Logout Request
     */
    public static final String SAML_LOGOUT_REQUEST = "saml_logout_request";

    /**
     * A Context variable associated with the request (independent of protocol)
     */
    public static final String CONTEXT = "request_context";

    /**
     * A key used to store the return address for the given request
     */
    public static final String RETURN_ADDRESS = "return_address";

    /**
     * Prefix of the session attribute names under which the signin parameters are cached while the
     * user is redirected to a trusted third party IdP. The suffix is a random UUID, which is sent to
     * the trusted IdP as context (wctx / RelayState / state).
     */
    public static final String SIGNIN_PARAMS_SESSION_PREFIX = "fediz.signin.params.";

    /**
     * Set in flow scope when the sign-in parameters cached before redirecting to a trusted third party IdP
     * have been restored for its response, i.e. when the response belongs to a sign-in started by this IdP
     * in the same session.
     */
    public static final String SIGNIN_PARAMS_RESTORED = "signin_params_restored";

    /**
     * Prefix of the session attribute names under which IdP tokens are cached. The suffix is the
     * (home) realm the token was issued for. NOTE: the webflow definitions (signin-request.xml,
     * signin-response.xml) use this value as a literal and must be kept in sync.
     */
    public static final String IDP_TOKEN_SESSION_PREFIX = "fediz.idp.token.";

    private IdpConstants() {
        // complete
    }

    /**
     * @return the session attribute name under which the IdP token for the given realm is cached
     */
    public static String idpTokenSessionKey(String realm) {
        return IDP_TOKEN_SESSION_PREFIX + realm;
    }
}
