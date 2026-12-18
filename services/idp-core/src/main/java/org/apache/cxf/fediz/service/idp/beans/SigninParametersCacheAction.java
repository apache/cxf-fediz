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
package org.apache.cxf.fediz.service.idp.beans;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.core.exception.ProcessingException;
import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Application;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.samlsso.SAMLAuthnRequest;
import org.apache.cxf.fediz.service.idp.util.WebUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.webflow.execution.RequestContext;

@Component
public class SigninParametersCacheAction {

    public static final String ACTIVE_APPLICATIONS = "realmConfigMap";

    private static final Logger LOG = LoggerFactory.getLogger(SigninParametersCacheAction.class);

    @Autowired
    private EndpointAddressValidator endpointAddressValidator;

    public void store(RequestContext context, String protocol) {
        Map<String, Object> signinParams = new HashMap<>();
        String uuidKey = UUID.randomUUID().toString();

        Object value = WebUtils.getAttributeFromFlowScope(context, IdpConstants.HOME_REALM);
        if (value != null) {
            signinParams.put(IdpConstants.HOME_REALM, value);
        }
        value = WebUtils.getAttributeFromFlowScope(context, IdpConstants.CONTEXT);
        if (value != null) {
            signinParams.put(IdpConstants.CONTEXT, value);
        }
        value = WebUtils.getAttributeFromFlowScope(context, IdpConstants.REALM);
        if (value != null) {
            signinParams.put(IdpConstants.REALM, value);
        }
        value = WebUtils.getAttributeFromFlowScope(context, IdpConstants.RETURN_ADDRESS);
        if (value != null) {
            signinParams.put(IdpConstants.RETURN_ADDRESS, value);
        }

        if ("samlsso".equals(protocol)) {
            value = WebUtils.getAttributeFromFlowScope(context, IdpConstants.SAML_AUTHN_REQUEST);
            if (value != null) {
                signinParams.put(IdpConstants.SAML_AUTHN_REQUEST, value);
            }
        }

        WebUtils.putAttributeInExternalContext(context,
            IdpConstants.SIGNIN_PARAMS_SESSION_PREFIX + uuidKey, signinParams);

        LOG.debug("SignIn parameters cached: {}", signinParams.toString());
        WebUtils.putAttributeInFlowScope(context, IdpConstants.TRUSTED_IDP_CONTEXT, uuidKey);
        LOG.info("SignIn parameters cached and context set to [" + uuidKey + "].");
    }

    private static boolean isUUID(String value) {
        try {
            return UUID.fromString(value).toString().equals(value);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public void restore(RequestContext context, String contextKey, String protocol) {

        if (contextKey != null) {
            Map<String, Object> signinParams = null;
            if (isUUID(contextKey)) {
                // The cached parameters can be restored only once
                Object cached = WebUtils.removeAttributeFromExternalContext(context,
                    IdpConstants.SIGNIN_PARAMS_SESSION_PREFIX + contextKey);
                if (cached instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> cachedParams = (Map<String, Object>)cached;
                    signinParams = cachedParams;
                }
            } else {
                LOG.debug("Context [{}] is not a valid signin parameters key", contextKey);
            }

            if (signinParams != null) {
                LOG.debug("SignIn parameters restored: {}", signinParams.toString());
                WebUtils.putAttributeInFlowScope(context, IdpConstants.SIGNIN_PARAMS_RESTORED, Boolean.TRUE);

                String value = (String)signinParams.get(IdpConstants.HOME_REALM);
                if (value != null) {
                    WebUtils.putAttributeInFlowScope(context, IdpConstants.HOME_REALM, value);
                }
                value = (String)signinParams.get(IdpConstants.REALM);
                if (value != null) {
                    WebUtils.putAttributeInFlowScope(context, IdpConstants.REALM, value);
                }
                value = (String)signinParams.get(IdpConstants.RETURN_ADDRESS);
                if (value != null) {
                    WebUtils.putAttributeInFlowScope(context, IdpConstants.RETURN_ADDRESS, value);
                }
                value = (String)signinParams.get(IdpConstants.CONTEXT);
                if (value != null) {
                    WebUtils.putAttributeInFlowScope(context, IdpConstants.CONTEXT, value);
                }

                if ("wsfed".equals(protocol)) {

                    WebUtils.removeAttributeFromFlowScope(context, FederationConstants.PARAM_CONTEXT);
                    LOG.info("SignIn parameters restored and " + FederationConstants.PARAM_CONTEXT + "["
                        + contextKey + "] cleared.");

                } else if ("samlsso".equals(protocol)) {
                    SAMLAuthnRequest authnRequest =
                        (SAMLAuthnRequest)signinParams.get(IdpConstants.SAML_AUTHN_REQUEST);
                    if (authnRequest != null) {
                        WebUtils.putAttributeInFlowScope(context, IdpConstants.SAML_AUTHN_REQUEST, authnRequest);
                    }
                }

            }  else {
                LOG.debug("Error in restoring security context");
            }
        } else {
            LOG.debug("Error in restoring security context");
        }
    }

    public void storeRPConfigInSession(RequestContext context, String replyAddress) throws ProcessingException {

        String realm = (String)WebUtils.getAttributeFromFlowScope(context, IdpConstants.REALM);
        if (realm == null) {
            realm = (String)WebUtils.getAttributeFromFlowScope(context, FederationConstants.PARAM_TREALM);
        }
        Idp idpConfig = (Idp) WebUtils.getAttributeFromFlowScope(context, IdpConstants.IDP_CONFIG);
        if (realm == null || idpConfig == null) {
            return;
        }

        Application serviceConfig = idpConfig.findApplication(realm);
        if (serviceConfig != null) {
            // The application configuration may be shared between requests and users, so it must never be
            // modified with request data. A guessed endpoint is kept in flow scope and in a session-scoped
            // copy of the application only.
            Application sessionConfig = serviceConfig;
            if (serviceConfig.getPassiveRequestorEndpoint() == null) {
                String url = guessPassiveRequestorURL(context, replyAddress, realm);
                WebUtils.putAttributeInFlowScope(context,
                    IdpConstants.GUESSED_PASSIVE_REQUESTOR_ENDPOINT, url);
                sessionConfig = copyApplication(serviceConfig);
                sessionConfig.setPassiveRequestorEndpoint(url);
            }

            @SuppressWarnings("unchecked")
            Map<String, Application> realmConfigMap =
                    (Map<String, Application>)WebUtils
                            .getAttributeFromExternalContext(context, ACTIVE_APPLICATIONS);

            if (realmConfigMap == null) {
                realmConfigMap = new HashMap<>();
                WebUtils.putAttributeInExternalContext(context, ACTIVE_APPLICATIONS, realmConfigMap);
            }

            if (realmConfigMap.get(realm) == null) {
                realmConfigMap.put(realm, sessionConfig);
            }
        }
    }

    protected String guessPassiveRequestorURL(RequestContext context, String replyAddress,
                                              String realm) throws ProcessingException {
        String url = replyAddress;
        if (url != null) {
            try {
                //basic check if the url is correctly formed
                new URL(url);
                // only accept a reply address that is allowed for this application
                if (!endpointAddressValidator.isValidSigninAddress(context, url, realm)) {
                    LOG.warn("Reply address {} is not a valid endpoint for realm {}", url, realm);
                    url = null;
                }
            } catch (Exception e) {
                url = null;
            }
        }
        if (url == null) {
            url = realm;
            try {
                //basic check if the url is correctly formed
                new URL(url);
            } catch (Exception e) {
                throw new ProcessingException(e.getMessage(), e, ProcessingException.TYPE.INVALID_REQUEST);
            }
        }
        return url;
    }

    private static Application copyApplication(Application application) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
                out.writeObject(application);
            }
            try (ObjectInputStream in =
                new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
                return (Application)in.readObject();
            }
        } catch (IOException | ClassNotFoundException e) {
            throw new IllegalStateException("Unable to copy the application configuration", e);
        }
    }
}
