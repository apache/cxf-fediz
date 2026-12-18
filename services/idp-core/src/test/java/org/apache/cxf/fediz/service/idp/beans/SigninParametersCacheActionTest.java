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

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.beans.wsfed.WfreshParser;
import org.apache.cxf.fediz.service.idp.domain.Application;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.util.WebUtils;
import org.apache.cxf.ws.security.tokenstore.SecurityToken;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SigninParametersCacheActionTest {

    private static final String REALM = "https://localhost:8443/fedizhelloworld/";

    @Test
    public void testStoreAndRestoreSigninParameters() throws Exception {
        MockRequestContext context = newRequestContext(newApplication());
        context.getFlowScope().put(IdpConstants.REALM, REALM);
        context.getFlowScope().put(IdpConstants.RETURN_ADDRESS, "https://localhost:8443/reply");

        SigninParametersCacheAction action = newAction();
        action.store(context, "wsfed");
        String uuidKey = context.getFlowScope().getString(IdpConstants.TRUSTED_IDP_CONTEXT);
        assertNotNull(uuidKey);
        assertNull(WebUtils.getAttributeFromExternalContext(context, uuidKey));
        assertNotNull(WebUtils.getAttributeFromExternalContext(context,
            IdpConstants.SIGNIN_PARAMS_SESSION_PREFIX + uuidKey));

        MockRequestContext responseContext = new MockRequestContext();
        responseContext.setExternalContext(context.getExternalContext());
        action.restore(responseContext, uuidKey, "wsfed");
        assertEquals(REALM, responseContext.getFlowScope().get(IdpConstants.REALM));
        assertEquals("https://localhost:8443/reply",
            responseContext.getFlowScope().get(IdpConstants.RETURN_ADDRESS));
        assertEquals(Boolean.TRUE, responseContext.getFlowScope().get(IdpConstants.SIGNIN_PARAMS_RESTORED));
    }

    @Test
    public void testSigninParametersCanBeRestoredOnlyOnce() throws Exception {
        MockRequestContext context = newRequestContext(newApplication());
        context.getFlowScope().put(IdpConstants.RETURN_ADDRESS, "https://localhost:8443/reply");

        SigninParametersCacheAction action = newAction();
        action.store(context, "wsfed");
        String uuidKey = context.getFlowScope().getString(IdpConstants.TRUSTED_IDP_CONTEXT);

        MockRequestContext responseContext = new MockRequestContext();
        responseContext.setExternalContext(context.getExternalContext());
        action.restore(responseContext, uuidKey, "wsfed");
        assertEquals(REALM, responseContext.getFlowScope().get(IdpConstants.REALM));

        // The cached entry is removed from the session once it has been restored
        assertNull(WebUtils.getAttributeFromExternalContext(context,
            IdpConstants.SIGNIN_PARAMS_SESSION_PREFIX + uuidKey));

        MockRequestContext replayContext = new MockRequestContext();
        replayContext.setExternalContext(context.getExternalContext());
        action.restore(replayContext, uuidKey, "wsfed");
        assertNull(replayContext.getFlowScope().get(IdpConstants.REALM));
        assertNull(replayContext.getFlowScope().get(IdpConstants.RETURN_ADDRESS));
        assertNull(replayContext.getFlowScope().get(IdpConstants.SIGNIN_PARAMS_RESTORED));
    }

    @Test
    public void testRestoreIgnoresUnrelatedSessionAttributes() throws Exception {
        MockRequestContext context = new MockRequestContext();
        Map<String, Object> unrelated = new HashMap<>();
        unrelated.put(IdpConstants.REALM, "urn:injected");
        WebUtils.putAttributeInExternalContext(context, SigninParametersCacheAction.ACTIVE_APPLICATIONS,
            unrelated);
        WebUtils.putAttributeInExternalContext(context, "some-key", new SecurityToken("id"));

        SigninParametersCacheAction action = newAction();
        action.restore(context, SigninParametersCacheAction.ACTIVE_APPLICATIONS, "wsfed");
        action.restore(context, "some-key", "wsfed");
        // a well-formed UUID that does not name a cached parameter map
        action.restore(context, "123e4567-e89b-12d3-a456-426614174000", "wsfed");

        assertNull(context.getFlowScope().get(IdpConstants.REALM));
        assertNull(context.getFlowScope().get(IdpConstants.SIGNIN_PARAMS_RESTORED));
    }

    @Test
    public void testIdpTokenLookupIgnoresUnrelatedSessionAttributes() throws Exception {
        MockRequestContext context = new MockRequestContext();
        IdpTokenExpiredAction expiredAction = new IdpTokenExpiredAction();
        WfreshParser wfreshParser = new WfreshParser();

        // An unprefixed attribute (or one of a different type) must never be used as the IdP token
        WebUtils.putAttributeInExternalContext(context, "urn:realm", new SecurityToken("id"));
        WebUtils.putAttributeInExternalContext(context, IdpConstants.idpTokenSessionKey("urn:other"),
            Collections.emptyMap());
        assertTrue(expiredAction.isTokenExpired("urn:realm", context));
        assertTrue(expiredAction.isTokenExpired("urn:other", context));
        assertTrue(expiredAction.isTokenExpired(null, context));
        assertTrue(wfreshParser.authenticationRequired(null, "urn:realm", context));
        assertTrue(wfreshParser.authenticationRequired(null, "urn:other", context));

        WebUtils.putAttributeInExternalContext(context, IdpConstants.idpTokenSessionKey("urn:realm"),
            new SecurityToken("id"));
        assertFalse(expiredAction.isTokenExpired("urn:realm", context));
        assertFalse(wfreshParser.authenticationRequired(null, "urn:realm", context));
    }

    private static SigninParametersCacheAction newAction() {
        return new SigninParametersCacheAction();
    }

    private static Application newApplication() {
        Application application = new Application();
        application.setRealm(REALM);
        application.setServiceDisplayName("Fedizhelloworld");
        return application;
    }

    private static MockRequestContext newRequestContext(Application application) {
        Idp idp = new Idp();
        idp.setRealm("urn:org:apache:cxf:fediz:idp:realm-A");
        idp.setApplications(Collections.singletonList(application));

        MockRequestContext context = new MockRequestContext();
        context.getFlowScope().put(IdpConstants.IDP_CONFIG, idp);
        context.getFlowScope().put(IdpConstants.REALM, REALM);
        return context;
    }
}
