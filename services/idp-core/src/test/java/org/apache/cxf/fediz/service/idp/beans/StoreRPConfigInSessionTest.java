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
import java.util.Map;

import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Application;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.util.WebUtils;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;

public class StoreRPConfigInSessionTest {

    private static final String REALM = "https://localhost:8443/fedizhelloworld/";

    @Test
    public void testStoreRPConfigDoesNotModifySharedApplication() throws Exception {
        Application application = newApplication();
        MockRequestContext context = newRequestContext(application);

        String wreply = "https://localhost:8443/fedizhelloworld/secure/fedservlet";
        newAction().storeRPConfigInSession(context, wreply);

        assertNull(application.getPassiveRequestorEndpoint());
        assertEquals(wreply,
            context.getFlowScope().get(IdpConstants.GUESSED_PASSIVE_REQUESTOR_ENDPOINT));

        Application sessionCopy = getRealmConfigMap(context).get(REALM);
        assertNotSame(application, sessionCopy);
        assertEquals(wreply, sessionCopy.getPassiveRequestorEndpoint());
        assertEquals(application.getServiceDisplayName(), sessionCopy.getServiceDisplayName());
    }

    @Test
    public void testStoreRPConfigIgnoresDisallowedReplyAddress() throws Exception {
        Application application = newApplication();
        MockRequestContext context = newRequestContext(application);

        newAction().storeRPConfigInSession(context, "https://attacker.example.com/collect");

        assertNull(application.getPassiveRequestorEndpoint());
        // Falls back to the (configured) realm of the application
        assertEquals(REALM, getRealmConfigMap(context).get(REALM).getPassiveRequestorEndpoint());
        assertEquals(REALM, context.getFlowScope().get(IdpConstants.GUESSED_PASSIVE_REQUESTOR_ENDPOINT));
    }

    @Test
    public void testStoreRPConfigKeepsConfiguredEndpoint() throws Exception {
        Application application = newApplication();
        String configured = "https://localhost:8443/fedizhelloworld/configured";
        application.setPassiveRequestorEndpoint(configured);
        MockRequestContext context = newRequestContext(application);

        newAction().storeRPConfigInSession(context, "https://localhost:8443/fedizhelloworld/other");

        assertEquals(configured, application.getPassiveRequestorEndpoint());
        assertNull(context.getFlowScope().get(IdpConstants.GUESSED_PASSIVE_REQUESTOR_ENDPOINT));
        assertEquals(configured, getRealmConfigMap(context).get(REALM).getPassiveRequestorEndpoint());
    }

    private static SigninParametersCacheAction newAction() {
        SigninParametersCacheAction action = new SigninParametersCacheAction();
        ReflectionTestUtils.setField(action, "endpointAddressValidator", new EndpointAddressValidator());
        return action;
    }

    private static Application newApplication() {
        Application application = new Application();
        application.setRealm(REALM);
        application.setServiceDisplayName("Fedizhelloworld");
        application.setPassiveRequestorEndpointConstraint("https://localhost:?(\\d)*/.*");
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

    @SuppressWarnings("unchecked")
    private static Map<String, Application> getRealmConfigMap(MockRequestContext context) {
        return (Map<String, Application>)WebUtils.getAttributeFromExternalContext(context,
            SigninParametersCacheAction.ACTIVE_APPLICATIONS);
    }
}
