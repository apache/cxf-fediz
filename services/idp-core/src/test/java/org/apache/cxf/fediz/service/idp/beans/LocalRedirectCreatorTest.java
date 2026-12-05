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

import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import org.apache.cxf.fediz.service.idp.beans.samlsso.LocalRedirectCreator;
import org.apache.cxf.fediz.service.idp.beans.wsfed.LocalFederationRedirectCreator;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class LocalRedirectCreatorTest {

    private static final String IDP_URL = "https://localhost:9443/fediz-idp/federation";

    @Test
    public void testSAMLRedirectEncodesRelayState() throws Exception {
        MockRequestContext context = new MockRequestContext();
        String relayState = "abc&Signature=injected&x=1%2+";
        context.getFlowScope().put("RelayState", relayState);
        context.getFlowScope().put("SAMLRequest", "fZJdT8Iw=");
        context.getFlowScope().put("SigAlg", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
        context.getFlowScope().put("Signature", "c2ln+/=");

        String url = new LocalRedirectCreator().createRedirectURL(context, createIdp());

        assertTrue(url.startsWith(IDP_URL + "?"));
        Map<String, String> params = parseQuery(url);
        assertEquals(4, params.size());
        assertEquals(relayState, params.get("RelayState"));
        assertEquals("fZJdT8Iw=", params.get("SAMLRequest"));
        assertEquals("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", params.get("SigAlg"));
        assertEquals("c2ln+/=", params.get("Signature"));
    }

    @Test
    public void testSAMLRedirectWithoutSignature() throws Exception {
        MockRequestContext context = new MockRequestContext();
        context.getFlowScope().put("RelayState", "state");
        context.getFlowScope().put("SAMLRequest", "fZJdT8Iw=");

        Map<String, String> params = parseQuery(new LocalRedirectCreator().createRedirectURL(context, createIdp()));
        assertEquals(2, params.size());
        assertFalse(params.containsKey("SigAlg"));
        assertFalse(params.containsKey("Signature"));
    }

    @Test
    public void testFederationRedirectEncodesParameters() throws Exception {
        MockRequestContext context = new MockRequestContext();
        String wctx = "ctx&wreply=https://evil.example/&a=%41+b";
        context.getFlowScope().put("wreply", "https://localhost/app/?a=1&b=2");
        context.getFlowScope().put("wtrealm", "urn:org:apache:cxf:fediz:fedizhelloworld");
        context.getFlowScope().put("wctx", wctx);
        context.getFlowScope().put("wfresh", "10");
        context.getFlowScope().put("whr", "urn:org:apache:cxf:fediz:idp:realm-B");

        String url = new LocalFederationRedirectCreator().createRedirectURL(context, createIdp());

        assertTrue(url.startsWith(IDP_URL + "?wa=wsignin1.0&"));
        Map<String, String> params = parseQuery(url);
        assertEquals(6, params.size());
        assertEquals("wsignin1.0", params.get("wa"));
        assertEquals("https://localhost/app/?a=1&b=2", params.get("wreply"));
        assertEquals("urn:org:apache:cxf:fediz:fedizhelloworld", params.get("wtrealm"));
        assertEquals(wctx, params.get("wctx"));
        assertEquals("10", params.get("wfresh"));
        assertEquals("urn:org:apache:cxf:fediz:idp:realm-B", params.get("whr"));
        assertFalse(params.containsKey("wreq"));
    }

    private static Idp createIdp() throws Exception {
        Idp idp = new Idp();
        idp.setIdpUrl(new URL(IDP_URL));
        return idp;
    }

    /**
     * Parse the query string, failing if a parameter name occurs more than once
     */
    private static Map<String, String> parseQuery(String url) {
        Map<String, String> params = new HashMap<>();
        for (String pair : url.substring(url.indexOf('?') + 1).split("&")) {
            int idx = pair.indexOf('=');
            String name = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
            String value = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
            assertFalse(params.containsKey(name), "Duplicate parameter " + name);
            params.put(name, value);
        }
        return params;
    }
}
