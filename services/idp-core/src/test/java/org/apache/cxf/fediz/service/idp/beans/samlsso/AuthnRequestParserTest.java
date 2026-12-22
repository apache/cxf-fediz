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
package org.apache.cxf.fediz.service.idp.beans.samlsso;

import org.springframework.mock.web.MockHttpServletRequest;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class AuthnRequestParserTest {

    private static final String IDP = "https://idp.example.com/fediz-idp";

    @Test
    public void testDestinationIsRequestURL() {
        assertValid(IDP + "/saml", "/saml");
        assertValid(IDP + "/saml/up", "/saml/up");
        assertValid(IDP + "/saml/krb", "/saml/krb");
    }

    /**
     * A request sent to the entry point is redirected to the login URL before it is parsed
     */
    @Test
    public void testDestinationIsEntryPoint() {
        assertValid(IDP + "/saml", "/saml/up");
        assertValid(IDP + "/saml", "/saml/krb");
        assertValid(IDP + "/saml", "/saml/clientcert");
    }

    /**
     * The paths are defined in the configuration of the web application, so they can be changed
     */
    @Test
    public void testCustomEntryPoint() {
        assertValid(IDP + "/sso", "/sso/up");
        assertValid(IDP + "/sso/up", "/sso/up");
        assertValid(IDP + "/idp/sso", "/idp/sso/up");
        assertNotValid(IDP + "/saml", "/sso/up");
        assertNotValid(IDP + "/ss", "/sso/up");
        assertNotValid(IDP, "/sso/up");
    }

    @Test
    public void testPathParametersAreIgnored() {
        assertValid(IDP + "/saml", "/saml/up;jsessionid=1234");
        assertValid(IDP + "/saml/up", "/saml/up;jsessionid=1234");
        assertNotValid(IDP + "/saml/u", "/saml/up;jsessionid=1234");
    }

    @Test
    public void testRootContextAndPort() {
        MockHttpServletRequest request = createRequest("", "/saml/up");
        request.setServerPort(9443);

        Assertions.assertTrue(
            AuthnRequestParser.isValidDestination("https://idp.example.com:9443/saml", request));
        Assertions.assertTrue(
            AuthnRequestParser.isValidDestination("https://idp.example.com:9443/saml/up", request));
        Assertions.assertFalse(
            AuthnRequestParser.isValidDestination("https://idp.example.com/saml", request));
        Assertions.assertFalse(
            AuthnRequestParser.isValidDestination("https://idp.example.com:9443", request));
        Assertions.assertFalse(
            AuthnRequestParser.isValidDestination("https://idp.example.com:9443/", request));
    }

    @Test
    public void testPrefixOfRequestURLIsRefused() {
        for (String destination : new String[] {"", "h", "https://", "https://idp.example.com",
            "https://idp.example.com/", IDP, IDP + "/", IDP + "/sam", IDP + "/saml/", IDP + "/saml/u"}) {
            assertNotValid(destination, "/saml/up");
        }
    }

    @Test
    public void testOtherDestinationIsRefused() {
        assertNotValid(null, "/saml/up");
        assertNotValid(IDP + "/saml/krb", "/saml/up");
        assertNotValid(IDP + "/saml/up", "/saml");
        assertNotValid(IDP + "/federation", "/saml/up");
        assertNotValid("https://idp.example.com/fediz-idp-realmb/saml", "/saml/up");
        assertNotValid("https://other.example.com/fediz-idp/saml", "/saml/up");
        assertNotValid("http://idp.example.com/fediz-idp/saml", "/saml/up");
    }

    private static void assertValid(String destination, String path) {
        Assertions.assertTrue(
            AuthnRequestParser.isValidDestination(destination, createRequest("/fediz-idp", path)), destination);
    }

    private static void assertNotValid(String destination, String path) {
        Assertions.assertFalse(
            AuthnRequestParser.isValidDestination(destination, createRequest("/fediz-idp", path)), destination);
    }

    private static MockHttpServletRequest createRequest(String contextPath, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", contextPath + path);
        request.setScheme("https");
        request.setServerName("idp.example.com");
        request.setServerPort(443);
        request.setContextPath(contextPath);
        return request;
    }
}
