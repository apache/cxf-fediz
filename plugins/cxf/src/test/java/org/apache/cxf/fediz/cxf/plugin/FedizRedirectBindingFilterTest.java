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
package org.apache.cxf.fediz.cxf.plugin;

import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.URL;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.container.ContainerResponseContext;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Element;

import org.apache.cxf.endpoint.Server;
import org.apache.cxf.fediz.core.SecurityTokenThreadLocal;
import org.apache.cxf.fediz.cxf.plugin.state.ResponseState;
import org.apache.cxf.helpers.IOUtils;
import org.apache.cxf.jaxrs.JAXRSServerFactoryBean;
import org.apache.cxf.jaxrs.lifecycle.SingletonResourceProvider;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that FedizRedirectBindingFilter never lets an unauthenticated request reach the protected
 * resource method, in particular a WS-Federation sign-out cleanup request (wa=wsignoutcleanup1.0).
 */
public class FedizRedirectBindingFilterTest {

    private static final AtomicInteger INVOCATIONS = new AtomicInteger();

    private static Server server;
    private static FedizRedirectBindingFilter filter;
    private static String address;

    @Path("/service")
    public static class ProtectedResource {
        @GET
        @Produces("text/plain")
        public String get() {
            INVOCATIONS.incrementAndGet();
            return "protected content";
        }

        @POST
        @Produces("text/plain")
        public String post() {
            INVOCATIONS.incrementAndGet();
            return "protected content";
        }

        @POST
        @Path("/echo")
        @Produces("text/plain")
        public String echo(String body) {
            INVOCATIONS.incrementAndGet();
            return "[" + body + "]";
        }
    }

    @BeforeAll
    public static void startServer() throws Exception {
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        address = "http://localhost:" + port + "/fediztest/secure";

        filter = new FedizRedirectBindingFilter();
        filter.setConfigFile(
            FedizRedirectBindingFilterTest.class.getResource("/fediz_cxf_test_config.xml").getPath());
        filter.configure();

        JAXRSServerFactoryBean sf = new JAXRSServerFactoryBean();
        sf.setAddress(address);
        sf.setResourceClasses(ProtectedResource.class);
        sf.setResourceProvider(ProtectedResource.class,
                               new SingletonResourceProvider(new ProtectedResource()));
        sf.setProvider(filter);
        server = sf.create();
    }

    @AfterAll
    public static void stopServer() throws Exception {
        if (server != null) {
            server.stop();
            server.destroy();
        }
        if (filter != null) {
            filter.cleanup();
        }
    }

    @BeforeEach
    public void resetCounter() {
        INVOCATIONS.set(0);
    }

    @Test
    public void testUnauthenticatedGetIsRedirected() throws Exception {
        HttpURLConnection connection = open(address + "/service");
        assertEquals(303, connection.getResponseCode());
        assertTrue(connection.getHeaderField("Location").contains("wa=wsignin1.0"));
        assertEquals(0, INVOCATIONS.get());
    }

    /**
     * The state cookie Path is taken from the request URI, which must not be able to add attributes to the
     * cookie (e.g. to widen its Path)
     */
    @Test
    public void testRequestUriCannotAddStateCookieAttributes() throws Exception {
        HttpURLConnection connection = open(address + "/service;Path=/;Max-Age=999999");
        assertEquals(303, connection.getResponseCode());

        String stateCookie = null;
        for (String setCookie : connection.getHeaderFields().get("Set-Cookie")) {
            if (setCookie.startsWith(AbstractServiceProviderFilter.SECURITY_CONTEXT_STATE + "=")) {
                stateCookie = setCookie;
            }
        }
        assertTrue(stateCookie != null && stateCookie.contains(";Path=/fediztest/secure/service;"), stateCookie);
        assertFalse(stateCookie.contains(";Path=/;"), stateCookie);
        assertFalse(stateCookie.contains("Max-Age"), stateCookie);
        assertEquals(0, INVOCATIONS.get());
    }

    /**
     * The filter must not consume the body of a POST from an authenticated user, whatever its content type
     */
    @Test
    public void testAuthenticatedPostKeepsBody() throws Exception {
        String cookies = authenticate();

        HttpURLConnection connection = postEcho(cookies, "application/json", "{\"a\":1}");
        assertEquals(200, connection.getResponseCode());
        assertEquals("[{\"a\":1}]", readBody(connection));

        connection = postEcho(cookies, "application/x-www-form-urlencoded", "a=1&b=2");
        assertEquals(200, connection.getResponseCode());
        assertEquals("[a=1&b=2]", readBody(connection));
        assertEquals(2, INVOCATIONS.get());
    }

    /**
     * A POST that is not a form post (so cannot be a sign-in response) from an unauthenticated user is still
     * redirected to the IdP
     */
    @Test
    public void testUnauthenticatedNonFormPostIsRedirected() throws Exception {
        HttpURLConnection connection = postEcho(null, "application/json", "{\"wa\":\"wsignin1.0\"}");
        assertEquals(303, connection.getResponseCode());
        assertTrue(connection.getHeaderField("Location").contains("wa=wsignin1.0"));
        assertEquals(0, INVOCATIONS.get());
    }

    /**
     * The form body read before the user is authenticated is limited in size
     */
    @Test
    public void testOversizedFormPostIsRejected() throws Exception {
        long maxFormContentLength = filter.getMaxFormContentLength();
        filter.setMaxFormContentLength(100);
        try {
            StringBuilder form = new StringBuilder("wa=wsignin1.0&wresult=");
            for (int i = 0; i < 100; i++) {
                form.append('x');
            }
            HttpURLConnection connection = postEcho(null, "application/x-www-form-urlencoded", form.toString());
            assertEquals(413, connection.getResponseCode());

            // Also without a Content-Length
            connection = open(address + "/service/echo");
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setChunkedStreamingMode(16);
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            connection.getOutputStream().write(form.toString().getBytes(StandardCharsets.UTF_8));
            assertEquals(413, connection.getResponseCode());
            assertEquals(0, INVOCATIONS.get());
        } finally {
            filter.setMaxFormContentLength(maxFormContentLength);
        }
    }

    /**
     * Store a response state for a signed-in user, as after a successful sign-in, and return the cookies
     */
    private static String authenticate() {
        String contextKey = UUID.randomUUID().toString();
        String state = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();
        ResponseState responseState =
            new ResponseState("<Assertion/>", state, "/fediztest", null, now, now + 60000L);
        responseState.setSubject("alice");
        responseState.setRoles(Collections.emptyList());
        responseState.setClaims(Collections.emptyList());
        filter.getStateManager().setResponseState(contextKey, responseState);
        return AbstractServiceProviderFilter.SECURITY_CONTEXT_TOKEN + "=" + contextKey + "; "
            + AbstractServiceProviderFilter.SECURITY_CONTEXT_STATE + "=" + state;
    }

    private static HttpURLConnection postEcho(String cookies, String contentType, String body) throws Exception {
        HttpURLConnection connection = open(address + "/service/echo");
        connection.setRequestMethod("POST");
        connection.setDoOutput(true);
        connection.setRequestProperty("Content-Type", contentType);
        if (cookies != null) {
            connection.setRequestProperty("Cookie", cookies);
        }
        connection.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
        return connection;
    }

    private static String readBody(HttpURLConnection connection) throws Exception {
        try (InputStream is = connection.getInputStream()) {
            return IOUtils.toString(is, "UTF-8");
        }
    }

    @Test
    public void testSignoutCleanupGetDoesNotInvokeResource() throws Exception {
        HttpURLConnection connection = open(address + "/service?wa=wsignoutcleanup1.0&x=1");
        assertSignoutCleanupResponse(connection);
    }

    @Test
    public void testSignoutCleanupPostDoesNotInvokeResource() throws Exception {
        HttpURLConnection connection = open(address + "/service");
        connection.setRequestMethod("POST");
        connection.setDoOutput(true);
        connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        connection.getOutputStream().write("wa=wsignoutcleanup1.0".getBytes(StandardCharsets.UTF_8));
        assertSignoutCleanupResponse(connection);
    }

    /**
     * A sign-in response whose wctx matches a saved request state, but that comes from a browser without the
     * matching state cookie, must be refused before the token is processed (login CSRF). It must also leave
     * the saved request state, so that the browser that started the sign-in can still complete it.
     */
    @Test
    public void testSignInWithoutStateCookieIsRefused() throws Exception {
        String[] stateAndCookie = startSignIn();

        // Without the cookie, as when an attacker makes the victim's browser post the response
        HttpURLConnection connection = postSignIn(stateAndCookie[0], null);
        assertEquals(403, connection.getResponseCode());

        // With a different cookie
        connection = postSignIn(stateAndCookie[0], AbstractServiceProviderFilter.SECURITY_CONTEXT_STATE + "=other");
        assertEquals(403, connection.getResponseCode());

        // The browser that started the sign-in gets past the state checks (the token itself is invalid)
        connection = postSignIn(stateAndCookie[0], stateAndCookie[1]);
        assertEquals(401, connection.getResponseCode());
        assertEquals(0, INVOCATIONS.get());
    }

    /**
     * Start a sign-in: returns the wctx sent to the IdP, and the state cookie set in the browser
     */
    private static String[] startSignIn() throws Exception {
        HttpURLConnection connection = open(address + "/service");
        assertEquals(303, connection.getResponseCode());
        String location = connection.getHeaderField("Location");
        Matcher wctx = Pattern.compile("[?&]wctx=([^&]+)").matcher(location);
        assertTrue(wctx.find(), location);
        String state = URLDecoder.decode(wctx.group(1), "UTF-8");

        String cookie = null;
        for (String setCookie : connection.getHeaderFields().get("Set-Cookie")) {
            if (setCookie.startsWith(AbstractServiceProviderFilter.SECURITY_CONTEXT_STATE + "=")) {
                cookie = setCookie.split(";")[0];
            }
        }
        assertEquals(AbstractServiceProviderFilter.SECURITY_CONTEXT_STATE + "=" + state, cookie);
        return new String[] {state, cookie};
    }

    private static HttpURLConnection postSignIn(String state, String cookie) throws Exception {
        HttpURLConnection connection = open(address + "/service");
        connection.setRequestMethod("POST");
        connection.setDoOutput(true);
        connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        if (cookie != null) {
            connection.setRequestProperty("Cookie", cookie);
        }
        String form = "wa=wsignin1.0&wctx=" + URLEncoder.encode(state, "UTF-8")
            + "&wresult=" + URLEncoder.encode("<RequestSecurityTokenResponse/>", "UTF-8");
        connection.getOutputStream().write(form.getBytes(StandardCharsets.UTF_8));
        return connection;
    }

    @Test
    public void testResponseFilterClearsSecurityTokenThreadLocal() throws Exception {
        Element token = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .newDocument().createElement("Assertion");
        SecurityTokenThreadLocal.setToken(token);
        try {
            filter.filter(dummy(ContainerRequestContext.class), dummy(ContainerResponseContext.class));
            assertNull(SecurityTokenThreadLocal.getToken());
        } finally {
            SecurityTokenThreadLocal.setToken(null);
        }
    }

    private static void assertSignoutCleanupResponse(HttpURLConnection connection) throws Exception {
        assertEquals(200, connection.getResponseCode());
        assertEquals(0, INVOCATIONS.get(), "Protected resource method invoked without authentication");
        assertEquals("image/jpeg", connection.getContentType());
        byte[] expected;
        try (InputStream is = FedizRedirectBindingFilter.class.getClassLoader()
            .getResourceAsStream("logout.jpg")) {
            expected = IOUtils.readBytesFromStream(is);
        }
        try (InputStream is = connection.getInputStream()) {
            assertArrayEquals(expected, IOUtils.readBytesFromStream(is));
        }
    }

    private static HttpURLConnection open(String url) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
        connection.setInstanceFollowRedirects(false);
        return connection;
    }

    private static <T> T dummy(Class<T> type) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
            (proxy, method, args) -> null));
    }
}
