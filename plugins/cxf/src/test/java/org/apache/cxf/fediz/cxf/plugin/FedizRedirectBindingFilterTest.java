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
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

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
import org.apache.cxf.helpers.IOUtils;
import org.apache.cxf.jaxrs.JAXRSServerFactoryBean;
import org.apache.cxf.jaxrs.lifecycle.SingletonResourceProvider;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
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
