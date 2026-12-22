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

import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyStore;
import java.util.Collections;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.ws.rs.ProcessingException;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import org.apache.cxf.jaxrs.client.WebClient;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Check that the TLS configuration of the outgoing connections of the IdP (cxf-tls.xml) verifies that the
 * certificate of the server was issued for the host that the IdP connects to.
 */
public class TLSHostnameVerificationTest {

    private static HttpsServer server;

    @BeforeAll
    public static void startServer() throws Exception {
        // The certificate is trusted by idp-ssl-trust.jks, and was issued for "localhost"
        char[] password = "tompass".toCharArray();
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream is = TLSHostnameVerificationTest.class.getResourceAsStream("/idp-ssl-key.jks")) {
            keyStore.load(is, password);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, password);
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), null, null);

        server = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(sslContext));
        server.createContext("/", exchange -> {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        server.start();
    }

    @AfterAll
    public static void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    public void acceptCertificateIssuedForHost() {
        Assertions.assertEquals(204, get("localhost"));
    }

    @Test
    public void rejectCertificateIssuedForAnotherHost() {
        ProcessingException ex = Assertions.assertThrows(ProcessingException.class, () -> get("127.0.0.1"));

        Throwable cause = ex;
        while (cause != null && !(cause instanceof SSLException)) {
            cause = cause.getCause();
        }
        Assertions.assertNotNull(cause, "Expected a TLS failure, but got: " + ex);
    }

    private static int get(String host) {
        String address = "https://" + host + ":" + server.getAddress().getPort() + "/";
        return WebClient.create(address, Collections.emptyList(), "cxf-tls.xml").get().getStatus();
    }
}
