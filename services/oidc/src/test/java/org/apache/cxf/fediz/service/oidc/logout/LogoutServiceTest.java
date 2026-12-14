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
package org.apache.cxf.fediz.service.oidc.logout;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.Arrays;

import javax.ws.rs.core.MultivaluedHashMap;
import javax.ws.rs.core.MultivaluedMap;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.SecurityContext;
import javax.ws.rs.core.UriBuilder;
import javax.ws.rs.core.UriInfo;

import org.apache.cxf.fediz.service.oidc.FedizSubjectCreator;
import org.apache.cxf.jaxrs.ext.MessageContext;
import org.apache.cxf.rs.security.jose.jwa.SignatureAlgorithm;
import org.apache.cxf.rs.security.jose.jws.HmacJwsSignatureProvider;
import org.apache.cxf.rs.security.jose.jws.HmacJwsSignatureVerifier;
import org.apache.cxf.rs.security.jose.jws.JwsJwtCompactProducer;
import org.apache.cxf.rs.security.jose.jwt.JwtClaims;
import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.provider.OAuthDataProvider;
import org.apache.cxf.rs.security.oauth2.utils.OAuthConstants;
import org.apache.cxf.rs.security.oidc.idp.OidcUserSubject;
import org.springframework.mock.web.MockHttpServletRequest;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class LogoutServiceTest {

    private static final byte[] KEY =
        "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

    @Test
    public void testIdTokenHintForClientLogsOut() {
        Response response = logout("alice", idTokenHint("alice", "client-a"), "client-a");
        assertEquals(303, response.getStatus());
    }

    @Test
    public void testIdTokenHintWithoutClientIdLogsOut() {
        Response response = logout("alice", idTokenHint("alice", "client-a"), null);
        assertEquals(303, response.getStatus());
    }

    @Test
    public void testIdTokenHintForAnotherClientRequiresConfirmation() {
        // A token issued to client-b must not confirm a logout that redirects to client-a
        Response response = logout("alice", idTokenHint("alice", "client-b"), "client-a");
        assertConfirmationRequired(response);
    }

    @Test
    public void testIdTokenHintWithMultipleAudiencesLogsOut() {
        Response response = logout("alice", idTokenHint("alice", "client-b", "client-a"), "client-a");
        assertEquals(303, response.getStatus());
    }

    @Test
    public void testIdTokenHintForAnotherUserRequiresConfirmation() {
        Response response = logout("alice", idTokenHint("bob", "client-a"), "client-a");
        assertConfirmationRequired(response);
    }

    @Test
    public void testNoIdTokenHintRequiresConfirmation() {
        Response response = logout("alice", null, "client-a");
        assertConfirmationRequired(response);
    }

    private static void assertConfirmationRequired(Response response) {
        assertEquals(200, response.getStatus());
        assertTrue(response.getEntity() instanceof LogoutConfirmation);
    }

    private static String idTokenHint(String subject, String... audiences) {
        JwtClaims claims = new JwtClaims();
        claims.setSubject(subject);
        claims.setIssuer("https://localhost/idp");
        if (audiences.length == 1) {
            claims.setAudience(audiences[0]);
        } else {
            claims.setAudiences(Arrays.asList(audiences));
        }
        long now = System.currentTimeMillis() / 1000L;
        claims.setIssuedAt(now);
        claims.setExpiryTime(now + 300L);
        return new JwsJwtCompactProducer(claims)
            .signWith(new HmacJwsSignatureProvider(KEY, SignatureAlgorithm.HS256));
    }

    private static Response logout(String userName, String idTokenHint, String clientId) {
        LogoutService service = new LogoutService();
        service.setJwsVerifier(new HmacJwsSignatureVerifier(KEY, SignatureAlgorithm.HS256));
        service.setRelativeIdpLogoutUri("../idp/logout");
        service.setDataProvider(proxy(OAuthDataProvider.class, (method, args) -> {
            if ("getClient".equals(method)) {
                String id = (String)args[0];
                Client client = new Client(id, "secret", true, id);
                client.getProperties().put("post_logout_redirect_uris", "https://localhost/" + id + "/logout");
                return client;
            }
            return null;
        }));
        service.setSubjectCreator(new FedizSubjectCreator() {
            @Override
            public OidcUserSubject createUserSubject(MessageContext mc, MultivaluedMap<String, String> params) {
                return new OidcUserSubject(userName);
            }
        });

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.getSession();
        SecurityContext sc = proxy(SecurityContext.class, (method, args) ->
            "getUserPrincipal".equals(method) ? (Principal)() -> userName : null);
        URI absolutePath = URI.create("https://localhost/oidc/logout");
        UriInfo uriInfo = proxy(UriInfo.class, (method, args) -> {
            if ("getAbsolutePath".equals(method)) {
                return absolutePath;
            }
            return "getAbsolutePathBuilder".equals(method) ? UriBuilder.fromUri(absolutePath) : null;
        });
        MessageContext mc = proxy(MessageContext.class, (method, args) -> {
            switch (method) {
            case "getSecurityContext":
                return sc;
            case "getHttpServletRequest":
                return request;
            case "getUriInfo":
                return uriInfo;
            default:
                return null;
            }
        });
        try {
            java.lang.reflect.Field field = LogoutService.class.getDeclaredField("mc");
            field.setAccessible(true);
            field.set(service, mc);
        } catch (ReflectiveOperationException ex) {
            throw new IllegalStateException(ex);
        }

        MultivaluedMap<String, String> params = new MultivaluedHashMap<>();
        if (idTokenHint != null) {
            params.putSingle("id_token_hint", idTokenHint);
        }
        if (clientId != null) {
            params.putSingle(OAuthConstants.CLIENT_ID, clientId);
        }
        return service.initiateLogoutPost(params);
    }

    private interface Handler {
        Object invoke(String method, Object[] args);
    }

    private static <T> T proxy(Class<T> type, Handler handler) {
        return type.cast(Proxy.newProxyInstance(LogoutServiceTest.class.getClassLoader(),
            new Class<?>[] {type}, (p, method, args) -> handler.invoke(method.getName(), args)));
    }
}
