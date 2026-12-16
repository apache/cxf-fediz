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
package org.apache.cxf.fediz.jetty9;

import java.lang.reflect.Proxy;
import java.net.URL;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import javax.servlet.ServletContext;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.core.RequestState;
import org.apache.cxf.fediz.core.config.FedizContext;
import org.eclipse.jetty.security.Authenticator.AuthConfiguration;
import org.eclipse.jetty.security.DefaultIdentityService;
import org.eclipse.jetty.server.Authentication;
import org.eclipse.jetty.server.UserIdentity;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class FederationAuthenticatorTest {

    private static final String STATE = "ac9f7b2e-5d1c-4d43-9a3f-1b6e0f2a7c11";

    /**
     * The saved wctx/RelayState is used up by a sign-in attempt, so a second sign-in response with the same
     * state is refused before its token is processed
     */
    @Test
    public void testSavedStateIsOnlyUsedOnce() throws Exception {
        CountingLoginService loginService = new CountingLoginService();
        FederationAuthenticator authenticator = createAuthenticator(loginService);

        Map<String, Object> sessionAttributes = new HashMap<>();
        sessionAttributes.put(FederationAuthenticator.J_CONTEXT, new RequestState(
            null, null, null, null, null, null, STATE, System.currentTimeMillis()));
        HttpSession session = session(sessionAttributes);

        // The first sign-in response with the saved state reaches the login service (which rejects it)
        int[] status = new int[1];
        Authentication auth = authenticator.validateRequest(signInRequest(session), response(status), true);
        Assertions.assertEquals(Authentication.UNAUTHENTICATED, auth);
        Assertions.assertEquals(1, loginService.logins.get());
        Assertions.assertNull(sessionAttributes.get(FederationAuthenticator.J_CONTEXT),
            "The saved state must be removed once it has been used");

        // A second sign-in response with the same state is refused before the token is processed
        status[0] = 0;
        auth = authenticator.validateRequest(signInRequest(session), response(status), true);
        Assertions.assertEquals(Authentication.UNAUTHENTICATED, auth);
        Assertions.assertEquals(HttpServletResponse.SC_FORBIDDEN, status[0]);
        Assertions.assertEquals(1, loginService.logins.get(), "The token must not be processed again");
    }

    /**
     * A sign-in response with the wrong state is refused, and does not remove the saved state
     */
    @Test
    public void testWrongStateDoesNotRemoveSavedState() throws Exception {
        CountingLoginService loginService = new CountingLoginService();
        FederationAuthenticator authenticator = createAuthenticator(loginService);

        Map<String, Object> sessionAttributes = new HashMap<>();
        RequestState requestState = new RequestState(
            null, null, null, null, null, null, "some-other-state", System.currentTimeMillis());
        sessionAttributes.put(FederationAuthenticator.J_CONTEXT, requestState);

        int[] status = new int[1];
        Authentication auth =
            authenticator.validateRequest(signInRequest(session(sessionAttributes)), response(status), true);
        Assertions.assertEquals(Authentication.UNAUTHENTICATED, auth);
        Assertions.assertEquals(HttpServletResponse.SC_FORBIDDEN, status[0]);
        Assertions.assertEquals(0, loginService.logins.get());
        Assertions.assertSame(requestState, sessionAttributes.get(FederationAuthenticator.J_CONTEXT));
    }

    private static FederationAuthenticator createAuthenticator(FederationLoginService loginService) {
        URL config = FederationAuthenticatorTest.class.getResource("/fediz_config.xml");
        FederationAuthenticator authenticator = new FederationAuthenticator();
        authenticator.setConfigFile(config.getPath());
        authenticator.setConfiguration(proxy(AuthConfiguration.class, (method, args) -> {
            switch (method) {
            case "getLoginService":
                return loginService;
            case "getIdentityService":
                return new DefaultIdentityService();
            case "getInitParameterNames":
                return Collections.emptySet();
            default:
                return null;
            }
        }));
        return authenticator;
    }

    private static HttpServletRequest signInRequest(HttpSession session) {
        Map<String, String> params = new HashMap<>();
        params.put(FederationConstants.PARAM_ACTION, FederationConstants.ACTION_SIGNIN);
        params.put(FederationConstants.PARAM_RESULT, "<RequestSecurityTokenResponseCollection/>");
        params.put(FederationConstants.PARAM_CONTEXT, STATE);
        return proxy(HttpServletRequest.class, (method, args) -> {
            switch (method) {
            case "getSession":
                return session;
            case "getParameter":
                return params.get((String)args[0]);
            case "getRequestURL":
                return new StringBuffer("http://localhost/fedizhelloworld/secure/fedservlet");
            case "getMethod":
                return "POST";
            default:
                return null;
            }
        });
    }

    private static HttpSession session(Map<String, Object> attributes) {
        ServletContext servletContext = proxy(ServletContext.class,
            (method, args) -> "getContextPath".equals(method) ? "" : null);
        return proxy(HttpSession.class, (method, args) -> {
            switch (method) {
            case "getServletContext":
                return servletContext;
            case "getAttribute":
                return attributes.get((String)args[0]);
            case "setAttribute":
                attributes.put((String)args[0], args[1]);
                return null;
            case "removeAttribute":
                attributes.remove((String)args[0]);
                return null;
            default:
                return null;
            }
        });
    }

    private static HttpServletResponse response(int[] status) {
        return proxy(HttpServletResponse.class, (method, args) -> {
            if ("sendError".equals(method)) {
                status[0] = (Integer)args[0];
            }
            return null;
        });
    }

    @FunctionalInterface
    private interface Handler {
        Object invoke(String method, Object[] args);
    }

    private static <T> T proxy(Class<T> type, Handler handler) {
        return type.cast(Proxy.newProxyInstance(FederationAuthenticatorTest.class.getClassLoader(),
            new Class<?>[] {type}, (p, method, args) -> {
                Object result = handler.invoke(method.getName(), args);
                if (result == null && method.getReturnType() == boolean.class) {
                    return Boolean.FALSE;
                } else if (result == null && method.getReturnType() == int.class) {
                    return 0;
                } else if (result == null && method.getReturnType() == long.class) {
                    return 0L;
                }
                return result;
            }));
    }

    /**
     * Counts the sign-in tokens it is given, and rejects them all
     */
    private static final class CountingLoginService extends FederationLoginService {
        private final AtomicInteger logins = new AtomicInteger();

        @Override
        public UserIdentity login(String username, Object credentials, FedizContext config) {
            logins.incrementAndGet();
            return null;
        }
    }
}
