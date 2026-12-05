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
package org.apache.cxf.fediz.spring.web;

import java.util.Collections;

import org.apache.cxf.fediz.core.RequestState;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.apache.cxf.fediz.spring.web.FederationAuthenticationEntryPoint.SAVED_CONTEXT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

public class FederationAuthenticationFilterTest {

    @AfterEach
    public void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    public void testSessionIdChangedOnSuccessfulLogin() throws Exception {
        FederationAuthenticationFilter filter = new FederationAuthenticationFilter();
        filter.setAuthenticationManager(authentication ->
            new UsernamePasswordAuthenticationToken("alice", null,
                Collections.singletonList(new SimpleGrantedAuthority("ROLE_USER"))));
        filter.afterPropertiesSet();

        String state = "state-123";
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(SAVED_CONTEXT, new RequestState(null, null, null, null, null, null, state, 0L));
        session.setAttribute("appAttribute", "value");
        String originalSessionId = session.getId();

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/j_spring_fediz_security_check");
        request.setServletPath("/j_spring_fediz_security_check");
        request.setSession(session);
        request.setParameter("wa", "wsignin1.0");
        request.setParameter("wresult", "<token/>");
        request.setParameter("wctx", state);

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        assertNotEquals(originalSessionId, request.getSession().getId());
        // Session attributes are kept
        assertEquals("value", request.getSession().getAttribute("appAttribute"));
    }
}
