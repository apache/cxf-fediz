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

package org.apache.cxf.fediz.core.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CookieUtilsTest {

    @Test
    void testCookieIsHttpOnly() {
        String cookie = CookieUtils.createCookie("name", "value", "/path", "example.com", 120000L);
        assertTrue(cookie.startsWith("name=value;Path=/path;Domain=example.com;Expires="));
        assertTrue(cookie.contains(";HttpOnly"));
        assertFalse(cookie.contains(";Secure"));
    }

    @Test
    void testSecureCookie() {
        String cookie = CookieUtils.createCookie("name", "value", "/path", null, 120000L, true);
        assertTrue(cookie.contains(";HttpOnly"));
        assertTrue(cookie.endsWith(";Secure"));
        assertFalse(cookie.contains(";Domain="));
    }

    @Test
    void testPathCannotAddCookieAttributes() {
        String cookie = CookieUtils.createCookie("name", "value", "/app/service;Path=/;Domain=example.com",
                                                 null, 120000L, true);
        assertTrue(cookie.startsWith("name=value;Path=/app/service;Expires="));
        assertFalse(cookie.contains(";Path=/;"));
        assertFalse(cookie.contains(";Domain="));

        cookie = CookieUtils.createCookie("name", "value", "/app/service\r\nSet-Cookie: x=y", null, 120000L);
        assertTrue(cookie.startsWith("name=value;Path=/app/service;Expires="));
        assertFalse(cookie.contains("x=y"));

        cookie = CookieUtils.createCookie("name", "value", ";Path=/", null, 120000L);
        assertTrue(cookie.startsWith("name=value;Expires="));
    }

    @Test
    void testNonSecureCookie() {
        String cookie = CookieUtils.createCookie("name", "value", "/path", null, 120000L, false);
        assertTrue(cookie.contains(";HttpOnly"));
        assertFalse(cookie.contains(";Secure"));
    }
}
