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

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Some Utility methods for manipulating cookies
 */
public final class CookieUtils  {

    private CookieUtils() {
        // complete
    }

    public static String createCookie(String name,
                                  String value,
                                  String path,
                                  String domain,
                                  long stateTimeToLive) {
        return createCookie(name, value, path, domain, stateTimeToLive, false);
    }

    public static String createCookie(String name,
                                  String value,
                                  String path,
                                  String domain,
                                  long stateTimeToLive,
                                  boolean secure) {

        String contextCookie = name + "=" + value;
        // Setting a specific path restricts the browsers
        // to return a cookie only to the web applications
        // listening on that specific context path
        String cookiePath = getCookiePath(path);
        if (cookiePath != null) {
            contextCookie += ";Path=" + cookiePath;
        }

        // Setting a specific domain further restricts the browsers
        // to return a cookie only to the web applications
        // listening on the specific context path within a particular domain
        if (domain != null) {
            contextCookie += ";Domain=" + domain;
        }

        // Keep the cookie across the browser restarts until it actually expires.
        // Note that the Expires property has been deprecated but apparently is
        // supported better than 'max-age' property by different browsers
        // (Firefox, IE, etc)
        Date expiresDate = new Date(System.currentTimeMillis() + stateTimeToLive);
        String cookieExpires = getHttpDateFormat().format(expiresDate);
        contextCookie += ";Expires=" + cookieExpires;

        // The cookie must not be readable by scripts running in the browser
        contextCookie += ";HttpOnly";

        // Only send the cookie back over HTTPS if configured
        if (secure) {
            contextCookie += ";Secure";
        }

        return contextCookie;
    }

    /**
     * The path may come from the request URI, so it must not be able to add attributes to the cookie. A
     * cookie path must not contain a ';' or a control character (RFC 6265), so drop everything from the
     * first such character, e.g. "/app/service;Path=/" becomes "/app/service".
     */
    static String getCookiePath(String path) {
        if (path == null) {
            return null;
        }
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == ';' || c < 0x20 || c == 0x7f) {
                return i == 0 ? null : path.substring(0, i);
            }
        }
        return path;
    }

    public static SimpleDateFormat getHttpDateFormat() {
        SimpleDateFormat dateFormat =
            new SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss zzz", Locale.US);
        TimeZone tZone = TimeZone.getTimeZone("GMT");
        dateFormat.setTimeZone(tZone);
        return dateFormat;
    }

    public static boolean isStateExpired(long stateCreatedAt, boolean detectExpiredTokens,
                                         long expiresAt, long stateTTL) {
        Date currentTime = new Date();
        if (currentTime.after(new Date(stateCreatedAt + stateTTL))) {
            return true;
        }

        return detectExpiredTokens && expiresAt > 0 && currentTime.after(new Date(expiresAt));
    }

}
