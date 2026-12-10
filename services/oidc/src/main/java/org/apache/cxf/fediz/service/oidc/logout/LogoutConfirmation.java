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

import java.util.Map;

/**
 * The data for a page asking the user to confirm a logout request, which is shown when the
 * request does not carry an id_token_hint identifying the current user.
 */
public class LogoutConfirmation {

    private final String logoutUri;
    private final String clientName;
    private final Map<String, String> params;
    private final String csrfToken;

    public LogoutConfirmation(String logoutUri, String clientName, Map<String, String> params, String csrfToken) {
        this.logoutUri = logoutUri;
        this.clientName = clientName;
        this.params = params;
        this.csrfToken = csrfToken;
    }

    public String getLogoutUri() {
        return logoutUri;
    }

    public String getClientName() {
        return clientName;
    }

    public Map<String, String> getParams() {
        return params;
    }

    public String getCsrfToken() {
        return csrfToken;
    }
}
