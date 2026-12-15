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

import java.util.Collections;
import java.util.Map;

import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.server.handler.ContextHandler;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class FederationUserIdentityTest {

    @Test
    public void testIsUserInRoleWithRoleRefMap() {
        FederationUserIdentity identity =
            new FederationUserIdentity(null, null, new String[] {"User", "Admin"}, null);
        // The servlet declares a security-role-ref for "Manager" only
        UserIdentity.Scope scope = createScope(Collections.singletonMap("Manager", "Admin"));

        // A mapped role is checked against the role it is linked to
        Assertions.assertTrue(identity.isUserInRole("Manager", scope));
        // A role without a mapping keeps its original name
        Assertions.assertTrue(identity.isUserInRole("User", scope));
        Assertions.assertTrue(identity.isUserInRole("Admin", scope));
        Assertions.assertFalse(identity.isUserInRole("Other", scope));
    }

    @Test
    public void testIsUserInRoleWithoutScope() {
        FederationUserIdentity identity = new FederationUserIdentity(null, null, new String[] {"User"}, null);
        Assertions.assertTrue(identity.isUserInRole("User", null));
        Assertions.assertFalse(identity.isUserInRole("Admin", null));
    }

    private static UserIdentity.Scope createScope(Map<String, String> roleRefMap) {
        return new UserIdentity.Scope() {
            @Override
            public ContextHandler getContextHandler() {
                return null;
            }

            @Override
            public String getContextPath() {
                return "/";
            }

            @Override
            public String getName() {
                return "servlet";
            }

            @Override
            public Map<String, String> getRoleRefMap() {
                return roleRefMap;
            }
        };
    }
}
