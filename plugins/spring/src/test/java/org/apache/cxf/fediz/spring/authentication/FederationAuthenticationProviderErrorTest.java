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

package org.apache.cxf.fediz.spring.authentication;

import java.util.Collections;
import java.util.List;

import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.core.config.jaxb.ContextConfig;
import org.apache.cxf.fediz.core.config.jaxb.FederationProtocolType;
import org.apache.cxf.fediz.core.exception.ProcessingException;
import org.apache.cxf.fediz.core.processor.FedizRequest;
import org.apache.cxf.fediz.spring.FederationConfig;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * Tests that the FederationAuthenticationProvider does not reveal why the validation of a SignIn
 * response failed.
 */
public class FederationAuthenticationProviderErrorTest {

    @Test
    public void testProcessingErrorIsNotRevealed() {
        ContextConfig contextConfig = new ContextConfig();
        contextConfig.setName("ROOT");
        contextConfig.setProtocol(new FederationProtocolType());
        final FedizContext fedizContext = new FedizContext(contextConfig);

        FederationAuthenticationProvider provider = new FederationAuthenticationProvider();
        provider.setFederationConfig(new FederationConfig() {
            @Override
            public List<FedizContext> getFedizContextList() {
                return Collections.singletonList(fedizContext);
            }

            @Override
            public FedizContext getFedizContext(String contextName) {
                return fedizContext;
            }

            @Override
            public FedizContext getFedizContext() {
                return fedizContext;
            }
        });

        FedizRequest wfReq = new FedizRequest();
        wfReq.setAction(FederationConstants.ACTION_SIGNIN);
        wfReq.setResponseToken("<not-a-valid-token");

        BadCredentialsException ex = Assertions.assertThrows(BadCredentialsException.class, () ->
            provider.authenticate(new UsernamePasswordAuthenticationToken(null, wfReq)));
        Assertions.assertTrue(ex.getCause() instanceof ProcessingException);
        Assertions.assertEquals("Failed to validate SignIn request", ex.getMessage());
        Assertions.assertNotEquals(ex.getCause().getMessage(), ex.getMessage());
    }

}
