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

package org.apache.cxf.fediz.service.sts.realms;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

public class SamlRealmCodecTest {

    @Test
    public void testCNFirst() {
        SamlRealmCodec codec = new SamlRealmCodec();
        assertEquals("REALMA", codec.parseCNValue("CN=realma,OU=Fediz,O=Apache"));
        assertEquals("REALMA", codec.parseCNValue("CN=realma"));
    }

    @Test
    public void testCNNotFirst() {
        SamlRealmCodec codec = new SamlRealmCodec();
        assertEquals("REALMA", codec.parseCNValue("O=Apache,CN=realma"));
        assertEquals("REALMA", codec.parseCNValue("OU=Fediz,CN=realma,O=Apache"));
    }

    @Test
    public void testMostSpecificCNIsUsed() {
        SamlRealmCodec codec = new SamlRealmCodec();
        assertEquals("REALMA", codec.parseCNValue("CN=realma,CN=Issuers,O=Apache"));
    }

    @Test
    public void testEscapedComma() {
        SamlRealmCodec codec = new SamlRealmCodec();
        assertEquals("REALM,A", codec.parseCNValue("CN=realm\\,a,O=Apache"));
    }

    @Test
    public void testNoUppercase() {
        SamlRealmCodec codec = new SamlRealmCodec();
        codec.setUppercase(false);
        assertEquals("realmA", codec.parseCNValue("O=Apache,CN=realmA"));
    }

    @Test
    public void testNoCN() {
        SamlRealmCodec codec = new SamlRealmCodec();
        assertNull(codec.parseCNValue("O=Apache,OU=Fediz"));
        assertNull(codec.parseCNValue("O=Acme"));
    }

    @Test
    public void testInvalidDN() {
        SamlRealmCodec codec = new SamlRealmCodec();
        assertNull(codec.parseCNValue("not a DN"));
    }
}
