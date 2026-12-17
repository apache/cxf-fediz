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

package org.apache.cxf.fediz.core.samlsso;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;

import org.apache.cxf.fediz.core.SAML2CallbackHandler;
import org.apache.wss4j.common.cache.MemoryReplayCache;
import org.apache.wss4j.common.cache.ReplayCache;
import org.apache.wss4j.common.ext.WSSecurityException;
import org.apache.wss4j.common.saml.OpenSAMLUtil;
import org.apache.wss4j.common.saml.SAMLCallback;
import org.apache.wss4j.common.saml.SAMLUtil;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.saml.bean.AudienceRestrictionBean;
import org.apache.wss4j.common.saml.bean.ConditionsBean;
import org.apache.wss4j.common.saml.bean.SubjectConfirmationDataBean;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.joda.time.DateTime;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Tests for the bearer replay check in SAMLSSOResponseValidator (POST binding).
 */
public class SAMLSSOResponseValidatorTest {

    private static final String TEST_REQUEST_URL = "https://localhost/fedizhelloworld/";
    private static final String TEST_IDP_ISSUER = "http://url_to_the_issuer";
    private static final String TEST_OTHER_SP = "https://localhost/other-sp/";

    @BeforeAll
    public static void init() {
        OpenSAMLUtil.initSamlEngine();
    }

    @Test
    public void testFirstUseAcceptedReplayRejected() throws Exception {
        Response response = createResponse();
        try (ReplayCache replayCache = new MemoryReplayCache()) {
            SAMLSSOResponseValidator validator = createValidator(replayCache);

            // First use must be accepted and the assertion ID cached
            validator.validateSamlResponse(response, true);
            Assertions.assertTrue(replayCache.contains(response.getAssertions().get(0).getID()));

            // Replay must be rejected
            Assertions.assertThrows(WSSecurityException.class,
                () -> validator.validateSamlResponse(response, true));
        }
    }

    @Test
    public void testNoReplayCheckWithoutPostBinding() throws Exception {
        Response response = createResponse();
        try (ReplayCache replayCache = new MemoryReplayCache()) {
            SAMLSSOResponseValidator validator = createValidator(replayCache);

            validator.validateSamlResponse(response, false);
            validator.validateSamlResponse(response, false);
            Assertions.assertFalse(replayCache.contains(response.getAssertions().get(0).getID()));
        }
    }

    @Test
    public void testAuthnStatementWithoutSubject() throws Exception {
        Response response = createResponse();
        response.getAssertions().get(0).setSubject(null);
        try (ReplayCache replayCache = new MemoryReplayCache()) {
            SAMLSSOResponseValidator validator = createValidator(replayCache);

            // An assertion with an AuthnStatement but no Subject is not a valid authentication assertion
            Assertions.assertThrows(WSSecurityException.class,
                () -> validator.validateSamlResponse(response, true));
        }
    }

    @Test
    public void testMultipleAudienceRestrictionsIncludingSP() throws Exception {
        Response response = createResponse(Arrays.asList(
            audienceRestriction(TEST_REQUEST_URL), audienceRestriction(TEST_OTHER_SP, TEST_REQUEST_URL)));
        try (ReplayCache replayCache = new MemoryReplayCache()) {
            createValidator(replayCache).validateSamlResponse(response, true);
        }
    }

    @Test
    public void testSecondAudienceRestrictionExcludesSP() throws Exception {
        // Multiple AudienceRestrictions have AND semantics - the second one does not include this SP
        Response response = createResponse(Arrays.asList(
            audienceRestriction(TEST_REQUEST_URL), audienceRestriction(TEST_OTHER_SP)));
        try (ReplayCache replayCache = new MemoryReplayCache()) {
            SAMLSSOResponseValidator validator = createValidator(replayCache);
            Assertions.assertThrows(WSSecurityException.class,
                () -> validator.validateSamlResponse(response, true));
        }
    }

    @Test
    public void testEmptyAudienceRestrictionAlongsideMatchingOne() throws Exception {
        // An empty AudienceRestriction matches no audience, so it must not be ignored
        Response response = createResponse(Arrays.asList(
            audienceRestriction(TEST_REQUEST_URL), new AudienceRestrictionBean()));
        try (ReplayCache replayCache = new MemoryReplayCache()) {
            SAMLSSOResponseValidator validator = createValidator(replayCache);
            Assertions.assertThrows(WSSecurityException.class,
                () -> validator.validateSamlResponse(response, true));
        }
    }

    @Test
    public void testKnownIssuerMatching() {
        String idp = "https://idp.example.com:9443/fediz-idp/saml/up";
        // Exact match and base URLs of the IdP address ending at a path boundary
        Assertions.assertTrue(SAMLSSOResponseValidator.isKnownIssuer(idp, idp));
        Assertions.assertTrue(SAMLSSOResponseValidator.isKnownIssuer("https://idp.example.com:9443/fediz-idp", idp));
        Assertions.assertTrue(SAMLSSOResponseValidator.isKnownIssuer("https://idp.example.com:9443/", idp));

        // Trivial or partial prefixes must not match
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("https://", idp));
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("https:", idp));
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("h", idp));
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("", idp));
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("https://idp.example.com:9443/fed", idp));
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("https://idp.example.com", idp));

        // Other issuers must not match
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("https://other.example.com/fediz-idp", idp));
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer(idp + "/other", idp));
        Assertions.assertFalse(SAMLSSOResponseValidator.isKnownIssuer("urn:org:apache:cxf:fediz:idp:realm-A", idp));
    }

    /**
     * The SessionNotOnOrAfter must only be taken from the Assertion that is actually used (and later has its
     * signature validated), and not from another Assertion in an unsigned Response that is never validated.
     */
    @Test
    public void testSessionNotOnOrAfterOnlyFromValidAssertion() throws Exception {
        String requestId = UUID.randomUUID().toString();
        DateTime injectedSessionNotOnOrAfter = new DateTime().plusYears(10);
        Assertion injectedAssertion = createAssertion(requestId, injectedSessionNotOnOrAfter);
        Assertion genuineAssertion = createAssertion(requestId, null);

        Response response = createResponse(requestId, injectedAssertion, genuineAssertion);

        SSOValidatorResponse validatorResponse =
            createValidator(new MemoryReplayCache()).validateSamlResponse(response, false);
        Assertions.assertEquals(genuineAssertion.getID(), validatorResponse.getSamlAssertion().getID());
        Assertions.assertNull(validatorResponse.getSessionNotOnOrAfter());
    }

    @Test
    public void testSessionNotOnOrAfterFromValidAssertion() throws Exception {
        String requestId = UUID.randomUUID().toString();
        DateTime sessionNotOnOrAfter = new DateTime().plusHours(1);
        Assertion assertion = createAssertion(requestId, sessionNotOnOrAfter);

        Response response = createResponse(requestId, assertion);

        SSOValidatorResponse validatorResponse =
            createValidator(new MemoryReplayCache()).validateSamlResponse(response, false);
        Assertions.assertEquals(sessionNotOnOrAfter.toDate().toInstant(),
                                validatorResponse.getSessionNotOnOrAfter());
    }

    private static SAMLSSOResponseValidator createValidator(ReplayCache replayCache) {
        SAMLSSOResponseValidator validator = new SAMLSSOResponseValidator();
        validator.setIssuerIDP(TEST_IDP_ISSUER);
        validator.setAssertionConsumerURL(TEST_REQUEST_URL);
        validator.setSpIdentifier(TEST_REQUEST_URL);
        validator.setEnforceAssertionsSigned(false);
        validator.setReplayCache(replayCache);
        return validator;
    }

    private static AudienceRestrictionBean audienceRestriction(String... audiences) {
        AudienceRestrictionBean audienceRestriction = new AudienceRestrictionBean();
        audienceRestriction.getAudienceURIs().addAll(Arrays.asList(audiences));
        return audienceRestriction;
    }

    private static Response createResponse() throws Exception {
        return createResponse(Collections.singletonList(audienceRestriction(TEST_REQUEST_URL)));
    }

    private static Response createResponse(List<AudienceRestrictionBean> audienceRestrictions) throws Exception {
        String requestId = UUID.randomUUID().toString();

        SAML2CallbackHandler callbackHandler = new SAML2CallbackHandler();
        callbackHandler.setAlsoAddAuthnStatement(true);
        callbackHandler.setStatement(SAML2CallbackHandler.Statement.ATTR);
        callbackHandler.setConfirmationMethod(SAML2Constants.CONF_BEARER);
        callbackHandler.setIssuer(TEST_IDP_ISSUER);
        callbackHandler.setSubjectName("alice");

        ConditionsBean cp = new ConditionsBean();
        cp.setAudienceRestrictions(audienceRestrictions);
        callbackHandler.setConditions(cp);

        SubjectConfirmationDataBean subjectConfirmationData = new SubjectConfirmationDataBean();
        subjectConfirmationData.setInResponseTo(requestId);
        subjectConfirmationData.setNotAfter(new DateTime().plusMinutes(5));
        subjectConfirmationData.setRecipient(TEST_REQUEST_URL);
        callbackHandler.setSubjectConfirmationData(subjectConfirmationData);

        SAMLCallback samlCallback = new SAMLCallback();
        SAMLUtil.doSAMLCallback(callbackHandler, samlCallback);
        SamlAssertionWrapper assertion = new SamlAssertionWrapper(samlCallback);

        Status status = SAML2PResponseComponentBuilder.createStatus(
            "urn:oasis:names:tc:SAML:2.0:status:Success", null);
        Response response = SAML2PResponseComponentBuilder.createSAMLResponse(
            requestId, assertion.getIssuerString(), status);
        response.getAssertions().add(assertion.getSaml2());

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().newDocument();
        doc.appendChild(OpenSAMLUtil.toDom(response, doc));
        return response;
    }

    private static Assertion createAssertion(String requestId, DateTime sessionNotOnOrAfter) throws Exception {
        SAML2CallbackHandler callbackHandler = new SAML2CallbackHandler();
        callbackHandler.setAlsoAddAuthnStatement(true);
        callbackHandler.setStatement(SAML2CallbackHandler.Statement.ATTR);
        callbackHandler.setConfirmationMethod(SAML2Constants.CONF_BEARER);
        callbackHandler.setIssuer(TEST_IDP_ISSUER);
        callbackHandler.setSubjectName("alice");

        ConditionsBean cp = new ConditionsBean();
        cp.setAudienceRestrictions(Collections.singletonList(audienceRestriction(TEST_REQUEST_URL)));
        callbackHandler.setConditions(cp);

        SubjectConfirmationDataBean subjectConfirmationData = new SubjectConfirmationDataBean();
        subjectConfirmationData.setInResponseTo(requestId);
        subjectConfirmationData.setNotAfter(new DateTime().plusMinutes(5));
        subjectConfirmationData.setRecipient(TEST_REQUEST_URL);
        callbackHandler.setSubjectConfirmationData(subjectConfirmationData);

        SAMLCallback samlCallback = new SAMLCallback();
        SAMLUtil.doSAMLCallback(callbackHandler, samlCallback);
        Assertion assertion = new SamlAssertionWrapper(samlCallback).getSaml2();
        for (AuthnStatement authnStatement : assertion.getAuthnStatements()) {
            authnStatement.setSessionNotOnOrAfter(sessionNotOnOrAfter);
        }
        return assertion;
    }

    private static Response createResponse(String requestId, Assertion... assertions) throws Exception {
        Status status = SAML2PResponseComponentBuilder.createStatus(
            "urn:oasis:names:tc:SAML:2.0:status:Success", null);
        Response response = SAML2PResponseComponentBuilder.createSAMLResponse(
            requestId, TEST_IDP_ISSUER, status);
        response.getAssertions().addAll(Arrays.asList(assertions));

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().newDocument();
        doc.appendChild(OpenSAMLUtil.toDom(response, doc));
        return response;
    }
}
