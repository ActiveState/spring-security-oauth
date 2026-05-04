/*
 * Copyright 2002-2019 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.springframework.security.oauth2.provider.endpoint;

import org.junit.Before;
import org.junit.Test;
import org.springframework.security.oauth2.common.exceptions.RedirectMismatchException;
import org.springframework.security.oauth2.provider.client.BaseClientDetails;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;

/**
 * Exploit verification tests for CVE-2019-3778.
 *
 * Registered redirect: https://legitimate.example.com/callback
 * All attack payloads must be rejected; valid cases must succeed.
 */
public class CVE2019_3778_RedirectResolverTests {

    private static final String REGISTERED_REDIRECT = "https://legitimate.example.com/callback";
    private static final String REGISTERED_REDIRECT_WITH_QUERY = "https://legitimate.example.com/callback?state=abc";

    private DefaultRedirectResolver resolver;
    private BaseClientDetails client;

    @Before
    public void setup() {
        client = new BaseClientDetails();
        client.setAuthorizedGrantTypes(Collections.singleton("authorization_code"));
        resolver = new DefaultRedirectResolver();
    }

    // --- Attack vectors: all must throw RedirectMismatchException ---

    @Test(expected = RedirectMismatchException.class)
    public void testSubPathAppendRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        // Attacker appends sub-path to steal auth code
        resolver.resolveRedirect("https://legitimate.example.com/callback/../../steal?code=AUTH_CODE", client);
    }

    @Test(expected = RedirectMismatchException.class)
    public void testPrefixExtensionRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        // Registered is /callback, attacker uses /callbackevil
        resolver.resolveRedirect("https://legitimate.example.com/callbackevil", client);
    }

    @Test(expected = RedirectMismatchException.class)
    public void testUrlEncodedTraversalRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        // URL-encoded path traversal
        resolver.resolveRedirect("https://legitimate.example.com/callback%2F..%2Fsteal", client);
    }

    @Test(expected = RedirectMismatchException.class)
    public void testSchemeDowngradeRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        // Scheme downgrade: https → http
        resolver.resolveRedirect("http://legitimate.example.com/callback", client);
    }

    @Test(expected = RedirectMismatchException.class)
    public void testUserInfoInjectionRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        // userInfo injection: browser sends auth code to attacker@
        resolver.resolveRedirect("https://attacker@legitimate.example.com/callback", client);
    }

    @Test(expected = RedirectMismatchException.class)
    public void testPortManipulationRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        // Port manipulation: redirect to attacker-controlled port
        resolver.resolveRedirect("https://legitimate.example.com:8443/callback", client);
    }

    @Test(expected = RedirectMismatchException.class)
    public void testFalseSubdomainRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        // evilexample.com ends with "example.com" but is not a subdomain
        resolver.resolveRedirect("https://evilexample.com/callback", client);
    }

    @Test(expected = RedirectMismatchException.class)
    public void testModifiedQueryParamRejected() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT_WITH_QUERY));
        client.setRegisteredRedirectUri(redirectUris);
        // Registered has state=abc; attacker substitutes state=INJECTED
        resolver.resolveRedirect("https://legitimate.example.com/callback?state=INJECTED", client);
    }

    // --- Valid cases: all must succeed ---

    @Test
    public void testExactMatchSucceeds() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        String result = resolver.resolveRedirect(REGISTERED_REDIRECT, client);
        assertEquals(REGISTERED_REDIRECT, result);
    }

    @Test
    public void testExactMatchWithQuerySucceeds() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT_WITH_QUERY));
        client.setRegisteredRedirectUri(redirectUris);
        String result = resolver.resolveRedirect(REGISTERED_REDIRECT_WITH_QUERY, client);
        assertEquals(REGISTERED_REDIRECT_WITH_QUERY, result);
    }

    @Test
    public void testValidSubdomainSucceeds() throws Exception {
        Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED_REDIRECT));
        client.setRegisteredRedirectUri(redirectUris);
        String requestedRedirect = "https://app.legitimate.example.com/callback";
        String result = resolver.resolveRedirect(requestedRedirect, client);
        assertEquals(requestedRedirect, result);
    }
}
