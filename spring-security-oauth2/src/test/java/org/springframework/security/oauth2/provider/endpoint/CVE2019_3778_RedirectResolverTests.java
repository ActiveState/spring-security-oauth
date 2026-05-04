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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import org.junit.Test;
import org.springframework.security.oauth2.common.exceptions.RedirectMismatchException;
import org.springframework.security.oauth2.provider.client.BaseClientDetails;

/**
 * Exploit verification for CVE-2019-3778.
 *
 * The vulnerability: DefaultRedirectResolver used startsWith() path matching,
 * allowing an attacker to register a legitimate redirect URI and then craft a
 * malicious one that starts with the registered value but redirects elsewhere,
 * leaking the authorization code to an attacker-controlled server.
 *
 * Each test proves the patched resolver rejects a known attack payload.
 */
public class CVE2019_3778_RedirectResolverTests {

	private static final String REGISTERED = "https://legitimate.example.com/callback";

	private final DefaultRedirectResolver resolver = new DefaultRedirectResolver();

	private final BaseClientDetails client = new BaseClientDetails();

	{
		client.setAuthorizedGrantTypes(Collections.singleton("authorization_code"));
		Set<String> redirectUris = new HashSet<String>(Arrays.asList(REGISTERED));
		client.setRegisteredRedirectUri(redirectUris);
	}

	/**
	 * Attack: append a sub-path after the registered callback.
	 * Vulnerable resolver: startsWith("/callback") matches "/callback/steal".
	 * Fixed resolver: path must match exactly — REJECTED.
	 */
	@Test
	public void testSubPathAppendAttackIsRejected() {
		String malicious = "https://legitimate.example.com/callback/../../steal?code=AUTH_CODE";
		assertRejected("Sub-path append", malicious);
	}

	/**
	 * Attack: the registered path is a prefix of the attacker's path.
	 * e.g. registered=/callback, attack=/callbackevil
	 * Vulnerable resolver: "/callbackevil".startsWith("/callback") == true.
	 * Fixed resolver: "/callbackevil" != "/callback" — REJECTED.
	 */
	@Test
	public void testPrefixExtensionAttackIsRejected() {
		String malicious = "https://legitimate.example.com/callbackevil";
		assertRejected("Prefix extension", malicious);
	}

	/**
	 * Attack: URL-encode a slash to bypass startsWith check.
	 * Fixed resolver: path is cleaned and compared exactly — REJECTED.
	 */
	@Test
	public void testUrlEncodedPathTraversalIsRejected() {
		String malicious = "https://legitimate.example.com/callback%2F..%2Fsteal";
		assertRejected("URL-encoded path traversal", malicious);
	}

	/**
	 * Attack: change the scheme to http to downgrade security.
	 * Fixed resolver: scheme comparison is strict — REJECTED.
	 */
	@Test
	public void testSchemeDowngradeAttackIsRejected() {
		String malicious = "http://legitimate.example.com/callback";
		assertRejected("Scheme downgrade http→https", malicious);
	}

	/**
	 * Attack: inject attacker-controlled userinfo to abuse redirect.
	 * Fixed resolver: userinfo must be absent/equal — REJECTED.
	 */
	@Test
	public void testUserInfoInjectionAttackIsRejected() {
		String malicious = "https://attacker@legitimate.example.com/callback";
		assertRejected("Userinfo injection", malicious);
	}

	/**
	 * Attack: change port to divert traffic.
	 * Fixed resolver: port must match — REJECTED.
	 */
	@Test
	public void testPortManipulationAttackIsRejected() {
		String malicious = "https://legitimate.example.com:8443/callback";
		assertRejected("Port manipulation", malicious);
	}

	/**
	 * Sanity check: the exact registered URI must always be accepted.
	 */
	@Test
	public void testExactRegisteredUriIsAccepted() {
		String result = resolver.resolveRedirect(REGISTERED, client);
		assertEquals("Exact registered URI must be accepted", REGISTERED, result);
	}

	/**
	 * Sanity check: registered URI with trailing query param is accepted when
	 * the requested URI carries the same params.
	 */
	@Test
	public void testExactUriWithQueryParamIsAccepted() {
		Set<String> redirectUris = new HashSet<String>(
				Arrays.asList("https://legitimate.example.com/callback?state=abc"));
		client.setRegisteredRedirectUri(redirectUris);
		String requested = "https://legitimate.example.com/callback?state=abc";
		String result = resolver.resolveRedirect(requested, client);
		assertEquals("URI with matching query param must be accepted", requested, result);
	}

	/**
	 * Attack: modify a registered query param value.
	 * Fixed resolver: registered query params must all match — REJECTED.
	 */
	@Test
	public void testModifiedQueryParamIsRejected() {
		Set<String> redirectUris = new HashSet<String>(
				Arrays.asList("https://legitimate.example.com/callback?state=abc"));
		client.setRegisteredRedirectUri(redirectUris);
		String malicious = "https://legitimate.example.com/callback?state=INJECTED";
		assertRejected("Modified query param", malicious);
	}

	/**
	 * Sanity check: valid subdomain of a registered host is accepted when matchSubdomains=true.
	 */
	@Test
	public void testValidSubdomainIsAccepted() {
		Set<String> redirectUris = new HashSet<String>(Arrays.asList("https://example.com/callback"));
		client.setRegisteredRedirectUri(redirectUris);
		String requested = "https://app.example.com/callback";
		String result = resolver.resolveRedirect(requested, client);
		assertEquals("Valid subdomain must be accepted with matchSubdomains=true", requested, result);
	}

	/**
	 * Attack: abuse subdomain matching by presenting a host that merely ends with
	 * the registered domain but is not actually a subdomain.
	 * e.g. registered=example.com, attack=evilexample.com
	 * Fixed resolver: host must equal OR be a proper subdomain (.example.com) — REJECTED.
	 */
	@Test
	public void testFalseSubdomainAttackIsRejected() {
		Set<String> redirectUris = new HashSet<String>(Arrays.asList("https://example.com/callback"));
		client.setRegisteredRedirectUri(redirectUris);
		String malicious = "https://evilexample.com/callback";
		assertRejected("False subdomain (no dot separator)", malicious);
	}

	// ---- helper ----

	private void assertRejected(String label, String maliciousRedirect) {
		try {
			resolver.resolveRedirect(maliciousRedirect, client);
			fail("[CVE-2019-3778] PATCH FAILURE — attack payload was NOT rejected: "
					+ label + " => " + maliciousRedirect);
		}
		catch (RedirectMismatchException e) {
			System.out.println("[CVE-2019-3778] PATCH ACTIVE — attack payload correctly rejected ("
					+ label + "): " + maliciousRedirect);
		}
	}
}
