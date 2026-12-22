/*
 * Copyright 2002-2026 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.config.web.server;

import java.io.InputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import reactor.core.publisher.Mono;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.SslInfo;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;
import org.springframework.security.core.userdetails.MapReactiveUserDetailsService;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.test.web.reactive.server.WebTestClientBuilder;
import org.springframework.security.web.authentication.preauth.x509.SubjectX500PrincipalExtractor;
import org.springframework.security.web.authentication.preauth.x509.X509TestUtils;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authentication.ReactivePreAuthenticatedAuthenticationManager;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.config.EnableWebFlux;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

/**
 * Tests for {@link ServerHttpSecurity.X509Spec}
 *
 * @author Rob Winch
 */
@ExtendWith(SpringTestContextExtension.class)
public class X509SpecTests {

	public final SpringTestContext spring = new SpringTestContext(this);

	@Autowired
	WebFilter springSecurityFilterChain;

	@Test
	public void x509WhenDefaultX509Configuration() throws Exception {
		this.spring.register(DefaultX509Configuration.class).autowire();
		// @formatter:off
		client(loadCert("rod.cer"))
				.get()
				.uri("/")
				.exchange()
				.expectStatus().isOk();
		// @formatter:on
	}

	// Only a request through the default extractor can show CVE-2026-47838's change
	@Test
	public void x509WhenDefaultAndCnEmbeddedInAnotherRdnThenUsesRealCn() throws Exception {
		this.spring.register(DefaultX509Configuration.class).autowire();
		// @formatter:off
		client(X509TestUtils.buildTestCertficateWithEmbeddedDn())
				.get()
				.uri("/")
				.exchange()
				.expectStatus().isOk();
		// @formatter:on
	}

	@Test
	public void x509WhenCustomX509Configuration() throws Exception {
		this.spring.register(CustomX509Configuration.class).autowire();
		// @formatter:off
		client(X509TestUtils.buildTestCertificate())
				.get()
				.uri("/")
				.exchange()
				.expectStatus().isOk();
		// @formatter:on
	}

	private WebTestClient client(X509Certificate certificate) {
		return WebTestClientBuilder
				.bindToWebFilters(new SslInfoOverrideWebFilter(certificate), this.springSecurityFilterChain).build();
	}

	private static X509Certificate loadCert(String location) throws Exception {
		try (InputStream is = new ClassPathResource(location).getInputStream()) {
			return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(is);
		}
	}

	private static final class SslInfoOverrideWebFilter implements WebFilter {

		private final X509Certificate certificate;

		private SslInfoOverrideWebFilter(X509Certificate certificate) {
			this.certificate = certificate;
		}

		@Override
		public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
			SslInfo sslInfo = new SslInfo() {
				@Override
				public String getSessionId() {
					return "sessionId";
				}

				@Override
				public X509Certificate[] getPeerCertificates() {
					return new X509Certificate[] { SslInfoOverrideWebFilter.this.certificate };
				}
			};
			ServerHttpRequest request = exchange.getRequest().mutate().sslInfo(sslInfo).build();
			return chain.filter(exchange.mutate().request(request).build());
		}

	}

	@EnableWebFluxSecurity
	@EnableWebFlux
	static class DefaultX509Configuration {

		@Bean
		SecurityWebFilterChain springSecurity(ServerHttpSecurity http) {
			// @formatter:off
			http
				.x509(Customizer.withDefaults())
				.authorizeExchange((exchanges) -> exchanges
					.anyExchange().authenticated()
				);
			// @formatter:on
			return http.build();
		}

		@Bean
		ReactiveUserDetailsService userDetailsService() {
			return new MapReactiveUserDetailsService(user("rod"), user("luke"));
		}

	}

	@EnableWebFluxSecurity
	@EnableWebFlux
	static class CustomX509Configuration {

		@Bean
		SecurityWebFilterChain springSecurity(ServerHttpSecurity http) {
			SubjectX500PrincipalExtractor principalExtractor = new SubjectX500PrincipalExtractor();
			principalExtractor.setExtractPrincipalNameFromEmail(true);
			ReactiveUserDetailsService users = new MapReactiveUserDetailsService(user("luke@monkeymachine"));
			ReactiveAuthenticationManager authenticationManager = new ReactivePreAuthenticatedAuthenticationManager(
					users);
			// @formatter:off
			http
				.x509((x509) -> x509
					.principalExtractor(principalExtractor)
					.authenticationManager(authenticationManager)
				)
				.authorizeExchange((exchanges) -> exchanges
					.anyExchange().authenticated()
				);
			// @formatter:on
			return http.build();
		}

	}

	private static UserDetails user(String name) {
		return User.withUsername(name).password("password").roles("USER").build();
	}

}
