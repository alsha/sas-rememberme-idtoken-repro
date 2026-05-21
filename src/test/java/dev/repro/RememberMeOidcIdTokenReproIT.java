package dev.repro;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.util.UriComponentsBuilder;

import jakarta.servlet.http.Cookie;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
class RememberMeOidcIdTokenReproIT {

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        this.mockMvc = MockMvcBuilders.webAppContextSetup(this.context)
                .apply(springSecurity())
                .build();
    }

    @Test
    void passwordSession_withOpenIdScope_issuesIdToken() throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/login")
                        .param("username", "user")
                        .param("password", "password")
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        MockHttpSession session = (MockHttpSession) loginResult.getRequest().getSession(false);
        assertThat(session).isNotNull();

        String code = runAuthorizeAndExtractCode(session);
        MvcResult tokenResult = mockMvc.perform(post("/oauth2/token")
                        .session(session)
                        .header(HttpHeaders.AUTHORIZATION, basicAuthHeader())
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://127.0.0.1:8080/callback"))
                .andExpect(status().isOk())
                .andReturn();

        assertThat(tokenResult.getResponse().getContentAsString()).contains("\"id_token\"");
    }

    @Test
    void rememberMeHttpFlow_withOpenIdScope_failsDuringIdTokenGeneration() throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/login")
                        .param("username", "user")
                        .param("password", "password")
                        .param("remember-me", "on")
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        Cookie rememberMeCookie = cookieByName(loginResult.getResponse().getCookies(), "remember-me");
        assertThat(rememberMeCookie).isNotNull();

        // Simulate a new browser session and let remember-me authenticate via a normal HTTP request.
        MockHttpSession rememberMeSession = new MockHttpSession();
        mockMvc.perform(get("/")
                        .session(rememberMeSession)
                        .cookie(rememberMeCookie))
                .andExpect(status().is4xxClientError());

        String code = runAuthorizeAndExtractCode(rememberMeSession);

        assertThatThrownBy(() -> mockMvc.perform(post("/oauth2/token")
                        .session(rememberMeSession)
                        .header(HttpHeaders.AUTHORIZATION, basicAuthHeader())
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://127.0.0.1:8080/callback")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("authenticationTime cannot be null");
    }

    private String runAuthorizeAndExtractCode(MockHttpSession session) throws Exception {
        MvcResult authorizeResult = mockMvc.perform(get(buildAuthorizeUri()).session(session))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String location = authorizeResult.getResponse().getHeader(HttpHeaders.LOCATION);
        assertThat(location).isNotBlank();
        String code = queryParam(location, "code");
        assertThat(code).isNotBlank();
        return code;
    }

    private static String buildAuthorizeUri() {
        return UriComponentsBuilder.fromPath("/oauth2/authorize")
                .queryParam("response_type", "code")
                .queryParam("client_id", "test-client")
                .queryParam("redirect_uri", "http://127.0.0.1:8080/callback")
                .queryParam("scope", "openid")
                .queryParam("state", "state-123")
                .queryParam("nonce", "nonce-123")
                .build()
                .toUriString();
    }

    private static String basicAuthHeader() {
        return "Basic " + Base64.getEncoder()
                .encodeToString("test-client:secret".getBytes(StandardCharsets.UTF_8));
    }

    private static Cookie cookieByName(Cookie[] cookies, String name) {
        for (Cookie cookie : cookies) {
            if (name.equals(cookie.getName())) {
                return cookie;
            }
        }
        return null;
    }

    private static String queryParam(String location, String param) {
        String query = URI.create(location).getRawQuery();
        if (query == null || query.isBlank()) {
            return null;
        }
        for (String part : query.split("&")) {
            String[] keyValue = part.split("=", 2);
            if (keyValue.length == 2 && param.equals(keyValue[0])) {
                return URLDecoder.decode(keyValue[1], StandardCharsets.UTF_8);
            }
        }
        return null;
    }
}

