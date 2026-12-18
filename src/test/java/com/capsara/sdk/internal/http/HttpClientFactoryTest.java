package com.capsara.sdk.internal.http;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Semaphore;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/** How every HTTP client of the SDK is set up: no redirects, the proxy from the environment, the request cap. */
@Timeout(30)
class HttpClientFactoryTest {

    @Test
    void noClientFollowsARedirect() {
        assertThat(HttpClientFactory.create(null).followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
        assertThat(HttpClientFactory.createForBlob(null).followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
    }

    @Test
    void everyClientTakesItsProxyFromTheEnvironment() {
        assertThat(HttpClientFactory.create(null).proxy()).get().isInstanceOf(EnvironmentProxySelector.class);
        assertThat(HttpClientFactory.createForBlob(null).proxy()).get()
                .isInstanceOf(EnvironmentProxySelector.class);
    }

    private static List<Proxy> select(Map<String, String> environment, String url) {
        return new EnvironmentProxySelector(environment).select(URI.create(url));
    }

    private static Proxy proxy(String host, int port) {
        return new Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved(host, port));
    }

    @Test
    void httpsUrlsUseHttpsProxy_andHttpUrlsUseHttpProxy() {
        Map<String, String> env = Map.of("HTTPS_PROXY", "http://secure.proxy:8443",
                "HTTP_PROXY", "http://plain.proxy:8080");

        assertThat(select(env, "https://api.capsara.com/api/capsas")).containsExactly(proxy("secure.proxy", 8443));
        assertThat(select(env, "http://api.capsara.com/api/capsas")).containsExactly(proxy("plain.proxy", 8080));
    }

    @Test
    void withoutAVariableForTheScheme_theRequestGoesDirect() {
        assertThat(select(Map.of("HTTP_PROXY", "http://plain.proxy:8080"), "https://api.capsara.com/x"))
                .containsExactly(Proxy.NO_PROXY);
        assertThat(select(Map.of(), "http://api.capsara.com/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(Map.of("HTTPS_PROXY", "  "), "https://api.capsara.com/x")).containsExactly(Proxy.NO_PROXY);
    }

    @Test
    void lowerCaseNamesAreRead_andUpperCaseWinsWhenBothAreSet() {
        assertThat(select(Map.of("https_proxy", "lower.proxy:3128"), "https://api.capsara.com/x"))
                .containsExactly(proxy("lower.proxy", 3128));
        assertThat(select(Map.of("https_proxy", "lower.proxy:3128", "HTTPS_PROXY", "upper.proxy:3129"),
                "https://api.capsara.com/x")).containsExactly(proxy("upper.proxy", 3129));
        assertThat(select(Map.of("HTTP_PROXY", "http://p:1", "NO_PROXY", "other.example",
                "no_proxy", "api.capsara.com"), "http://api.capsara.com/x")).containsExactly(proxy("p", 1));
        assertThat(select(Map.of("HTTP_PROXY", "http://p:1", "no_proxy", "api.capsara.com"),
                "http://api.capsara.com/x")).containsExactly(Proxy.NO_PROXY);
    }

    @Test
    void aProxyWithoutAPort_usesPort80() {
        assertThat(select(Map.of("HTTPS_PROXY", "http://secure.proxy"), "https://a.example/x"))
                .containsExactly(proxy("secure.proxy", 80));
        assertThat(select(Map.of("HTTPS_PROXY", "plain.proxy"), "https://a.example/x"))
                .containsExactly(proxy("plain.proxy", 80));
    }

    @Test
    void anUpperCaseNameSetToNothing_letsTheLowerCaseNameBeRead() {
        assertThat(select(Map.of("HTTPS_PROXY", "", "https_proxy", "lower.proxy:3128"), "https://a.example/x"))
                .containsExactly(proxy("lower.proxy", 3128));
    }

    @Test
    void aHostNameWithAnUnderscore_isTaken() {
        assertThat(select(Map.of("HTTPS_PROXY", "http://my_proxy.corp:3128"), "https://a.example/x"))
                .containsExactly(proxy("my_proxy.corp", 3128));
    }

    @Test
    void aProxyWithCredentials_isRefusedWithItsOwnMessage() {
        for (String value : List.of("http://user:secret@proxy.local:3128", "http://user@proxy.local",
                "http://@proxy.local", "u:secret@10.0.0.1")) {
            Throwable thrown = catchThrowable(() -> new EnvironmentProxySelector(Map.of("HTTPS_PROXY", value)));
            assertThat(thrown).as(value).isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .hasMessage("The proxy in HTTPS_PROXY cannot be used: a user name or password in the proxy address"
                            + " is not supported. Use a proxy that does not need them.");
        }
    }

    @Test
    void aProxyWithAnInternationalizedLabel_isRefusedWithItsOwnMessage() {
        for (String value : List.of("http://xn--bcher-kva.example", "http://proxy.XN--a.example:8080",
                "http://user:secret@xn--bcher-kva.example")) {
            Throwable thrown = catchThrowable(() -> new EnvironmentProxySelector(Map.of("HTTPS_PROXY", value)));
            assertThat(thrown).as(value).isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class)
                    .hasMessage("The proxy in HTTPS_PROXY cannot be used: an internationalized host name (a label"
                            + " starting with xn--) is not supported. Use the proxy's IP address or an ASCII host name.");
        }
    }

    @Test
    void aProxyThatIsNotAnHttpUrlWithAHost_isRefusedNamingTheVariable() {
        for (String value : List.of("https://proxy.local:3128", "socks5://user:s3cretPass@proxy.local:1080",
                "ftp://proxy.local", "http://[bad", "not a url", "http://", "proxy.local:port", "://",
                "http://proxy.local:99999", "http://:3128")) {
            for (String name : List.of("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")) {
                Throwable thrown = catchThrowable(() -> new EnvironmentProxySelector(Map.of(name, value)));
                assertThat(thrown).as(name + "=" + value).isInstanceOf(com.capsara.sdk.exceptions.CapsaraException.class);
                com.capsara.sdk.exceptions.CapsaraException refusal = (com.capsara.sdk.exceptions.CapsaraException) thrown;
                assertThat(refusal.getCode()).isEqualTo("VALIDATION_ERROR");
                assertThat(refusal.getDetails()).isEqualTo(Map.of("reason", "INVALID_PROXY"));
                assertThat(refusal.getMessage()).isEqualTo("The proxy in " + name
                        + " cannot be used: it must be an http:// URL with a host name, such as"
                        + " http://proxy.example.com:8080.");
                assertThat(String.valueOf(refusal)).doesNotContain("s3cretPass");
            }
        }
    }

    @Test
    void noProxyListsHostsAndDomainSuffixes_withAnOptionalLeadingDot() {
        Map<String, String> env = new HashMap<>();
        env.put("HTTPS_PROXY", "http://p:1");
        env.put("NO_PROXY", " internal.example , .corp.example,LOCALHOST,127.0.0.1");

        assertThat(select(env, "https://internal.example/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(env, "https://api.internal.example/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(env, "https://corp.example/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(env, "https://a.b.corp.example/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(env, "https://localhost:8443/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(env, "https://127.0.0.1/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(env, "https://notinternal.example/x")).containsExactly(proxy("p", 1));
        assertThat(select(env, "https://api.capsara.com/x")).containsExactly(proxy("p", 1));
    }

    @Test
    void noProxyStar_sendsEveryRequestDirect() {
        Map<String, String> env = Map.of("HTTPS_PROXY", "http://p:1", "HTTP_PROXY", "http://p:1", "NO_PROXY", "*");

        assertThat(select(env, "https://api.capsara.com/x")).containsExactly(Proxy.NO_PROXY);
        assertThat(select(env, "http://api.capsara.com/x")).containsExactly(Proxy.NO_PROXY);
    }

    @Test
    void anInterruptedWaitForAPermit_givesNoPermitBack() throws Exception {
        ConcurrencyConfig config = new ConcurrencyConfig(1, 1);
        Semaphore permits = config.getRequestSemaphore();
        // The only permit is held, so the send waits for it
        permits.acquire();
        CompletableFuture<HttpResponse<String>> sent = HttpClientFactory.sendAsyncWithLimit(
                () -> CompletableFuture.failedFuture(new AssertionError("never sent")), config);
        while (!permits.hasQueuedThreads()) {
            Thread.onSpinWait();
        }

        config.getResponseExecutor().shutdownNow();
        Throwable thrown = catchThrowable(sent::join);
        permits.release();

        assertThat(HttpRetry.unwrap(thrown)).isInstanceOf(InterruptedException.class);
        assertThat(permits.availablePermits()).isEqualTo(1);
    }
}
