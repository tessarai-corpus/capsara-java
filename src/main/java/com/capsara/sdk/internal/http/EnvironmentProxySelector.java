package com.capsara.sdk.internal.http;

import com.capsara.sdk.exceptions.CapsaraException;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The proxy for each request, read from the environment the way every Capsara SDK reads it: HTTPS_PROXY for
 * https URLs, HTTP_PROXY for http URLs, and NO_PROXY for the hosts that are reached directly. The lower-case
 * names are read too; when both spellings are set and the upper-case one is not empty, it wins. A proxy is an http
 * URL or a bare {@code host:port}; any other value, an https, socks or ftp proxy among them, is refused when the
 * selector is made, whatever NO_PROXY says, and so is a proxy with a user name or password. NO_PROXY is a
 * comma-separated list
 * of host names or domain suffixes (a leading dot is optional), and "*" means no request is proxied. Java system
 * properties and the operating system's proxy settings are not read.
 */
public final class EnvironmentProxySelector extends ProxySelector {

    private static final List<Proxy> DIRECT = Collections.singletonList(Proxy.NO_PROXY);

    // The proxy grammar every SDK checks with its own code, so no URL parser's leniency decides what is
    // taken: [http://][user[:password]@]host[:port][/]
    private static final Pattern SCHEME = Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*)://");
    private static final Pattern AUTHORITY = Pattern.compile(
            "^(?:([A-Za-z0-9\\-._~!$&'()*+,;=:%]*)@)?(\\[[0-9A-Fa-f:.]+\\]|[A-Za-z0-9._-]+)(?::([0-9]*))?/?$");
    private static final Pattern HOST_LABEL = Pattern.compile("^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$");
    private static final Pattern IPV4_PART = Pattern.compile("^(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$");
    private static final Pattern NUMBER = Pattern.compile("^[0-9]+$");
    private static final Pattern HEX_NUMBER = Pattern.compile("^0[xX][0-9A-Fa-f]*$");
    private static final Pattern PORT = Pattern.compile("[1-9][0-9]{0,4}");
    private static final Pattern LONG_HEXTET = Pattern.compile("[0-9A-Fa-f]{5,}");
    private static final int MAX_PROXY_LENGTH = 2048;
    private static final int MAX_HOST_LENGTH = 253;
    private static final int MAX_PORT = 65535;
    private static final int DEFAULT_PORT = 80;

    private final Proxy httpsProxy;
    private final Proxy httpProxy;
    private final List<String> noProxy;
    private final boolean noneProxied;

    /**
     * Reads the proxy settings from the given variables.
     *
     * @param environment the environment variables, by name
     * @throws CapsaraException {@code VALIDATION_ERROR} with the reason {@code INVALID_PROXY} when a proxy
     *                          variable is set to a value that is not an http URL with a host name
     */
    public EnvironmentProxySelector(Map<String, String> environment) {
        this.httpsProxy = proxyOf(variable(environment, "HTTPS_PROXY"));
        this.httpProxy = proxyOf(variable(environment, "HTTP_PROXY"));
        List<String> hosts = new ArrayList<>();
        boolean all = false;
        String[] noProxySetting = variable(environment, "NO_PROXY");
        String list = noProxySetting == null ? null : noProxySetting[1];
        if (list != null) {
            for (String entry : list.split(",")) {
                String host = entry.trim().toLowerCase(Locale.ROOT);
                if ("*".equals(host)) {
                    all = true;
                }
                while (host.startsWith(".")) {
                    host = host.substring(1);
                }
                if (!host.isEmpty()) {
                    hosts.add(host);
                }
            }
        }
        this.noProxy = hosts;
        this.noneProxied = all;
    }

    /**
     * The selector for this process's environment.
     *
     * @return the selector
     * @throws CapsaraException {@code VALIDATION_ERROR} with the reason {@code INVALID_PROXY}, as the constructor
     */
    public static EnvironmentProxySelector fromEnvironment() {
        return new EnvironmentProxySelector(System.getenv());
    }

    /**
     * The message of the {@code VALIDATION_ERROR} for a proxy variable that holds a user name or password, the same
     * in every SDK. It names the variable and never holds its value.
     *
     * @param name the variable read
     * @return the message
     */
    public static String proxyCredentialsMessage(String name) {
        return "The proxy in " + name + " cannot be used: a user name or password in the proxy address is not"
                + " supported. Use a proxy that does not need them.";
    }

    /**
     * The message of the {@code VALIDATION_ERROR} for a proxy variable whose host name has an internationalized
     * label, the same in every SDK. It names the variable and never holds its value.
     *
     * @param name the variable read
     * @return the message
     */
    public static String proxyPunycodeMessage(String name) {
        return "The proxy in " + name + " cannot be used: an internationalized host name (a label starting with"
                + " xn--) is not supported. Use the proxy's IP address or an ASCII host name.";
    }

    /**
     * The message of the {@code VALIDATION_ERROR} for a proxy variable the SDK cannot use, the same in every SDK.
     * It names the variable and never holds its value.
     *
     * @param name the variable read
     * @return the message
     */
    public static String invalidProxyMessage(String name) {
        return "The proxy in " + name + " cannot be used: it must be an http:// URL with a host name, such as"
                + " http://proxy.example.com:8080.";
    }

    /**
     * The proxy of https URLs.
     *
     * @return the proxy, or null for none
     */
    public Proxy getHttpsProxy() {
        return httpsProxy;
    }

    /**
     * The proxy of http URLs.
     *
     * @return the proxy, or null for none
     */
    public Proxy getHttpProxy() {
        return httpProxy;
    }

    @Override
    public List<Proxy> select(URI uri) {
        if (uri == null) {
            throw new IllegalArgumentException("URI cannot be null");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        Proxy proxy = "https".equals(scheme) ? httpsProxy : "http".equals(scheme) ? httpProxy : null;
        if (proxy == null || noneProxied || bypassed(uri.getHost())) {
            return DIRECT;
        }
        return Collections.singletonList(proxy);
    }

    @Override
    public void connectFailed(URI uri, SocketAddress address, IOException failure) {
        // The same proxy is used for every request; a failure is reported by the request itself
    }

    /**
     * The name and the trimmed value of a variable, the upper-case name first; an empty value counts as unset.
     * Null when neither name is set.
     */
    private static String[] variable(Map<String, String> environment, String name) {
        for (String spelling : new String[] {name, name.toLowerCase(Locale.ROOT)}) {
            String value = environment.get(spelling) == null ? null : trimAscii(environment.get(spelling));
            if (value != null && !value.isEmpty()) {
                return new String[] {spelling, value};
            }
        }
        return null;
    }

    /** Text without the ASCII spaces, tabs and line breaks around it; every SDK trims the same characters. */
    private static String trimAscii(String text) {
        int start = 0;
        int end = text.length();
        while (start < end && isAsciiSpace(text.charAt(start))) {
            start++;
        }
        while (end > start && isAsciiSpace(text.charAt(end - 1))) {
            end--;
        }
        return text.substring(start, end);
    }

    private static boolean isAsciiSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == 0x0B || c == '\f' || c == '\r';
    }

    private boolean bypassed(String host) {
        if (host == null) {
            return false;
        }
        String name = host.toLowerCase(Locale.ROOT);
        if (name.startsWith("[") && name.endsWith("]")) {
            name = name.substring(1, name.length() - 1);
        }
        for (String entry : noProxy) {
            if (name.equals(entry) || name.endsWith("." + entry)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The proxy a variable names, read the same way in every SDK: {@code [http://][user[:password]@]host[:port][/]}.
     * Without a scheme it is an http proxy; without a port it uses 80. The host is used in lower case; an IPv6
     * address is given without its brackets.
     *
     * @param setting the variable's name and value, or null when it is not set
     */
    private static Proxy proxyOf(String[] setting) {
        if (setting == null) {
            return null;
        }
        String name = setting[0];
        String value = setting[1];
        if (value.length() > MAX_PROXY_LENGTH) {
            throw refused(name);
        }
        Matcher scheme = SCHEME.matcher(value);
        boolean hasScheme = scheme.find();
        if (hasScheme && !"http".equalsIgnoreCase(scheme.group(1))) {
            throw refused(name);
        }
        Matcher authority = AUTHORITY.matcher(hasScheme ? value.substring(scheme.end()) : value);
        if (!authority.matches()) {
            throw refused(name);
        }
        String host = authority.group(2).toLowerCase(Locale.ROOT);
        if (host.startsWith("[")) {
            host = host.substring(1, host.length() - 1);
            if (!isIpv6Address(host)) {
                throw refused(name);
            }
        } else if (!isProxyHostName(host)) {
            throw refused(name);
        }
        int port = DEFAULT_PORT;
        String portText = authority.group(3);
        if (portText != null) {
            port = PORT.matcher(portText).matches() ? Integer.parseInt(portText) : 0;
            if (port < 1 || port > MAX_PORT) {
                throw refused(name);
            }
        }
        // An internationalized name is not supported: the platforms convert such names differently
        if (!host.startsWith("[")) {
            for (String label : host.split("\\.", -1)) {
                if (label.regionMatches(true, 0, "xn--", 0, 4)) {
                    throw CapsaraException.validationError(proxyPunycodeMessage(name),
                            Map.of("reason", "INVALID_PROXY"));
                }
            }
        }
        // A user name or password is not supported: the JDK's client sends none to a proxy it tunnels through
        if (authority.group(1) != null) {
            throw CapsaraException.validationError(proxyCredentialsMessage(name),
                    Map.of("reason", "INVALID_PROXY"));
        }
        return new Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved(host, port));
    }

    /**
     * Whether a host name is one the SDKs all read alike: labels of ASCII letters, digits, "_" and "-", or an
     * IPv4 address in four decimal parts. A name whose last label is a number, or a hex number, is
     * an address to some URL parsers, so it must be a plain IPv4 address.
     */
    private static boolean isProxyHostName(String host) {
        if (host.length() > MAX_HOST_LENGTH) {
            return false;
        }
        String[] labels = host.split("\\.", -1);
        String last = labels[labels.length - 1];
        if (NUMBER.matcher(last).matches() || HEX_NUMBER.matcher(last).matches()) {
            if (labels.length != 4) {
                return false;
            }
            for (String part : labels) {
                if (!IPV4_PART.matcher(part).matches()) {
                    return false;
                }
            }
            return true;
        }
        for (String label : labels) {
            if (!HOST_LABEL.matcher(label).matches()) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether text in brackets is an IPv6 address; a literal is read without a name lookup. An IPv4-mapped address
     * comes back as an IPv4 one, so any address read counts. A group of more than four digits, and an IPv4 address
     * at the end that is not four decimal parts without leading zeros, both of which Java takes, are refused as the
     * other SDKs refuse them.
     */
    private static boolean isIpv6Address(String text) {
        if (text.indexOf(':') < 0 || LONG_HEXTET.matcher(text).find()) {
            return false;
        }
        int lastColon = text.lastIndexOf(':');
        if (text.substring(0, lastColon).indexOf('.') >= 0) {
            return false;
        }
        String tail = text.substring(lastColon + 1);
        if (tail.indexOf('.') >= 0) {
            String[] parts = tail.split("\\.", -1);
            if (parts.length != 4) {
                return false;
            }
            for (String part : parts) {
                if (!IPV4_PART.matcher(part).matches()) {
                    return false;
                }
            }
        }
        try {
            // In brackets, so text that is not an address fails here and is never looked up as a name
            return InetAddress.getByName("[" + text + "]") != null;
        } catch (UnknownHostException e) {
            return false;
        }
    }

    private static CapsaraException refused(String name) {
        return CapsaraException.validationError(invalidProxyMessage(name), Map.of("reason", "INVALID_PROXY"));
    }
}
