package chameleon;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Everything that reads or changes Burp's own settings. */
public final class BurpBridge {
    public static final String RULE_USER = "chameleon";
    public static final String CONTROL_HOST = "chameleon.helper";
    private static final String RULE_PORT = "chameleon.upstream.port";
    private static final String WAS_USER_LEVEL = "chameleon.upstream.wasUserLevel";
    private static final Gson GSON = new Gson();
    private final MontoyaApi api;
    private volatile String cachedSpki;
    private volatile InetSocketAddress cachedSpkiFor;

    public BurpBridge(MontoyaApi api) {
        this.api = api;
    }

    /** Follows a chain of keys through a JSON document; null when any step is missing. */
    private static JsonElement dig(String json, String... keys) {
        try {
            JsonElement e = JsonParser.parseString(json);
            for (String k : keys) {
                if (e == null || !e.isJsonObject() || !e.getAsJsonObject().has(k)) return null;
                e = e.getAsJsonObject().get(k);
            }
            return e;
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** Running proxy listeners as host:port. */
    public List<String> listeners() {
        List<String> out = new ArrayList<>();
        try {
            JsonElement arr = dig(api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners"), "proxy", "request_listeners");
            if (arr == null) arr = dig(api.burpSuite().exportProjectOptionsAsJson(), "proxy", "request_listeners");
            if (arr == null || !arr.isJsonArray()) return out;
            for (JsonElement e : arr.getAsJsonArray()) {
                JsonObject l = e.getAsJsonObject();
                if (l.has("running") && !l.get("running").getAsBoolean()) continue;
                String host = "127.0.0.1";
                if (l.has("listen_mode") && "specific_address".equals(l.get("listen_mode").getAsString()) && l.has("listen_specific_address")) {
                    host = l.get("listen_specific_address").getAsString();
                }
                out.add(host + ":" + l.get("listener_port").getAsInt());
            }
        } catch (RuntimeException e) {
            api.logging().logToError("Chameleon: could not read proxy listeners: " + e);
        }
        return out;
    }

    public static InetSocketAddress parse(String hostPort, int defPort) {
        String s = hostPort.trim();
        int i = s.lastIndexOf(':');
        if (i <= 0) return new InetSocketAddress(s.isEmpty() ? "127.0.0.1" : s, defPort);
        return new InetSocketAddress(s.substring(0, i), Integer.parseInt(s.substring(i + 1)));
    }

    /**
     * Base64 SHA-256 of the public key of Burp's CA certificate, fetched from
     * the listener's built-in http://burp/cert page. Chrome accepts Burp's
     * certificates for this one key without the CA being installed anywhere.
     */
    public String caSpki(InetSocketAddress listener) throws Exception {
        if (cachedSpki != null && listener.equals(cachedSpkiFor)) return cachedSpki;
        byte[] resp;
        try (Socket s = new Socket()) {
            s.connect(listener, 3000);
            s.setSoTimeout(5000);
            s.getOutputStream().write("GET http://burp/cert HTTP/1.1\r\nHost: burp\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            resp = readAll(s.getInputStream());
        }
        int split = indexOf(resp, "\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        if (split < 0) throw new IOException("no response from http://burp/cert");
        String head = new String(resp, 0, split, StandardCharsets.ISO_8859_1);
        if (!head.startsWith("HTTP/1.1 200") && !head.startsWith("HTTP/1.0 200")) {
            throw new IOException("http://burp/cert answered: " + head.lines().findFirst().orElse("?"));
        }
        byte[] der = new byte[resp.length - split - 4];
        System.arraycopy(resp, split + 4, der, 0, der.length);
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded());
        cachedSpki = Base64.getEncoder().encodeToString(hash);
        cachedSpkiFor = listener;
        return cachedSpki;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        try {
            while ((n = in.read(buf)) >= 0) b.write(buf, 0, n);
        } catch (java.net.SocketTimeoutException e) {
            // keep what arrived
        }
        return b.toByteArray();
    }

    private static int indexOf(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= hay.length; i++) {
            for (int j = 0; j < needle.length; j++) if (hay[i + j] != needle[j]) continue outer;
            return i;
        }
        return -1;
    }

    // ---- upstream proxy rules ------------------------------------------------

    private JsonObject upstream() {
        JsonElement up = dig(api.burpSuite().exportProjectOptionsAsJson("project_options.connections.upstream_proxy"),
                "project_options", "connections", "upstream_proxy");
        if (up == null) up = dig(api.burpSuite().exportProjectOptionsAsJson(), "project_options", "connections", "upstream_proxy");
        if (up == null || !up.isJsonObject()) throw new IllegalStateException("Burp did not return its upstream proxy settings");
        return up.getAsJsonObject();
    }

    private boolean ours(JsonObject server) {
        if (server.has("username") && RULE_USER.equals(server.get("username").getAsString())) return true;
        Integer port = api.persistence().extensionData().getInteger(RULE_PORT);
        return port != null && port > 0 && server.has("proxy_port") && server.get("proxy_port").getAsInt() == port
                && server.has("proxy_host") && isLoopbackName(server.get("proxy_host").getAsString());
    }

    private static boolean isLoopbackName(String h) {
        return h.equals("127.0.0.1") || h.equalsIgnoreCase("localhost");
    }

    /**
     * Asks the helper for its status through Burp's own HTTP stack, which
     * proves the upstream rule is in effect. Returns the HTTP status, or 0
     * when Burp gave no response.
     */
    public int checkThroughBurp() {
        try {
            HttpRequestResponse rr = api.http().sendRequest(HttpRequest.httpRequestFromUrl("http://" + CONTROL_HOST + "/status"));
            return rr == null || rr.response() == null ? 0 : rr.response().statusCode();
        } catch (RuntimeException e) {
            return 0;
        }
    }

    private static JsonArray servers(JsonObject up) {
        return up.has("servers") && up.get("servers").isJsonArray() ? up.getAsJsonArray("servers") : new JsonArray();
    }

    /**
     * Puts rules at the top of the project's upstream proxy list that send the
     * given hosts through the helper. Existing rules are kept below them.
     */
    public void installUpstream(String host, int port, String token, List<String> hostPatterns) {
        JsonObject up = upstream();
        JsonArray existingBefore = servers(up);
        JsonArray servers = new JsonArray();
        List<String> pats = new ArrayList<>(hostPatterns);
        if (!pats.contains("*") && !pats.contains(CONTROL_HOST)) pats.add(CONTROL_HOST); // lets the extension reach the helper through Burp
        for (String pat : pats) {
            JsonObject s = new JsonObject();
            s.addProperty("destination_host", pat);
            s.addProperty("enabled", true);
            s.addProperty("proxy_host", host);
            s.addProperty("proxy_port", port);
            if (token == null || token.isEmpty()) {
                s.addProperty("auth_type", "none");
            } else {
                s.addProperty("auth_type", "basic");
                s.addProperty("username", RULE_USER);
                s.addProperty("password", token);
            }
            servers.add(s);
        }
        // Drop our earlier rules before the remembered port changes.
        JsonArray others = new JsonArray();
        for (JsonElement e : existingBefore) if (!ours(e.getAsJsonObject())) others.add(e);
        api.persistence().extensionData().setInteger(RULE_PORT, port);
        boolean usedUser = up.has("use_user_options") && up.get("use_user_options").getAsBoolean();
        JsonArray existing = others;
        if (usedUser) {
            // The project was following the user-level list; carry that list over so it still applies.
            JsonElement u = dig(api.burpSuite().exportUserOptionsAsJson("user_options.connections.upstream_proxy"),
                    "user_options", "connections", "upstream_proxy", "servers");
            existing = u != null && u.isJsonArray() ? u.getAsJsonArray() : new JsonArray();
            api.persistence().extensionData().setBoolean(WAS_USER_LEVEL, true);
        }
        for (JsonElement e : existing) servers.add(e);
        apply(servers, false);
    }

    /** Removes the helper rules and gives the project its previous behaviour back. */
    public void removeUpstream() {
        JsonObject up;
        try {
            up = upstream();
        } catch (RuntimeException e) {
            return;
        }
        JsonArray keep = new JsonArray();
        boolean had = false;
        for (JsonElement e : servers(up)) {
            if (ours(e.getAsJsonObject())) had = true;
            else keep.add(e);
        }
        if (!had) return;
        api.persistence().extensionData().deleteInteger(RULE_PORT);
        Boolean wasUser = api.persistence().extensionData().getBoolean(WAS_USER_LEVEL);
        if (Boolean.TRUE.equals(wasUser)) {
            api.persistence().extensionData().deleteBoolean(WAS_USER_LEVEL);
            apply(new JsonArray(), true);
        } else {
            apply(keep, false);
        }
    }

    public boolean upstreamInstalled() {
        try {
            for (JsonElement e : servers(upstream())) if (ours(e.getAsJsonObject())) return true;
        } catch (RuntimeException e) {
            return false;
        }
        return false;
    }

    private void apply(JsonArray servers, boolean useUserOptions) {
        JsonObject up = new JsonObject();
        up.add("servers", servers);
        up.addProperty("use_user_options", useUserOptions);
        JsonObject conn = new JsonObject();
        conn.add("upstream_proxy", up);
        JsonObject po = new JsonObject();
        po.add("connections", conn);
        JsonObject root = new JsonObject();
        root.add("project_options", po);
        api.burpSuite().importProjectOptionsFromJson(GSON.toJson(root));
    }
}
