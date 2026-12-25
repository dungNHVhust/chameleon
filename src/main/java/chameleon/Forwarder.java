package chameleon;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The local proxy port one browser profile talks to. It relays to Burp's
 * listener from the profile's own loopback address, so Burp can tell profiles
 * apart without anything being added to the traffic. On the way it copies the
 * browser's TLS ClientHello, which the helper replays towards the target.
 */
public final class Forwarder implements Closeable {
    public static final String IDENTITY_HOST = "chameleon.local";

    public interface Host {
        InetSocketAddress burpListener();

        void onClientHello(Profile p, byte[] record);

        String noiseMode();

        List<String> noiseHosts();

        /** Hosts whose connections never go through Burp, whatever the noise mode says. */
        List<String> bypassHosts();

        String identityPage(Profile p);

        void log(String msg);
    }

    private final Profile profile;
    private final Host host;
    private final ServerSocket server;
    private volatile boolean closed;
    private volatile boolean bindSource = true;
    private final AtomicInteger sniffBudget = new AtomicInteger(400);
    private final java.util.Set<String> bypassLogged = java.util.concurrent.ConcurrentHashMap.newKeySet();

    public Forwarder(Profile profile, Host host, int preferredPort) throws IOException {
        this.profile = profile;
        this.host = host;
        ServerSocket s = new ServerSocket();
        s.setReuseAddress(true);
        InetAddress lo = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        try {
            s.bind(new InetSocketAddress(lo, preferredPort), 256);
        } catch (IOException busy) {
            s.close();
            s = new ServerSocket();
            s.bind(new InetSocketAddress(lo, 0), 256);
        }
        this.server = s;
        Thread t = new Thread(this::acceptLoop, "chameleon-fwd-" + profile.id);
        t.setDaemon(true);
        t.start();
    }

    public int port() {
        return server.getLocalPort();
    }

    /** Lets the next connections be sniffed again, e.g. after the browser restarts. */
    public void resetSniffing() {
        sniffBudget.set(400);
    }

    private void acceptLoop() {
        while (!closed) {
            try {
                Socket c = server.accept();
                Thread.ofVirtual().name("chameleon-conn").start(() -> handle(c));
            } catch (IOException e) {
                if (!closed) host.log("Forwarder " + profile.name + ": " + e);
                return;
            }
        }
    }

    private void handle(Socket client) {
        Socket up = null;
        try {
            client.setTcpNoDelay(true);
            InputStream cin = client.getInputStream();
            OutputStream cout = client.getOutputStream();
            byte[] head = readHead(cin);
            if (head == null) return;
            String first = firstLine(head);
            String[] parts = first.split(" ");
            if (parts.length < 2) return;
            boolean connect = parts[0].equalsIgnoreCase("CONNECT");
            String targetHost = hostOf(parts[1], connect);

            if (!connect && IDENTITY_HOST.equalsIgnoreCase(targetHost)) {
                byte[] body = host.identityPage(profile).getBytes(StandardCharsets.UTF_8);
                cout.write(("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: "
                        + body.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                cout.write(body);
                cout.flush();
                return;
            }

            if (connect && matches(host.bypassHosts(), targetHost)) {
                // Burp's proxy holds a response back while it analyses the request body, and
                // for a large binary body that takes longer than a challenge widget waits.
                if (bypassLogged.size() < 20 && bypassLogged.add(targetHost.toLowerCase(Locale.ROOT))) {
                    host.log(profile.name + ": " + targetHost + " connects straight to the internet, not through Burp "
                            + "(Settings, \"Never through Burp\").");
                }
                up = tunnelDirect(client, cout, targetHost, portOf(parts[1], 443));
                return;
            }

            if (connect && matches(host.noiseHosts(), targetHost)) {
                String mode = host.noiseMode();
                if ("block".equals(mode)) {
                    cout.write("HTTP/1.1 403 Blocked by Chameleon\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    return;
                }
                if ("direct".equals(mode)) {
                    up = tunnelDirect(client, cout, targetHost, portOf(parts[1], 443));
                    return;
                }
            }

            up = connectToBurp();
            up.setTcpNoDelay(true);
            up.getOutputStream().write(head);
            up.getOutputStream().flush();
            pipeBoth(client, up, connect && sniffBudget.get() > 0);
        } catch (IOException ignored) {
            // A dropped connection is normal browser behaviour.
        } finally {
            closeQuietly(client);
            closeQuietly(up);
        }
    }

    /** Answers a CONNECT by tunnelling to the target itself. Returns the upstream socket so the caller closes it. */
    private Socket tunnelDirect(Socket client, OutputStream cout, String targetHost, int port) throws IOException {
        Socket up = new Socket();
        try {
            up.connect(new InetSocketAddress(targetHost, port), 10000);
            up.setTcpNoDelay(true);
        } catch (IOException | RuntimeException e) {
            closeQuietly(up);
            cout.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            cout.flush();
            return null;
        }
        cout.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        cout.flush();
        pipeBoth(client, up, false);
        return up;
    }

    private Socket connectToBurp() throws IOException {
        InetSocketAddress burp = host.burpListener();
        if (bindSource && burp.getAddress() != null && !burp.getAddress().isLoopbackAddress()) {
            bindSource = false;
            host.log("Burp's listener " + burp.getHostString() + " is not a loopback address, so " + profile.name
                    + " cannot be told apart by source address and will not be coloured. Use a listener on 127.0.0.1.");
        }
        if (bindSource) {
            Socket s = new Socket();
            try {
                s.bind(new InetSocketAddress(profile.sourceAddress(), 0));
                s.connect(burp, 5000);
                return s;
            } catch (BindException e) {
                closeQuietly(s);
                bindSource = false;
                host.log("Cannot use loopback address " + profile.sourceAddress().getHostAddress()
                        + " for profile " + profile.name + " (" + e.getMessage() + "). Requests will not be coloured. "
                        + "On macOS run: sudo ifconfig lo0 alias " + profile.sourceAddress().getHostAddress());
            } catch (IOException e) {
                closeQuietly(s);
                throw e;
            }
        }
        Socket s = new Socket();
        s.connect(burp, 5000);
        return s;
    }

    private void pipeBoth(Socket client, Socket up, boolean sniff) throws IOException {
        Thread back = Thread.ofVirtual().name("chameleon-pipe").start(() -> {
            try {
                pump(up.getInputStream(), client.getOutputStream(), false);
            } catch (IOException ignored) {
            } finally {
                closeQuietly(client);
                closeQuietly(up);
            }
        });
        try {
            pump(client.getInputStream(), up.getOutputStream(), sniff);
        } finally {
            closeQuietly(up);
            closeQuietly(client);
            try {
                back.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void pump(InputStream in, OutputStream out, boolean sniff) throws IOException {
        byte[] buf = new byte[32 * 1024];
        ByteArrayOutputStream cap = sniff ? new ByteArrayOutputStream(2400) : null;
        int n;
        while ((n = in.read(buf)) >= 0) {
            out.write(buf, 0, n);
            out.flush();
            if (cap != null) {
                cap.write(buf, 0, n);
                byte[] b = cap.toByteArray();
                if (b[0] != 0x16 || b.length > 20000) {
                    cap = null;
                } else if (b.length >= 5) {
                    int len = ((b[3] & 0xff) << 8 | (b[4] & 0xff)) + 5;
                    if (b.length >= len) {
                        cap = null;
                        sniffBudget.decrementAndGet();
                        byte[] rec = new byte[len];
                        System.arraycopy(b, 0, rec, 0, len);
                        try {
                            host.onClientHello(profile, rec);
                        } catch (RuntimeException e) {
                            host.log("ClientHello capture: " + e);
                        }
                    }
                }
            }
        }
    }

    static boolean matches(List<String> patterns, String h) {
        if (h == null || patterns == null) return false;
        String x = h.toLowerCase(Locale.ROOT);
        for (String pat : patterns) {
            String p = pat.trim().toLowerCase(Locale.ROOT);
            if (p.isEmpty()) continue;
            if (p.startsWith("*.")) {
                if (x.endsWith(p.substring(1)) || x.equals(p.substring(2))) return true;
            } else if (x.equals(p)) {
                return true;
            }
        }
        return false;
    }

    private static byte[] readHead(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream(1024);
        int state = 0;
        int c;
        while ((c = in.read()) >= 0) {
            b.write(c);
            if (c == '\r' && (state == 0 || state == 2)) state++;
            else if (c == '\n' && (state == 1 || state == 3)) state++;
            else state = 0;
            if (state == 4) return b.toByteArray();
            if (b.size() > 256 * 1024) return null;
        }
        return null;
    }

    private static String firstLine(byte[] head) {
        String s = new String(head, StandardCharsets.ISO_8859_1);
        int i = s.indexOf("\r\n");
        return i < 0 ? s : s.substring(0, i);
    }

    static String hostOf(String target, boolean connect) {
        String hp = target;
        if (!connect) {
            int i = target.indexOf("://");
            if (i < 0) return null;
            hp = target.substring(i + 3);
            int slash = hp.indexOf('/');
            if (slash >= 0) hp = hp.substring(0, slash);
            int at = hp.lastIndexOf('@');
            if (at >= 0) hp = hp.substring(at + 1);
        }
        if (hp.startsWith("[")) {
            int end = hp.indexOf(']');
            return end > 0 ? hp.substring(1, end) : hp;
        }
        int colon = hp.lastIndexOf(':');
        return colon > 0 ? hp.substring(0, colon) : hp;
    }

    static int portOf(String target, int def) {
        int colon = target.lastIndexOf(':');
        if (colon < 0 || target.endsWith("]")) return def;
        try {
            return Integer.parseInt(target.substring(colon + 1));
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        try {
            server.close();
        } catch (IOException ignored) {
        }
    }
}
