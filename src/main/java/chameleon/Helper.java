package chameleon;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Runs the bundled chameleon-helper process (or talks to one started
 * elsewhere) and speaks its small control protocol.
 */
public final class Helper {
    public static final String VERSION = "1.0.2";

    private final Consumer<String> log;
    private Process process;
    private volatile String host = "127.0.0.1";
    private volatile int port;
    private volatile String token = "";
    private volatile boolean external;
    private volatile int generation;

    public Helper(Consumer<String> log) {
        this.log = log;
    }

    public boolean running() {
        return port > 0 && (external || (process != null && process.isAlive()));
    }

    public String host() {
        return host;
    }

    public int port() {
        return port;
    }

    public String token() {
        return token;
    }

    /** Changes whenever a different helper instance is in use, so fingerprints get sent again. */
    public int generation() {
        return generation;
    }

    public static String platformDir() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String o = os.contains("win") ? "windows" : os.contains("mac") ? "darwin" : "linux";
        String a = (arch.contains("aarch64") || arch.contains("arm64")) ? "arm64" : "amd64";
        return o + "-" + a;
    }

    private Path extract(Path dataDir) throws IOException {
        String plat = platformDir();
        String exe = plat.startsWith("windows") ? "chameleon-helper.exe" : "chameleon-helper";
        String res = "/helper/" + plat + "/" + exe;
        try (InputStream in = Helper.class.getResourceAsStream(res)) {
            if (in == null) throw new IOException("this build has no helper for " + plat + " (missing " + res + ")");
            byte[] data = in.readAllBytes();
            Path bin = dataDir.resolve("bin");
            Files.createDirectories(bin);
            Path target = bin.resolve((plat.startsWith("windows") ? "chameleon-helper-" + VERSION + ".exe" : "chameleon-helper-" + VERSION));
            if (!Files.isRegularFile(target) || Files.size(target) != data.length) {
                Path tmp = Files.createTempFile(bin, "helper", ".tmp");
                Files.write(tmp, data);
                try {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException inUse) {
                    Files.deleteIfExists(tmp);
                    if (!Files.isRegularFile(target)) throw inUse;
                }
            }
            target.toFile().setExecutable(true, true);
            return target;
        }
    }

    private static boolean portFree(int port) {
        if (port <= 0) return false;
        try (java.net.ServerSocket s = new java.net.ServerSocket()) {
            s.bind(new InetSocketAddress(java.net.InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), port));
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public synchronized void start(Path dataDir, String upstream, int preferredPort, String tok) throws IOException {
        stop();
        Path bin = extract(dataDir);
        if (tok == null) {
            byte[] rnd = new byte[16];
            new SecureRandom().nextBytes(rnd);
            tok = HexFormat.of().formatHex(rnd);
        }
        String listen = "127.0.0.1:" + (portFree(preferredPort) ? preferredPort : 0);
        List<String> cmd = new ArrayList<>(List.of(bin.toString(), "-listen", listen, "-json", "-exit-with-parent",
                "-state", dataDir.resolve("fingerprints.json").toString()));
        if (upstream != null && !upstream.isBlank()) {
            cmd.add("-upstream");
            cmd.add(upstream.trim());
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().put("CHAMELEON_TOKEN", tok);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        CountDownLatch ready = new CountDownLatch(1);
        int[] gotPort = {0};
        Thread t = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    try {
                        JsonObject o = JsonParser.parseString(line).getAsJsonObject();
                        String ev = o.has("ev") ? o.get("ev").getAsString() : "";
                        if ("ready".equals(ev)) {
                            String addr = o.get("proxy").getAsString();
                            gotPort[0] = Integer.parseInt(addr.substring(addr.lastIndexOf(':') + 1));
                            ready.countDown();
                        } else if ("log".equals(ev)) {
                            log.accept("helper: " + o.get("msg").getAsString());
                        }
                    } catch (RuntimeException e) {
                        log.accept("helper: " + line);
                    }
                }
            } catch (IOException ignored) {
            }
            ready.countDown();
        }, "chameleon-helper-out");
        t.setDaemon(true);
        t.start();
        try {
            if (!ready.await(8, TimeUnit.SECONDS) || gotPort[0] == 0) {
                p.destroyForcibly();
                throw new IOException("helper did not start (see log)");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            p.destroyForcibly();
            throw new IOException("interrupted while starting helper");
        }
        this.process = p;
        this.external = false;
        this.host = "127.0.0.1";
        this.token = tok;
        this.port = gotPort[0];
        this.generation++;
    }

    /** Uses a helper that was started by hand, possibly on another machine. */
    public synchronized void useExternal(String hostPort, String token) throws IOException {
        stop();
        InetSocketAddress a = BurpBridge.parse(hostPort, 8899);
        this.host = a.getHostString();
        this.port = a.getPort();
        this.token = token == null ? "" : token.trim();
        this.external = true;
        this.generation++;
        try {
            status();
        } catch (IOException e) {
            this.port = 0;
            this.external = false;
            throw new IOException("no helper answering at " + hostPort + ": " + e.getMessage());
        }
    }

    public synchronized void stop() {
        if (process != null) {
            try {
                process.getOutputStream().close(); // helper exits when its stdin closes
            } catch (IOException ignored) {
            }
            try {
                if (!process.waitFor(1500, TimeUnit.MILLISECONDS)) process.destroyForcibly();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
            process = null;
        }
        port = 0;
        external = false;
    }

    public JsonObject status() throws IOException {
        return JsonParser.parseString(new String(call("GET", "/status", null, 3000), StandardCharsets.UTF_8)).getAsJsonObject();
    }

    /** Hands a captured ClientHello to the helper; returns the JA4 it will present. */
    public String pushHello(String userAgent, byte[] record) throws IOException {
        String path = "/hello?ua=" + URLEncoder.encode(userAgent == null ? "" : userAgent, StandardCharsets.UTF_8);
        JsonObject o = JsonParser.parseString(new String(call("POST", path, record, 3000), StandardCharsets.UTF_8)).getAsJsonObject();
        if (o.has("error")) throw new IOException(o.get("error").getAsString());
        return o.get("ja4").getAsString();
    }

    public String probe(String url, String userAgent) throws IOException {
        String path = "/probe?url=" + URLEncoder.encode(url, StandardCharsets.UTF_8)
                + (userAgent == null ? "" : "&ua=" + URLEncoder.encode(userAgent, StandardCharsets.UTF_8));
        return new String(call("GET", path, null, 40000), StandardCharsets.UTF_8);
    }

    private byte[] call(String method, String path, byte[] body, int timeoutMs) throws IOException {
        int p = port;
        if (p <= 0) throw new IOException("helper is not running");
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, p), 3000);
            s.setSoTimeout(timeoutMs);
            StringBuilder h = new StringBuilder();
            h.append(method).append(" http://chameleon.helper").append(path).append(" HTTP/1.1\r\n");
            h.append("Host: chameleon.helper\r\n");
            if (!token.isEmpty()) h.append("X-Chameleon-Token: ").append(token).append("\r\n");
            if (body != null) h.append("Content-Length: ").append(body.length).append("\r\n");
            h.append("\r\n");
            OutputStream out = s.getOutputStream();
            out.write(h.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (body != null) out.write(body);
            out.flush();
            InputStream in = s.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int state = 0;
            int c;
            while (state < 4 && (c = in.read()) >= 0) {
                head.write(c);
                if (c == '\r' && (state == 0 || state == 2)) state++;
                else if (c == '\n' && (state == 1 || state == 3)) state++;
                else state = 0;
            }
            String hs = head.toString(StandardCharsets.ISO_8859_1);
            if (hs.startsWith("HTTP/1.1 407")) throw new IOException("helper rejected the token");
            int len = -1;
            for (String line : hs.split("\r\n")) {
                if (line.toLowerCase(Locale.ROOT).startsWith("content-length:")) len = Integer.parseInt(line.substring(15).trim());
            }
            if (len < 0) throw new IOException("unexpected helper reply: " + hs.lines().findFirst().orElse(""));
            byte[] data = in.readNBytes(len);
            if (data.length != len) throw new IOException("helper reply truncated");
            return data;
        }
    }
}
