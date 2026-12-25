package chameleon;

import burp.api.montoya.MontoyaApi;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/** Owns the profiles, their forwarders and browsers, and the anti-bot helper. */
public final class Core implements Forwarder.Host {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final MontoyaApi api;
    private final Config cfg;
    private final BurpBridge bridge;
    private final Helper helper;
    private final Map<InetAddress, Profile> byAddress = new ConcurrentHashMap<>();
    private final List<Consumer<String>> logSinks = new CopyOnWriteArrayList<>();
    private final List<Runnable> changeListeners = new CopyOnWriteArrayList<>();
    private volatile InetSocketAddress listenerCache;
    private volatile long listenerCacheAt;
    private volatile boolean antibotActive;
    private volatile long lastHelperRestart;
    private volatile boolean shuttingDown;
    private boolean logFileChecked;

    public Core(MontoyaApi api) {
        this.api = api;
        this.cfg = Config.load(api);
        this.bridge = new BurpBridge(api);
        this.helper = new Helper(this::log);
        reindex();
    }

    public Config config() {
        return cfg;
    }

    public BurpBridge bridge() {
        return bridge;
    }

    public Helper helper() {
        return helper;
    }

    public boolean antibotActive() {
        return antibotActive;
    }

    public void save() {
        cfg.save(api);
        reindex();
        fireChange();
    }

    private void reindex() {
        byAddress.clear();
        for (Profile p : cfg.profiles) byAddress.put(p.sourceAddress(), p);
    }

    public Profile profileByAddress(InetAddress a) {
        return a == null ? null : byAddress.get(a);
    }

    public void onLog(Consumer<String> sink) {
        logSinks.add(sink);
    }

    public void onChange(Runnable r) {
        changeListeners.add(r);
    }

    private void fireChange() {
        for (Runnable r : changeListeners) r.run();
    }

    @Override
    public void log(String msg) {
        String line = LocalTime.now().format(TIME) + "  " + msg;
        api.logging().logToOutput(line);
        for (Consumer<String> s : logSinks) s.accept(line);
        appendToLogFile(line);
    }

    /** The same lines as the Log tab, kept in chameleon.log in the data folder for troubleshooting. */
    private synchronized void appendToLogFile(String line) {
        try {
            Path f = cfg.dataPath().resolve("chameleon.log");
            Files.createDirectories(f.getParent());
            if (!logFileChecked) {
                logFileChecked = true;
                if (Files.exists(f) && Files.size(f) > 1_000_000) Files.move(f, f.resolveSibling("chameleon.log.1"), StandardCopyOption.REPLACE_EXISTING);
                Files.writeString(f, "---- " + java.time.LocalDate.now() + "  Chameleon " + Helper.VERSION + " ----" + System.lineSeparator(),
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
            Files.writeString(f, line + System.lineSeparator(), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException | RuntimeException e) {
            // the Log tab still has it
        }
    }

    /** Called once Burp has finished loading the extension. */
    public void start() {
        try {
            bridge.removeUpstream(); // a rule left behind by a previous session points at a dead port
        } catch (RuntimeException e) {
            log("Could not check upstream proxy rules: " + e);
        }
        for (Profile p : cfg.profiles) {
            if (Browsers.inUse(profileDir(p))) {
                try {
                    ensureForwarder(p);
                    p.external = true;
                    log(p.name + ": browser from an earlier session is still open, reconnected on port " + p.forwarder.port());
                } catch (IOException e) {
                    log(p.name + ": could not reopen its proxy port: " + e.getMessage());
                }
            }
        }
        if (cfg.antibot) {
            Thread t = new Thread(() -> {
                try {
                    enableAntibot();
                } catch (Exception e) {
                    log("Anti-bot mode could not start: " + e.getMessage());
                }
            }, "chameleon-antibot-start");
            t.setDaemon(true);
            t.start();
        }
    }

    public void shutdown() {
        shuttingDown = true;
        for (Profile p : cfg.profiles) {
            if (p.forwarder != null) {
                p.forwarder.close();
                p.forwarder = null;
            }
        }
        try {
            bridge.removeUpstream();
        } catch (RuntimeException ignored) {
        }
        antibotActive = false;
        helper.stop();
    }

    // ---- Forwarder.Host ------------------------------------------------------

    @Override
    public InetSocketAddress burpListener() {
        if (cfg.listener != null && !cfg.listener.isBlank()) {
            try {
                return BurpBridge.parse(cfg.listener, 8080);
            } catch (RuntimeException e) {
                // fall through to detection
            }
        }
        long now = System.currentTimeMillis();
        InetSocketAddress c = listenerCache;
        if (c == null || now - listenerCacheAt > 10_000) {
            List<String> ls = bridge.listeners();
            c = ls.isEmpty() ? new InetSocketAddress("127.0.0.1", 8080) : BurpBridge.parse(ls.get(0), 8080);
            listenerCache = c;
            listenerCacheAt = now;
        }
        return c;
    }

    @Override
    public void onClientHello(Profile p, byte[] record) {
        Tls.Hello h = Tls.inspect(record);
        if (!h.valid || h.hasPsk) return;
        boolean fresh = false;
        if (h.offersH2()) {
            if (p.helloH2 == null) {
                p.helloH2 = record;
                fresh = true;
            }
        } else if (!h.alpn.isEmpty() && p.helloH1 == null) {
            p.helloH1 = record;
            fresh = true;
        }
        if (fresh) {
            if (p.userAgent != null) syncFingerprint(p);
            fireChange();
        }
    }

    @Override
    public String noiseMode() {
        return cfg.noiseMode;
    }

    @Override
    public List<String> noiseHosts() {
        return cfg.noiseHosts;
    }

    @Override
    public List<String> bypassHosts() {
        return cfg.bypassHosts;
    }

    @Override
    public String identityPage(Profile p) {
        InetSocketAddress l = burpListener();
        String c = p.color.hex();
        String tls = antibotActive
                ? "On. Burp sends this browser's requests to the target with the browser's own TLS and HTTP/2 fingerprint."
                : "Off. Targets see Burp's TLS fingerprint. Turn on Anti-bot mode in the Chameleon tab if a site blocks you.";
        return "<!doctype html><html><head><meta charset=utf-8><title>\u25CF " + esc(p.name) + " \u2014 Chameleon</title>"
                + "<link rel=icon href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Ccircle cx='8' cy='8' r='7' fill='%23"
                + c.substring(1) + "'/%3E%3C/svg%3E\">"
                + "<style>html,body{height:100%;margin:0}body{font:15px/1.5 system-ui,Segoe UI,sans-serif;background:#f6f7f9;color:#1c1e21;display:grid;place-items:center}"
                + ".card{background:#fff;border-radius:14px;box-shadow:0 2px 18px #0002;overflow:hidden;width:min(560px,92vw)}"
                + ".bar{background:" + c + ";color:#fff;padding:22px 26px;font-size:26px;font-weight:650;letter-spacing:.2px}"
                + "dl{margin:0;padding:18px 26px 22px;display:grid;grid-template-columns:auto 1fr;gap:8px 18px}dt{color:#667}dd{margin:0}"
                + "code{background:#eef0f3;padding:1px 6px;border-radius:5px}"
                + "@media(prefers-color-scheme:dark){body{background:#17181b;color:#e8e9ec}.card{background:#222428}dt{color:#9aa}code{background:#30333a}}</style></head>"
                + "<body><div class=card><div class=bar>" + esc(p.name) + "</div><dl>"
                + "<dt>Highlight</dt><dd>Requests from this window are marked <b>" + p.color.label.toLowerCase() + "</b> in Burp's Proxy history.</dd>"
                + "<dt>Route</dt><dd><code>127.0.0.1:" + (p.forwarder == null ? 0 : p.forwarder.port()) + "</code> \u2192 Burp <code>"
                + esc(l.getHostString()) + ":" + l.getPort() + "</code></dd>"
                + "<dt>Anti-bot</dt><dd>" + tls + "</dd>"
                + "<dt>Session</dt><dd>Cookies and storage are separate from every other profile.</dd>"
                + "</dl></div></body></html>";
    }

    private static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    // ---- browsers ------------------------------------------------------------

    public Path profileDir(Profile p) {
        return cfg.dataPath().resolve("profiles").resolve(p.dirName());
    }

    private void ensureForwarder(Profile p) throws IOException {
        if (p.forwarder == null) p.forwarder = new Forwarder(p, this, cfg.basePort + p.id);
    }

    /** The browser a profile will start: its own choice, else the global one, else the best one installed. */
    public String browserFor(Profile p) {
        if (p.browser != null && !p.browser.isBlank()) return p.browser;
        if (cfg.browserPath != null && !cfg.browserPath.isBlank()) return cfg.browserPath;
        Map<String, String> found = Browsers.detect();
        return found.isEmpty() ? null : found.values().iterator().next();
    }

    public synchronized void launch(Profile p) throws IOException {
        String exe = browserFor(p);
        if (exe == null || !Files.isRegularFile(Path.of(exe))) {
            throw new IOException("No browser found. Choose one in Settings (Chrome, Edge, Brave or Chromium).");
        }
        ensureForwarder(p);
        Path dir = profileDir(p);
        Files.createDirectories(dir);
        boolean alreadyOpen = Browsers.inUse(dir);
        if (!alreadyOpen) {
            try {
                Browsers.seedPreferences(dir, p, cfg.themeWindow);
            } catch (IOException | RuntimeException e) {
                log(p.name + ": could not write browser preferences: " + e.getMessage());
            }
            p.helloH2 = null;
            p.helloH1 = null;
            p.pushed = "";
            p.forwarder.resetSniffing();
        }
        String spki = null;
        if (cfg.trustViaSpki) {
            try {
                spki = bridge.caSpki(burpListener());
            } catch (Exception e) {
                log("Could not read Burp's CA certificate from http://burp/cert (" + e.getMessage()
                        + "). The browser will show certificate warnings unless the CA is installed in the system.");
            }
        }
        String url = !p.startUrl.isBlank() ? p.startUrl : (cfg.startUrl != null && !cfg.startUrl.isBlank()) ? cfg.startUrl : "http://" + Forwarder.IDENTITY_HOST + "/";
        List<String> cmd = Browsers.command(exe, dir, p, p.forwarder.port(), spki, url, cfg.extraArgs, cfg.hideFlagBar);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        Process proc = pb.start();
        if (alreadyOpen && p.process != null && p.process.isAlive()) {
            return; // the running browser opened a new window; keep tracking the original process
        }
        p.process = proc;
        p.external = alreadyOpen;
        p.lastError = null;
        log(p.name + ": started " + Path.of(exe).getFileName() + " on proxy port " + p.forwarder.port());
        proc.onExit().thenRun(() -> {
            if (shuttingDown) return;
            if (p.process == proc) {
                p.process = null;
                // On some systems the first process hands over to another one and exits at once.
                if (Browsers.inUse(profileDir(p))) {
                    p.external = true;
                } else {
                    p.external = false;
                    if (p.forwarder != null) {
                        p.forwarder.close();
                        p.forwarder = null;
                    }
                    log(p.name + ": browser closed");
                }
                fireChange();
            }
        });
        fireChange();
    }

    public synchronized void stop(Profile p) {
        if (p.process != null && p.process.isAlive()) {
            p.process.descendants().forEach(ProcessHandle::destroy);
            p.process.destroy();
        } else if (p.external) {
            log(p.name + ": this browser was started in an earlier session; close its window to stop it.");
        }
        fireChange();
    }

    public void stopAll() {
        for (Profile p : cfg.profiles) if (p.process != null && p.process.isAlive()) stop(p);
    }

    public void clearData(Profile p) throws IOException {
        Path dir = profileDir(p);
        if (Browsers.inUse(dir)) throw new IOException("Close the " + p.name + " browser first.");
        Browsers.deleteTree(dir);
        log(p.name + ": browser data cleared");
    }

    // ---- anti-bot --------------------------------------------------------------

    public List<String> scopePatterns() {
        List<String> out = new ArrayList<>();
        String s = cfg.antibotScope == null ? "" : cfg.antibotScope;
        Arrays.stream(s.split("[,\\s]+")).map(String::trim).filter(x -> !x.isEmpty()).forEach(out::add);
        if (out.isEmpty()) out.add("*");
        return out;
    }

    public synchronized void enableAntibot() throws IOException {
        if (cfg.externalHelper != null && !cfg.externalHelper.isBlank()) {
            helper.useExternal(cfg.externalHelper, cfg.externalToken);
        } else {
            helper.start(cfg.dataPath(), cfg.helperUpstream, cfg.helperPort, cfg.helperToken);
        }
        String pw = helper.token();
        try {
            bridge.installUpstream(helper.host(), helper.port(), pw, scopePatterns());
        } catch (RuntimeException e) {
            helper.stop();
            throw new IOException("could not set Burp's upstream proxy: " + e.getMessage(), e);
        }
        antibotActive = true;
        int check = bridge.checkThroughBurp();
        if (check == 407 && !helper.token().isEmpty() && (cfg.externalHelper == null || cfg.externalHelper.isBlank())) {
            // Burp is not presenting the proxy password; fall back to an unauthenticated loopback helper.
            log("Burp did not send the helper's password; continuing without one (the helper only listens on 127.0.0.1).");
            helper.start(cfg.dataPath(), cfg.helperUpstream, cfg.helperPort, "");
            bridge.installUpstream(helper.host(), helper.port(), "", scopePatterns());
            check = bridge.checkThroughBurp();
        }
        String where = helper.host() + ":" + helper.port();
        if (check == 200) {
            log("Anti-bot mode on: Burp reaches " + String.join(", ", scopePatterns()) + " through the helper at " + where + " (link checked).");
        } else if (bridge.upstreamInstalled()) {
            log("Anti-bot mode on: upstream rule set for " + String.join(", ", scopePatterns()) + " via " + where
                    + (check == 0 ? "." : ", but a test request through Burp returned HTTP " + check + "."));
        } else {
            log("The helper is running, but Burp did not keep the upstream proxy rule. Add it by hand under Settings > Network > Connections > "
                    + "Upstream proxy servers: destination host *, proxy host " + helper.host() + ", port " + helper.port()
                    + (pw.isEmpty() ? ", no authentication" : ", authentication Basic, username " + BurpBridge.RULE_USER + ", password " + pw));
        }
        for (Profile p : cfg.profiles) {
            p.pushed = "";
            if (p.userAgent != null) syncFingerprint(p);
        }
        fireChange();
    }

    public synchronized void disableAntibot() {
        try {
            bridge.removeUpstream();
        } catch (RuntimeException e) {
            log("Could not remove the upstream proxy rule: " + e.getMessage());
        }
        helper.stop();
        if (antibotActive) log("Anti-bot mode off: Burp connects to targets directly again.");
        antibotActive = false;
        fireChange();
    }

    /** Restarts the helper if it died while anti-bot mode is on. Called from the UI timer. */
    public void watchdog() {
        if (!antibotActive || shuttingDown || helper.running()) return;
        long now = System.currentTimeMillis();
        if (now - lastHelperRestart < 5000) return;
        lastHelperRestart = now;
        log("Helper is not running; restarting it.");
        try {
            enableAntibot();
        } catch (IOException e) {
            log("Helper restart failed: " + e.getMessage());
        }
    }

    /** Makes sure the helper knows the ClientHello that belongs to this profile's User-Agent. */
    public void syncFingerprint(Profile p) {
        if (!antibotActive || !helper.running()) return;
        byte[] h2 = p.helloH2, h1 = p.helloH1;
        String ua = p.userAgent;
        if (ua == null || (h2 == null && h1 == null)) return;
        String key = helper.generation() + "|" + ua + "|" + (h2 != null) + "|" + (h1 != null);
        if (key.equals(p.pushed)) return;
        synchronized (p) {
            if (key.equals(p.pushed)) return;
            try {
                String ja4 = null;
                if (h2 != null) ja4 = helper.pushHello(ua, h2);
                if (h1 != null) {
                    String j = helper.pushHello(ua, h1);
                    if (ja4 == null) ja4 = j;
                }
                boolean first = p.ja4 == null || !p.ja4.equals(ja4);
                p.ja4 = ja4;
                p.pushed = key;
                if (first) log(p.name + ": mirroring this browser's TLS fingerprint (JA4 " + ja4 + ")");
            } catch (IOException e) {
                p.pushed = key; // do not retry on every request
                log(p.name + ": could not pass the browser's ClientHello to the helper: " + e.getMessage());
            }
        }
        fireChange();
    }
}
