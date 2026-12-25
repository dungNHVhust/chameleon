package chameleon;

import burp.api.montoya.MontoyaApi;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Settings and profiles, stored in Burp's user preferences so they follow the user across projects. */
public final class Config {
    private static final String KEY = "chameleon.config.v1";
    private static final Gson GSON = new GsonBuilder().create();

    public List<Profile> profiles = new ArrayList<>();
    public String browserPath = "";
    public String listener = "";
    public String startUrl = "";
    public String extraArgs = "";
    public String dataDir = "";
    public int basePort = 18100;
    public boolean highlight = true;
    public boolean notes = false;
    public boolean pwnfoxCompat = true;
    public boolean trustViaSpki = true;
    public boolean themeWindow = true;
    /** Adds --test-type so Chrome does not show its "unsupported command-line flag" bar. */
    public boolean hideFlagBar = true;
    /** What to do with the browser's own background traffic: direct, burp or block. */
    public String noiseMode = "direct";
    public List<String> noiseHosts = new ArrayList<>();
    /** Hosts that always connect straight to the internet. Null until first load, so an emptied list stays empty. */
    public List<String> bypassHosts = null;

    /** On by default: getting past bot protection is the reason most people load this extension. */
    public boolean antibot = true;
    /** Settings revision, for one-time changes to stored settings. */
    public int rev = 0;
    private static final int REV = 2;
    public String antibotScope = "*";
    public String helperUpstream = "";
    public String externalHelper = "";
    public String externalToken = "";
    /** Preferred helper port and its access token; kept stable so Burp's upstream rule survives restarts. */
    public int helperPort = 18099;
    public String helperToken = "";

    public static final List<String> DEFAULT_NOISE = List.of(
            "*.gvt1.com", "*.gvt2.com", "update.googleapis.com", "clients1.google.com", "clients2.google.com",
            "clients4.google.com", "clientservices.googleapis.com", "safebrowsing.googleapis.com",
            "safebrowsing.google.com", "optimizationguide-pa.googleapis.com", "content-autofill.googleapis.com",
            "passwordsleakcheck-pa.googleapis.com", "chromewebstore.googleapis.com", "mtalk.google.com",
            "android.clients.google.com", "edgedl.me.gvt1.com", "m.google.com", "chromereporting-pa.googleapis.com",
            "edge.microsoft.com", "config.edge.skype.com", "msedge.api.cdp.microsoft.com",
            "*.smartscreen.microsoft.com", "edge-consumer-static.azureedge.net", "functional.events.data.microsoft.com",
            "variations.brave.com", "go-updater.brave.com", "*.bravesoftware.com", "p3a.brave.com", "p3a-json.brave.com");

    /**
     * Cloudflare's challenge widget posts about 70 KB of binary data and gives up after five
     * seconds. Burp's proxy takes far longer than that to pass such a request on, so the
     * widget's host is kept out of Burp.
     */
    public static final List<String> DEFAULT_BYPASS = List.of("challenges.cloudflare.com", "*.challenges.cloudflare.com");

    public static Config load(MontoyaApi api) {
        Config c = null;
        try {
            String s = api.persistence().preferences().getString(KEY);
            if (s != null && !s.isBlank()) c = GSON.fromJson(s, Config.class);
        } catch (RuntimeException e) {
            api.logging().logToError("Chameleon: stored settings unreadable, starting fresh: " + e);
        }
        if (c == null) c = new Config();
        if (c.profiles == null) c.profiles = new ArrayList<>();
        if (c.helperToken == null || c.helperToken.isBlank()) {
            byte[] rnd = new byte[16];
            new java.security.SecureRandom().nextBytes(rnd);
            c.helperToken = java.util.HexFormat.of().formatHex(rnd);
        }
        if (c.noiseHosts == null || c.noiseHosts.isEmpty()) c.noiseHosts = new ArrayList<>(DEFAULT_NOISE);
        if (c.bypassHosts == null) c.bypassHosts = new ArrayList<>(DEFAULT_BYPASS);
        if (c.rev < REV) {
            // Settings saved by 1.0.0: anti-bot mode was off unless switched on by hand, and the
            // background-host list was shorter.
            c.antibot = true;
            for (String h : DEFAULT_NOISE) if (!c.noiseHosts.contains(h)) c.noiseHosts.add(h);
            c.rev = REV;
        }
        if (c.profiles.isEmpty()) {
            int id = 1;
            for (Palette p : Palette.values()) {
                if (p == Palette.GRAY) continue;
                c.profiles.add(new Profile(id++, p.label, p));
            }
        }
        for (Profile p : c.profiles) {
            if (p.color == null) p.color = Palette.BLUE;
            if (p.seed == 0) p.seed = 10000 + (int) (Math.random() * 89999);
            if (p.name == null || p.name.isBlank()) p.name = "Profile " + p.id;
            if (p.browser == null) p.browser = "";
            if (p.extraArgs == null) p.extraArgs = "";
            if (p.startUrl == null) p.startUrl = "";
        }
        return c;
    }

    public synchronized void save(MontoyaApi api) {
        api.persistence().preferences().setString(KEY, GSON.toJson(this));
    }

    public Path dataPath() {
        if (dataDir != null && !dataDir.isBlank()) return Path.of(dataDir);
        return Path.of(System.getProperty("user.home"), ".chameleon");
    }

    public int nextProfileId() {
        int max = 0;
        for (Profile p : profiles) max = Math.max(max, p.id);
        return max + 1;
    }
}
