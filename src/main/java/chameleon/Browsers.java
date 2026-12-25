package chameleon;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

/** Finds installed Chromium-family browsers and starts them for a profile. */
public final class Browsers {
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    private Browsers() {
    }

    public static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    public static boolean isMac() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");
    }

    /** Installed browsers in order of preference: branded Chrome first. */
    public static Map<String, String> detect() {
        Map<String, String> found = new LinkedHashMap<>();
        String home = System.getProperty("user.home");
        if (isWindows()) {
            List<String> roots = new ArrayList<>();
            for (String v : new String[]{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"}) {
                String d = System.getenv(v);
                if (d != null && !d.isBlank()) roots.add(d);
            }
            add(found, "Google Chrome", roots, "Google\\Chrome\\Application\\chrome.exe");
            add(found, "Microsoft Edge", roots, "Microsoft\\Edge\\Application\\msedge.exe");
            add(found, "Brave", roots, "BraveSoftware\\Brave-Browser\\Application\\brave.exe");
            add(found, "Chromium", roots, "Chromium\\Application\\chrome.exe");
        } else if (isMac()) {
            List<String> roots = List.of("/Applications", home + "/Applications");
            add(found, "Google Chrome", roots, "Google Chrome.app/Contents/MacOS/Google Chrome");
            add(found, "Microsoft Edge", roots, "Microsoft Edge.app/Contents/MacOS/Microsoft Edge");
            add(found, "Brave", roots, "Brave Browser.app/Contents/MacOS/Brave Browser");
            add(found, "Chromium", roots, "Chromium.app/Contents/MacOS/Chromium");
        } else {
            onPath(found, "Google Chrome", "google-chrome-stable", "google-chrome");
            onPath(found, "Microsoft Edge", "microsoft-edge-stable", "microsoft-edge");
            onPath(found, "Brave", "brave-browser", "brave");
            onPath(found, "Chromium", "chromium", "chromium-browser");
        }
        // CloakBrowser keeps its binaries under ~/.cloakbrowser/chromium-<version>/.
        Path cloak = Path.of(home, ".cloakbrowser");
        if (Files.isDirectory(cloak)) {
            try (Stream<Path> s = Files.list(cloak)) {
                s.filter(p -> p.getFileName().toString().startsWith("chromium-"))
                        .sorted(Comparator.reverseOrder())
                        .map(p -> isWindows() ? p.resolve("chrome.exe") : isMac() ? p.resolve("Chromium.app/Contents/MacOS/Chromium") : p.resolve("chrome"))
                        .filter(Files::isRegularFile).findFirst()
                        .ifPresent(p -> found.put("CloakBrowser", p.toString()));
            } catch (IOException ignored) {
            }
        }
        // Burp's bundled Chromium, last: it is Chromium, not Chrome.
        try {
            Path burp = Path.of(System.getProperty("java.home")).getParent();
            Path bb = burp == null ? null : burp.resolve("burpbrowser");
            if (bb != null && Files.isDirectory(bb)) {
                try (DirectoryStream<Path> ds = Files.newDirectoryStream(bb)) {
                    for (Path v : ds) {
                        Path exe = v.resolve(isWindows() ? "chrome.exe" : isMac() ? "Chromium.app/Contents/MacOS/Chromium" : "chrome");
                        if (Files.isRegularFile(exe)) found.put("Burp Chromium", exe.toString());
                    }
                }
            }
        } catch (IOException | RuntimeException ignored) {
        }
        return found;
    }

    private static void add(Map<String, String> out, String name, List<String> roots, String rel) {
        for (String r : roots) {
            File f = new File(r, rel);
            if (f.isFile()) {
                out.putIfAbsent(name, f.getPath());
                return;
            }
        }
    }

    private static void onPath(Map<String, String> out, String name, String... bins) {
        String path = System.getenv("PATH");
        if (path == null) return;
        for (String b : bins) {
            for (String dir : path.split(File.pathSeparator)) {
                File f = new File(dir, b);
                if (f.canExecute()) {
                    out.putIfAbsent(name, f.getPath());
                    return;
                }
            }
        }
    }

    public static boolean isCloak(String exe) {
        return exe.toLowerCase(Locale.ROOT).contains("cloakbrowser");
    }

    /** True while a browser holds this data directory open. */
    public static boolean inUse(Path userDataDir) {
        return Files.exists(userDataDir.resolve("lockfile")) || Files.exists(userDataDir.resolve("SingletonLock"), java.nio.file.LinkOption.NOFOLLOW_LINKS);
    }

    /**
     * Writes the profile's look into Chrome's own preferences before it starts:
     * a window colour matching the Burp highlight, the profile name, and a
     * clean-exit marker so a stopped browser does not offer to restore tabs.
     */
    public static void seedPreferences(Path userDataDir, Profile p, boolean theme) throws IOException {
        Path def = userDataDir.resolve("Default");
        Files.createDirectories(def);
        Path prefs = def.resolve("Preferences");
        JsonObject root = new JsonObject();
        if (Files.isRegularFile(prefs)) {
            try {
                root = JsonParser.parseString(Files.readString(prefs, StandardCharsets.UTF_8)).getAsJsonObject();
            } catch (RuntimeException e) {
                root = new JsonObject();
            }
        }
        JsonObject profile = obj(root, "profile");
        profile.addProperty("name", p.name);
        profile.addProperty("exit_type", "Normal");
        profile.addProperty("exited_cleanly", true);
        if (theme) {
            int argb = 0xFF000000 | p.color.rgb;
            JsonObject th = obj(obj(root, "browser"), "theme");
            // Both generations of the pref names; Chrome ignores the one it does not know.
            th.addProperty("user_color", argb);
            th.addProperty("user_color2", argb);
            th.addProperty("color_variant", 3);
            th.addProperty("color_variant2", 3);
            th.addProperty("is_grayscale", false);
            th.addProperty("is_grayscale2", false);
            JsonObject ext = obj(root, "extensions");
            JsonObject et = obj(ext, "theme");
            et.addProperty("id", "user_color_theme_id");
            et.addProperty("use_system", false);
            et.addProperty("use_custom", false);
        }
        Files.writeString(prefs, GSON.toJson(root), StandardCharsets.UTF_8);
    }

    private static JsonObject obj(JsonObject parent, String key) {
        if (!parent.has(key) || !parent.get(key).isJsonObject()) parent.add(key, new JsonObject());
        return parent.getAsJsonObject(key);
    }

    public static List<String> command(String exe, Path userDataDir, Profile p, int proxyPort, String spki, String url, String globalArgs) {
        return command(exe, userDataDir, p, proxyPort, spki, url, globalArgs, false);
    }

    public static List<String> command(String exe, Path userDataDir, Profile p, int proxyPort, String spki, String url, String globalArgs, boolean hideFlagBar) {
        List<String> cmd = new ArrayList<>();
        cmd.add(exe);
        cmd.add("--user-data-dir=" + userDataDir);
        cmd.add("--proxy-server=http://127.0.0.1:" + proxyPort);
        cmd.add("--proxy-bypass-list=<-loopback>");
        if (spki != null && !spki.isBlank()) {
            cmd.add("--ignore-certificate-errors-spki-list=" + spki);
            if (hideFlagBar) cmd.add("--test-type"); // Chrome otherwise shows a bar about the flag above
        }
        cmd.add("--no-first-run");
        cmd.add("--no-default-browser-check");
        cmd.add("--window-name=" + p.name + " - Chameleon");
        if (isCloak(exe)) cmd.add("--fingerprint=" + p.seed);
        cmd.addAll(splitArgs(globalArgs));
        cmd.addAll(splitArgs(p.extraArgs));
        if (url != null && !url.isBlank()) cmd.add(url);
        return cmd;
    }

    /** Splits a flag string on whitespace, honouring double quotes. */
    public static List<String> splitArgs(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        StringBuilder cur = new StringBuilder();
        boolean quoted = false;
        for (char c : s.toCharArray()) {
            if (c == '"') {
                quoted = !quoted;
            } else if (Character.isWhitespace(c) && !quoted) {
                if (cur.length() > 0) {
                    out.add(cur.toString());
                    cur.setLength(0);
                }
            } else {
                cur.append(c);
            }
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }

    public static void deleteTree(Path dir) throws IOException {
        if (!Files.exists(dir)) return;
        try (Stream<Path> walk = Files.walk(dir)) {
            for (Path p : (Iterable<Path>) walk.sorted(Comparator.reverseOrder())::iterator) {
                Files.deleteIfExists(p);
            }
        }
    }
}
