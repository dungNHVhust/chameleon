package chameleon.ui;

import burp.api.montoya.MontoyaApi;
import chameleon.Browsers;
import chameleon.Config;
import chameleon.Core;
import chameleon.Palette;
import chameleon.Profile;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.DefaultListCellRenderer;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The Chameleon tab. */
public final class MainPanel extends JPanel {
    private final MontoyaApi api;
    private final Core core;
    private final Config cfg;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "chameleon-ui-worker");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService poller = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "chameleon-ui-poller");
        t.setDaemon(true);
        return t;
    });

    private final JPanel quickBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
    private final ProfileModel model = new ProfileModel();
    private final JTable table = new JTable(model);
    private final JTextArea logArea = new JTextArea();
    private final JLabel antibotStatus = new JLabel(" ");
    private final JCheckBox antibotToggle = new JCheckBox("Anti-bot mode: send Burp's traffic with the browser's own TLS and HTTP/2 fingerprint");
    private final JTextField scopeField = new JTextField(30);
    private final JTextField upstreamField = new JTextField(30);
    private final JTextField externalField = new JTextField(18);
    private final JTextField externalTokenField = new JTextField(18);
    private final Timer timer;
    private boolean settingToggle;
    private int tick;

    public MainPanel(MontoyaApi api, Core core) {
        super(new BorderLayout(0, 6));
        this.api = api;
        this.core = core;
        this.cfg = core.config();
        setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

        add(buildTop(), BorderLayout.NORTH);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Anti-bot", buildAntibot());
        tabs.addTab("Settings", buildSettings());
        tabs.addTab("Log", buildLog());
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, buildProfiles(), tabs);
        split.setResizeWeight(0.5);
        split.setBorder(null);
        add(split, BorderLayout.CENTER);

        core.onLog(line -> SwingUtilities.invokeLater(() -> appendLog(line)));
        core.onChange(() -> SwingUtilities.invokeLater(this::refresh));
        rebuildQuickBar();
        timer = new Timer(1000, e -> {
            refresh();
            if (++tick % 2 == 0) poller.execute(this::pollHelper);
        });
        timer.start();
        try {
            api.userInterface().applyThemeToComponent(this);
        } catch (RuntimeException ignored) {
        }
    }

    public void dispose() {
        timer.stop();
        worker.shutdownNow();
        poller.shutdownNow();
    }

    // ---- top: quick launch -----------------------------------------------------

    private JPanel buildTop() {
        JPanel top = new JPanel(new BorderLayout());
        JLabel title = new JLabel("Click a colour to open an isolated browser. Its requests are highlighted in that colour in Proxy history.");
        title.setBorder(BorderFactory.createEmptyBorder(0, 6, 2, 0));
        top.add(title, BorderLayout.NORTH);
        top.add(quickBar, BorderLayout.CENTER);
        JButton stopAll = new JButton("Stop all");
        stopAll.addActionListener(e -> worker.execute(core::stopAll));
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        right.add(stopAll);
        top.add(right, BorderLayout.EAST);
        return top;
    }

    private void rebuildQuickBar() {
        quickBar.removeAll();
        for (Profile p : cfg.profiles) {
            JButton b = new JButton(p.name, new Dot(p.color.awt(), 12));
            b.setToolTipText("Open the " + p.name + " browser");
            b.addActionListener(e -> launch(p));
            quickBar.add(b);
        }
        quickBar.revalidate();
        quickBar.repaint();
    }

    private void launch(Profile p) {
        worker.execute(() -> {
            try {
                core.launch(p);
            } catch (Exception e) {
                p.lastError = e.getMessage();
                core.log(p.name + ": " + e.getMessage());
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, e.getMessage(), "Chameleon", JOptionPane.WARNING_MESSAGE));
            }
        });
    }

    // ---- profiles table ----------------------------------------------------------

    private JPanel buildProfiles() {
        table.setRowHeight(24);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setFillsViewportHeight(true);
        table.getColumnModel().getColumn(0).setMaxWidth(28);
        table.getColumnModel().getColumn(0).setCellRenderer(new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
                JLabel l = (JLabel) super.getTableCellRendererComponent(t, "", sel, focus, row, col);
                l.setIcon(new Dot(((Palette) v).awt(), 12));
                l.setHorizontalAlignment(CENTER);
                return l;
            }
        });
        int[] widths = {28, 130, 150, 190, 80, 80, 330};
        for (int i = 1; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && table.getSelectedRow() >= 0) launch(cfg.profiles.get(table.getSelectedRow()));
            }
        });

        JPanel buttons = new JPanel();
        buttons.setLayout(new BoxLayout(buttons, BoxLayout.Y_AXIS));
        buttons.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0));
        addButton(buttons, "Launch", () -> selected().forEach(this::launch));
        addButton(buttons, "Stop", () -> selected().forEach(p -> worker.execute(() -> core.stop(p))));
        buttons.add(Box.createVerticalStrut(10));
        addButton(buttons, "New profile\u2026", this::newProfile);
        addButton(buttons, "Edit\u2026", () -> selected().stream().findFirst().ifPresent(p -> editProfile(p, false)));
        addButton(buttons, "Clear data", this::clearData);
        addButton(buttons, "Delete", this::deleteProfiles);
        buttons.add(Box.createVerticalStrut(10));
        addButton(buttons, "Open folder", () -> selected().stream().findFirst().ifPresent(p -> openFolder(core.profileDir(p))));

        JPanel panel = new JPanel(new BorderLayout());
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        panel.add(buttons, BorderLayout.EAST);
        return panel;
    }

    private void addButton(JPanel panel, String text, Runnable action) {
        JButton b = new JButton(text);
        b.setAlignmentX(Component.LEFT_ALIGNMENT);
        b.setMaximumSize(new Dimension(150, 28));
        b.addActionListener(e -> action.run());
        panel.add(b);
        panel.add(Box.createVerticalStrut(4));
    }

    private List<Profile> selected() {
        List<Profile> out = new ArrayList<>();
        for (int r : table.getSelectedRows()) if (r < cfg.profiles.size()) out.add(cfg.profiles.get(r));
        return out;
    }

    private void newProfile() {
        Palette next = Palette.values()[cfg.profiles.size() % Palette.values().length];
        Profile p = new Profile(cfg.nextProfileId(), next.label + " " + cfg.nextProfileId(), next);
        p.seed = 10000 + (int) (Math.random() * 89999);
        editProfile(p, true);
    }

    private void editProfile(Profile p, boolean isNew) {
        JTextField name = new JTextField(p.name, 22);
        JComboBox<Palette> color = new JComboBox<>(Palette.values());
        color.setSelectedItem(p.color);
        color.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object v, int i, boolean sel, boolean focus) {
                JLabel l = (JLabel) super.getListCellRendererComponent(list, v, i, sel, focus);
                if (v instanceof Palette) l.setIcon(new Dot(((Palette) v).awt(), 12));
                return l;
            }
        });
        BrowserChoice browser = new BrowserChoice(p.browser, "Use the default from Settings");
        JTextField url = new JTextField(p.startUrl, 22);
        JTextField args = new JTextField(p.extraArgs, 22);
        JPanel form = new JPanel(new GridBagLayout());
        int row = 0;
        row = formRow(form, row, "Name", name);
        row = formRow(form, row, "Colour", color);
        row = formRow(form, row, "Browser", browser);
        row = formRow(form, row, "Start page", url);
        formRow(form, row, "Extra flags", args);
        if (JOptionPane.showConfirmDialog(this, form, isNew ? "New profile" : "Edit profile", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        if (name.getText().isBlank()) return;
        p.name = name.getText().trim();
        p.color = (Palette) color.getSelectedItem();
        p.browser = browser.value();
        p.startUrl = url.getText().trim();
        p.extraArgs = args.getText().trim();
        if (isNew) cfg.profiles.add(p);
        core.save();
        model.fireTableDataChanged();
        rebuildQuickBar();
    }

    private void clearData() {
        List<Profile> sel = selected();
        if (sel.isEmpty()) return;
        if (JOptionPane.showConfirmDialog(this, "Delete cookies, storage and history of " + names(sel) + "?", "Clear browser data",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
        worker.execute(() -> {
            for (Profile p : sel) {
                try {
                    core.clearData(p);
                } catch (Exception e) {
                    core.log(p.name + ": " + e.getMessage());
                }
            }
        });
    }

    private void deleteProfiles() {
        List<Profile> sel = selected();
        if (sel.isEmpty()) return;
        if (JOptionPane.showConfirmDialog(this, "Delete " + names(sel) + " and their browser data?", "Delete profile",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
        worker.execute(() -> {
            for (Profile p : sel) {
                core.stop(p);
                try {
                    Thread.sleep(600);
                    core.clearData(p);
                } catch (Exception e) {
                    core.log(p.name + ": data not removed: " + e.getMessage());
                }
                if (p.forwarder != null) {
                    p.forwarder.close();
                    p.forwarder = null;
                }
            }
            SwingUtilities.invokeLater(() -> {
                cfg.profiles.removeAll(sel);
                core.save();
                model.fireTableDataChanged();
                rebuildQuickBar();
            });
        });
    }

    private static String names(List<Profile> ps) {
        List<String> n = new ArrayList<>();
        for (Profile p : ps) n.add(p.name);
        return String.join(", ", n);
    }

    private void openFolder(Path dir) {
        try {
            Files.createDirectories(dir);
            Desktop.getDesktop().open(dir.toFile());
        } catch (Exception e) {
            core.log("Folder: " + dir);
        }
    }

    private final class ProfileModel extends AbstractTableModel {
        private final String[] cols = {"", "Profile", "Browser", "State", "Proxy port", "Requests", "TLS fingerprint sent to targets"};

        @Override
        public int getRowCount() {
            return cfg.profiles.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int c) {
            return cols[c];
        }

        @Override
        public Object getValueAt(int r, int c) {
            Profile p = cfg.profiles.get(r);
            switch (c) {
                case 0: return p.color;
                case 1: return p.name;
                case 2: {
                    String exe = core.browserFor(p);
                    return exe == null ? "none found" : browserLabel(exe);
                }
                case 3:
                    if (p.process != null && p.process.isAlive()) return "running";
                    if (p.external && p.forwarder != null) return "running (earlier session)";
                    return p.lastError != null ? "stopped \u2013 " + p.lastError : "stopped";
                case 4: return p.forwarder == null ? "" : String.valueOf(p.forwarder.port());
                case 5: return p.requests.get();
                default:
                    if (!core.antibotActive()) return p.helloH2 != null ? "Burp's own (anti-bot mode is off)" : "";
                    if (p.ja4 != null) return "browser's own \u00b7 JA4 " + p.ja4;
                    return p.running() ? "waiting for the first request" : "";
            }
        }
    }

    private String browserLabel(String exe) {
        for (Map.Entry<String, String> e : detected().entrySet()) if (e.getValue().equalsIgnoreCase(exe)) return e.getKey();
        return Path.of(exe).getFileName().toString();
    }

    private Map<String, String> detectedCache;

    private Map<String, String> detected() {
        if (detectedCache == null) detectedCache = Browsers.detect();
        return detectedCache;
    }

    // ---- anti-bot tab ------------------------------------------------------------

    private JPanel buildAntibot() {
        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 0;
        g.gridy = 0;
        g.gridwidth = 3;
        g.anchor = GridBagConstraints.WEST;
        g.insets = new Insets(2, 2, 2, 2);
        antibotToggle.setSelected(cfg.antibot);
        antibotToggle.setFont(antibotToggle.getFont().deriveFont(Font.BOLD));
        antibotToggle.addActionListener(e -> {
            if (!settingToggle) applyAntibot(antibotToggle.isSelected());
        });
        form.add(antibotToggle, g);

        g.gridy++;
        JLabel why = new JLabel("<html><div style='width:640px'>Without it, sites behind Cloudflare and similar services see Burp's Java TLS handshake instead of the browser's, and block or challenge it. "
                + "With it, Proxy, Repeater, Intruder and Scanner all leave with the handshake copied from your browser. "
                + "Leave a host out when you need Burp's own HTTP/2 stack for it (request smuggling, single-packet attacks).</div></html>");
        form.add(why, g);

        g.gridy++;
        antibotStatus.setBorder(BorderFactory.createEmptyBorder(6, 0, 8, 0));
        form.add(antibotStatus, g);

        scopeField.setText(cfg.antibotScope);
        upstreamField.setText(cfg.helperUpstream);
        externalField.setText(cfg.externalHelper);
        externalTokenField.setText(cfg.externalToken);
        int row = g.gridy + 1;
        row = formRow(form, row, "Hosts", scopeField, "Burp host patterns separated by commas, for example *.example.com, api.test.io. Use * for everything.");
        row = formRow(form, row, "Outgoing proxy", upstreamField, "Optional. Where the helper connects through: http://host:port or socks5://user:pass@host:port.");
        JPanel ext = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        ext.add(externalField);
        ext.add(new JLabel("  token "));
        ext.add(externalTokenField);
        row = formRow(form, row, "External helper", ext, "Optional. host:port of a chameleon-helper you started yourself, instead of the bundled one.");

        JButton apply = new JButton("Apply");
        apply.addActionListener(e -> {
            saveAntibotFields();
            if (antibotToggle.isSelected()) applyAntibot(true);
        });
        JButton test = new JButton("Test fingerprint");
        test.setToolTipText("Fetches https://tls.peet.ws/api/clean through the helper and shows what a server sees");
        test.addActionListener(e -> testFingerprint());
        JPanel btns = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        btns.add(apply);
        btns.add(test);
        g.gridy = row;
        g.gridx = 1;
        g.gridwidth = 2;
        form.add(btns, g);

        g.gridy++;
        g.gridx = 0;
        g.gridwidth = 3;
        g.weighty = 1;
        g.weightx = 1;
        g.fill = GridBagConstraints.BOTH;
        form.add(new JPanel(), g);
        JPanel wrap = new JPanel(new BorderLayout());
        JScrollPane sp = new JScrollPane(form);
        sp.setBorder(null);
        wrap.add(sp, BorderLayout.CENTER);
        return wrap;
    }

    private void saveAntibotFields() {
        cfg.antibotScope = scopeField.getText().trim().isEmpty() ? "*" : scopeField.getText().trim();
        cfg.helperUpstream = upstreamField.getText().trim();
        cfg.externalHelper = externalField.getText().trim();
        cfg.externalToken = externalTokenField.getText().trim();
        core.save();
    }

    private void applyAntibot(boolean on) {
        saveAntibotFields();
        cfg.antibot = on;
        core.save();
        antibotStatus.setText(on ? "Starting\u2026" : "Stopping\u2026");
        worker.execute(() -> {
            try {
                if (on) core.enableAntibot();
                else core.disableAntibot();
            } catch (Exception e) {
                core.log("Anti-bot mode: " + e.getMessage());
                cfg.antibot = false;
                core.save();
                SwingUtilities.invokeLater(() -> {
                    settingToggle = true;
                    antibotToggle.setSelected(false);
                    settingToggle = false;
                    antibotStatus.setText("Could not start: " + e.getMessage());
                });
            }
        });
    }

    private void testFingerprint() {
        if (!core.antibotActive()) {
            JOptionPane.showMessageDialog(this, "Turn on Anti-bot mode first.", "Chameleon", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        String ua = null;
        for (Profile p : cfg.profiles) if (p.userAgent != null && p.ja4 != null) ua = p.userAgent;
        final String useUa = ua;
        worker.execute(() -> {
            String msg;
            try {
                String raw = core.helper().probe("https://tls.peet.ws/api/clean", useUa);
                int i = raw.indexOf("\r\n\r\n");
                JsonObject o = JsonParser.parseString(i < 0 ? raw : raw.substring(i + 4)).getAsJsonObject();
                msg = "What tls.peet.ws saw from the helper"
                        + (useUa == null ? " (built-in Chrome identity; open a browser to mirror yours)" : "") + ":\n\n"
                        + "JA4:      " + str(o, "ja4") + "\n"
                        + "HTTP/2:   " + str(o, "akamai") + "\n"
                        + "Protocol: " + str(o, "http_version") + "\n\n"
                        + "A current Chrome shows JA4 starting t13d15\u2026h2 and HTTP/2 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p.";
            } catch (Exception e) {
                msg = "Test failed: " + e.getMessage();
            }
            core.log(msg.replace("\n\n", "\n").replace("\n", " | "));
            final String m = msg;
            SwingUtilities.invokeLater(() -> {
                JTextArea ta = new JTextArea(m);
                ta.setEditable(false);
                ta.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
                JOptionPane.showMessageDialog(this, ta, "Fingerprint test", JOptionPane.PLAIN_MESSAGE);
            });
        });
    }

    private static String str(JsonObject o, String k) {
        JsonElement e = o.get(k);
        return e == null || e.isJsonNull() ? "?" : e.getAsString();
    }

    private void pollHelper() {
        core.watchdog();
        String text;
        if (!core.antibotActive()) {
            text = "Off. Targets see Burp's TLS fingerprint.";
        } else {
            try {
                JsonObject s = core.helper().status();
                long ch = s.get("challenges").getAsLong();
                text = "<html>On \u00b7 helper " + core.helper().host() + ":" + core.helper().port()
                        + " \u00b7 " + s.get("requests").getAsLong() + " requests (" + s.get("h2").getAsLong() + " HTTP/2, "
                        + s.get("h1").getAsLong() + " HTTP/1.1, " + s.get("ws").getAsLong() + " WebSocket) \u00b7 "
                        + s.get("errors").getAsLong() + " errors \u00b7 " + ch + " challenge page" + (ch == 1 ? "" : "s") + " served by Cloudflare"
                        + (s.get("upstream").getAsString().isEmpty() ? "" : " \u00b7 via " + s.get("upstream").getAsString()) + "</html>";
            } catch (Exception e) {
                text = "On, but the helper is not answering: " + e.getMessage();
            }
        }
        final String t = text;
        SwingUtilities.invokeLater(() -> {
            antibotStatus.setText(t);
            if (antibotToggle.isSelected() != (core.antibotActive() || cfg.antibot)) {
                settingToggle = true;
                antibotToggle.setSelected(core.antibotActive());
                settingToggle = false;
            }
        });
    }

    // ---- settings tab -------------------------------------------------------------

    private JPanel buildSettings() {
        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        BrowserChoice browser = new BrowserChoice(cfg.browserPath, "Automatic (prefers Google Chrome)");
        List<String> ls = new ArrayList<>();
        ls.add("Automatic");
        ls.addAll(core.bridge().listeners());
        JComboBox<String> listener = new JComboBox<>(ls.toArray(new String[0]));
        listener.setEditable(true);
        listener.setSelectedItem(cfg.listener.isBlank() ? "Automatic" : cfg.listener);
        JTextField startUrl = new JTextField(cfg.startUrl, 30);
        JTextField extra = new JTextField(cfg.extraArgs, 30);
        JTextField dataDir = new JTextField(cfg.dataPath().toString(), 30);
        JComboBox<String> noise = new JComboBox<>(new String[]{"Keep out of Burp (connect directly)", "Send through Burp", "Block"});
        noise.setSelectedIndex("burp".equals(cfg.noiseMode) ? 1 : "block".equals(cfg.noiseMode) ? 2 : 0);
        JTextArea noiseHosts = new JTextArea(String.join("\n", cfg.noiseHosts), 5, 34);
        JTextArea bypassHosts = new JTextArea(String.join("\n", cfg.bypassHosts), 3, 34);
        JCheckBox highlight = new JCheckBox("Highlight requests in Proxy history with the profile colour", cfg.highlight);
        JCheckBox notes = new JCheckBox("Also write the profile name into the Notes column", cfg.notes);
        JCheckBox pwnfox = new JCheckBox("Understand the X-PwnFox-Color header (Firefox with PwnFox): highlight and strip it", cfg.pwnfoxCompat);
        JCheckBox theme = new JCheckBox("Tint the browser window with the profile colour", cfg.themeWindow);
        JCheckBox spki = new JCheckBox("Make the browser trust Burp's CA automatically (no certificate install needed)", cfg.trustViaSpki);
        JCheckBox flagBar = new JCheckBox("Hide Chrome's \"unsupported command-line flag\" bar that the option above causes", cfg.hideFlagBar);

        int row = 0;
        row = formRow(form, row, "Browser", browser, "Used by profiles that do not choose their own.");
        row = formRow(form, row, "Burp proxy listener", listener, "Where browsers are sent. Automatic picks the first running listener.");
        row = formRow(form, row, "Start page", startUrl, "Leave empty to show the profile's own info page.");
        row = formRow(form, row, "Extra browser flags", extra, "Added to every launch, for example --lang=en-US.");
        row = formRow(form, row, "Browser data folder", dataDir, "One sub-folder per profile.");
        row = formRow(form, row, "Browser's own traffic", noise, "Update checks, Safe Browsing and similar requests to the hosts below.");
        row = formRow(form, row, "", new JScrollPane(noiseHosts), null);
        row = formRow(form, row, "Never through Burp", new JScrollPane(bypassHosts),
                "These connect straight to the internet. Burp delays the large binary POST of Cloudflare's challenge widget past its 5 second limit.");
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 1;
        g.gridwidth = 2;
        g.anchor = GridBagConstraints.WEST;
        g.insets = new Insets(1, 2, 1, 2);
        for (JCheckBox cb : new JCheckBox[]{highlight, notes, pwnfox, theme, spki, flagBar}) {
            g.gridy = row++;
            form.add(cb, g);
        }
        JButton save = new JButton("Save settings");
        save.addActionListener(e -> {
            cfg.browserPath = browser.value();
            String l = String.valueOf(listener.getSelectedItem()).trim();
            cfg.listener = l.equalsIgnoreCase("Automatic") ? "" : l;
            cfg.startUrl = startUrl.getText().trim();
            cfg.extraArgs = extra.getText().trim();
            String dd = dataDir.getText().trim();
            cfg.dataDir = dd.equals(Path.of(System.getProperty("user.home"), ".chameleon").toString()) ? "" : dd;
            cfg.noiseMode = noise.getSelectedIndex() == 1 ? "burp" : noise.getSelectedIndex() == 2 ? "block" : "direct";
            List<String> hosts = new ArrayList<>();
            Arrays.stream(noiseHosts.getText().split("\\R")).map(String::trim).filter(s -> !s.isEmpty()).forEach(hosts::add);
            cfg.noiseHosts = hosts;
            List<String> bypass = new ArrayList<>();
            Arrays.stream(bypassHosts.getText().split("\\R")).map(String::trim).filter(s -> !s.isEmpty()).forEach(bypass::add);
            cfg.bypassHosts = bypass;
            cfg.highlight = highlight.isSelected();
            cfg.notes = notes.isSelected();
            cfg.pwnfoxCompat = pwnfox.isSelected();
            cfg.themeWindow = theme.isSelected();
            cfg.trustViaSpki = spki.isSelected();
            cfg.hideFlagBar = flagBar.isSelected();
            core.save();
            core.log("Settings saved. Browser changes apply to the next launch.");
        });
        g.gridy = row++;
        g.insets = new Insets(8, 2, 2, 2);
        form.add(save, g);
        g.gridy = row;
        g.gridx = 0;
        g.gridwidth = 3;
        g.weightx = 1;
        g.weighty = 1;
        g.fill = GridBagConstraints.BOTH;
        form.add(new JPanel(), g);
        JPanel wrap = new JPanel(new BorderLayout());
        JScrollPane sp = new JScrollPane(form);
        sp.setBorder(null);
        wrap.add(sp, BorderLayout.CENTER);
        return wrap;
    }

    private static int formRow(JPanel form, int row, String label, Component field) {
        return formRow(form, row, label, field, null);
    }

    private static int formRow(JPanel form, int row, String label, Component field, String hint) {
        GridBagConstraints g = new GridBagConstraints();
        g.gridy = row;
        g.gridx = 0;
        g.anchor = GridBagConstraints.NORTHWEST;
        g.insets = new Insets(6, 2, 2, 12);
        form.add(new JLabel(label), g);
        g.gridx = 1;
        g.insets = new Insets(3, 2, 0, 8);
        g.anchor = GridBagConstraints.WEST;
        field.setMinimumSize(field.getPreferredSize()); // GridBag would otherwise collapse it when space is short
        form.add(field, g);
        if (hint == null) return row + 1;
        g.gridy = row + 1;
        g.insets = new Insets(0, 4, 6, 8);
        JLabel h = new JLabel(hint);
        h.setFont(h.getFont().deriveFont(h.getFont().getSize2D() - 1f));
        h.setEnabled(false);
        form.add(h, g);
        return row + 2;
    }

    /** A browser picker: detected browsers plus a path chosen by hand. */
    private final class BrowserChoice extends JPanel {
        private final JComboBox<String> combo = new JComboBox<>();
        private final Map<String, String> items = new LinkedHashMap<>();

        BrowserChoice(String current, String autoLabel) {
            super(new FlowLayout(FlowLayout.LEFT, 0, 0));
            items.put(autoLabel, "");
            for (Map.Entry<String, String> e : detected().entrySet()) items.put(e.getKey(), e.getValue());
            if (current != null && !current.isBlank() && !items.containsValue(current)) items.put(current, current);
            for (String k : items.keySet()) combo.addItem(k);
            for (Map.Entry<String, String> e : items.entrySet()) if (e.getValue().equals(current == null ? "" : current)) combo.setSelectedItem(e.getKey());
            JButton browse = new JButton("Browse\u2026");
            browse.addActionListener(e -> {
                JFileChooser fc = new JFileChooser();
                if (fc.showOpenDialog(MainPanel.this) == JFileChooser.APPROVE_OPTION) {
                    File f = fc.getSelectedFile();
                    items.put(f.getPath(), f.getPath());
                    combo.addItem(f.getPath());
                    combo.setSelectedItem(f.getPath());
                }
            });
            add(combo);
            add(Box.createHorizontalStrut(6));
            add(browse);
        }

        String value() {
            String v = items.get(String.valueOf(combo.getSelectedItem()));
            return v == null ? "" : v;
        }
    }

    // ---- log tab --------------------------------------------------------------------

    private JPanel buildLog() {
        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JPanel p = new JPanel(new BorderLayout());
        p.add(new JScrollPane(logArea), BorderLayout.CENTER);
        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> logArea.setText(""));
        JPanel south = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        south.add(clear);
        p.add(south, BorderLayout.SOUTH);
        return p;
    }

    private void appendLog(String line) {
        if (logArea.getLineCount() > 2000) {
            try {
                logArea.replaceRange("", 0, logArea.getLineEndOffset(500));
            } catch (Exception ignored) {
                logArea.setText("");
            }
        }
        logArea.append(line + "\n");
        logArea.setCaretPosition(logArea.getDocument().getLength());
    }

    private void refresh() {
        int rows = model.getRowCount();
        if (rows > 0) model.fireTableRowsUpdated(0, rows - 1);
    }

    /** A filled circle in the profile colour. */
    private static final class Dot implements Icon {
        private final Color color;
        private final int size;

        Dot(Color color, int size) {
            this.color = color;
            this.size = size;
        }

        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(color);
            g2.fillOval(x, y, size, size);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return size;
        }

        @Override
        public int getIconHeight() {
            return size;
        }
    }
}
