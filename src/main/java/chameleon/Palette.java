package chameleon;

import burp.api.montoya.core.HighlightColor;

import java.awt.Color;
import java.util.Locale;

/** The colours a profile can carry; one per Burp highlight colour. */
public enum Palette {
    BLUE("Blue", HighlightColor.BLUE, 0x2F7BF5),
    CYAN("Cyan", HighlightColor.CYAN, 0x12B5CB),
    GREEN("Green", HighlightColor.GREEN, 0x34A853),
    YELLOW("Yellow", HighlightColor.YELLOW, 0xF2B600),
    ORANGE("Orange", HighlightColor.ORANGE, 0xF57C00),
    RED("Red", HighlightColor.RED, 0xE53935),
    PINK("Pink", HighlightColor.PINK, 0xEC5FA4),
    MAGENTA("Magenta", HighlightColor.MAGENTA, 0xA142F4),
    GRAY("Gray", HighlightColor.GRAY, 0x80868B);

    public final String label;
    public final HighlightColor burp;
    public final int rgb;

    Palette(String label, HighlightColor burp, int rgb) {
        this.label = label;
        this.burp = burp;
        this.rgb = rgb;
    }

    public Color awt() {
        return new Color(rgb);
    }

    public String hex() {
        return String.format("#%06X", rgb);
    }

    /** Parses PwnFox header values, which also use "turquoise" and "purple". */
    public static Palette fromName(String s) {
        if (s == null) return null;
        String v = s.trim().toLowerCase(Locale.ROOT);
        switch (v) {
            case "turquoise": return CYAN;
            case "purple": return MAGENTA;
            case "grey": return GRAY;
            default:
        }
        for (Palette p : values()) if (p.name().toLowerCase(Locale.ROOT).equals(v)) return p;
        return null;
    }

    @Override
    public String toString() {
        return label;
    }
}
