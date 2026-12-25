package chameleon;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.concurrent.atomic.AtomicLong;

/** One isolated browser: its own data directory, colour and local proxy port. */
public final class Profile {
    public int id;
    public String name;
    public Palette color = Palette.BLUE;
    /** Browser executable; empty means the default from settings. */
    public String browser = "";
    public String extraArgs = "";
    public String startUrl = "";
    /** Fingerprint seed, used only by browsers that accept --fingerprint. */
    public int seed;

    // Runtime state, not persisted.
    public transient Forwarder forwarder;
    public transient Process process;
    public transient boolean external;
    public transient final AtomicLong requests = new AtomicLong();
    public transient volatile String userAgent;
    public transient volatile byte[] helloH2;
    public transient volatile byte[] helloH1;
    public transient volatile String ja4;
    public transient volatile String pushed = "";
    public transient volatile String lastError;

    public Profile() {
    }

    public Profile(int id, String name, Palette color) {
        this.id = id;
        this.name = name;
        this.color = color;
    }

    /** Every profile reaches Burp from its own loopback address, which is how its traffic is recognised. */
    public InetAddress sourceAddress() {
        try {
            return InetAddress.getByAddress(new byte[]{127, 77, (byte) (id >> 8), (byte) (id & 0xff)});
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    public boolean running() {
        return (process != null && process.isAlive()) || (external && forwarder != null);
    }

    public String dirName() {
        return "p" + id;
    }
}
