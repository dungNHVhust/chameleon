package chameleon;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Just enough ClientHello parsing to decide whether a captured hello is worth keeping. */
public final class Tls {
    public static final class Hello {
        public boolean valid;
        public boolean hasPsk;
        public final List<String> alpn = new ArrayList<>();

        public boolean offersH2() {
            return alpn.contains("h2");
        }
    }

    private Tls() {
    }

    public static Hello inspect(byte[] rec) {
        Hello h = new Hello();
        try {
            int p = 0;
            if (rec.length > 5 && rec[0] == 0x16) p = 5;
            if (rec[p] != 0x01) return h;
            p += 4;               // handshake type + length
            p += 2 + 32;          // version + random
            p += 1 + (rec[p] & 0xff);                     // session id
            p += 2 + u16(rec, p);                         // cipher suites
            p += 1 + (rec[p] & 0xff);                     // compression methods
            if (p + 2 > rec.length) {
                h.valid = true;
                return h;
            }
            int end = p + 2 + u16(rec, p);
            p += 2;
            while (p + 4 <= end && end <= rec.length) {
                int id = u16(rec, p);
                int len = u16(rec, p + 2);
                p += 4;
                if (id == 41) h.hasPsk = true;
                if (id == 16) {
                    int q = p + 2;
                    int lend = q + u16(rec, p);
                    while (q < lend) {
                        int l = rec[q] & 0xff;
                        h.alpn.add(new String(rec, q + 1, l, StandardCharsets.US_ASCII));
                        q += 1 + l;
                    }
                }
                p += len;
            }
            h.valid = true;
        } catch (RuntimeException e) {
            h.valid = false;
        }
        return h;
    }

    private static int u16(byte[] b, int p) {
        return (b[p] & 0xff) << 8 | (b[p + 1] & 0xff);
    }
}
