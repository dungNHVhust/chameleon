package chameleon;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;

/** Colours each proxied request by the profile it came from. */
final class Tagger implements ProxyRequestHandler {
    static final String PWNFOX_HEADER = "X-PwnFox-Color";
    private final Core core;

    Tagger(Core core) {
        this.core = core;
    }

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest req) {
        try {
            Config cfg = core.config();
            HttpRequest out = req;
            Annotations ann = req.annotations();
            if (cfg.pwnfoxCompat && req.hasHeader(PWNFOX_HEADER)) {
                Palette c = Palette.fromName(req.headerValue(PWNFOX_HEADER));
                out = req.withRemovedHeader(PWNFOX_HEADER);
                if (c != null && cfg.highlight) ann = ann.withHighlightColor(c.burp);
            }
            Profile p = core.profileByAddress(req.sourceIpAddress());
            if (p != null) {
                if (p.requests.incrementAndGet() == 1) {
                    core.log(p.name + ": first request arrived from " + req.sourceIpAddress().getHostAddress()
                            + (cfg.highlight ? ", highlighted " + p.color.label.toLowerCase() : ""));
                }
                if (cfg.highlight) ann = ann.withHighlightColor(p.color.burp);
                if (cfg.notes && !ann.hasNotes()) ann = ann.withNotes(p.name);
                String ua = req.headerValue("User-Agent");
                if (ua != null && !ua.isEmpty()) {
                    p.userAgent = ua;
                    core.syncFingerprint(p);
                }
            }
            return ProxyRequestReceivedAction.continueWith(out, ann);
        } catch (RuntimeException e) {
            core.log("Tagger: " + e);
            return ProxyRequestReceivedAction.continueWith(req);
        }
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest req) {
        return ProxyRequestToBeSentAction.continueWith(req);
    }
}
