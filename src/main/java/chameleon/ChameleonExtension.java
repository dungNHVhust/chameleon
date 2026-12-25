package chameleon;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import chameleon.ui.MainPanel;

import javax.swing.SwingUtilities;

public final class ChameleonExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Chameleon");
        Core core = new Core(api);
        api.proxy().registerRequestHandler(new Tagger(core));
        MainPanel[] panel = new MainPanel[1];
        Runnable build = () -> {
            panel[0] = new MainPanel(api, core);
            api.userInterface().registerSuiteTab("Chameleon", panel[0]);
        };
        try {
            if (SwingUtilities.isEventDispatchThread()) build.run();
            else SwingUtilities.invokeAndWait(build);
        } catch (Exception e) {
            api.logging().logToError("Chameleon: UI failed to start: " + e);
        }
        api.extension().registerUnloadingHandler(() -> {
            if (panel[0] != null) panel[0].dispose();
            core.shutdown();
        });
        core.start();
        api.logging().logToOutput("Chameleon " + Helper.VERSION + " loaded. Browser data: " + core.config().dataPath());
    }
}
