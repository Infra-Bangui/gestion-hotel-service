package cf.sigch.hotel;

import android.graphics.Bitmap;
import android.os.Bundle;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;

import com.getcapacitor.Bridge;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.BridgeWebViewClient;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        final Bridge b = getBridge();
        // Si le serveur est injoignable, on revient à l'écran de saisie de l'adresse.
        b.setWebViewClient(new BridgeWebViewClient(b) {
            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame() && !request.getUrl().getHost().equals("localhost")) {
                    view.loadUrl("http://localhost/index.html?reset=1");
                    return;
                }
                super.onReceivedError(view, request, error);
            }
        });
    }
}
