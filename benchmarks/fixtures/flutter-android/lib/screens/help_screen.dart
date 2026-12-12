// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import 'package:webview_flutter/webview_flutter.dart';

WebViewController helpController(String urlFromDeepLink, void Function(String) onToken) {
  return WebViewController()
    ..setJavaScriptMode(JavaScriptMode.unrestricted)
    ..addJavaScriptChannel('NativeBridge', onMessageReceived: (m) => onToken(m.message))
    ..loadRequest(Uri.parse(urlFromDeepLink));
}
