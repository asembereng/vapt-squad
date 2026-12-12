// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import 'dart:io';

HttpClient buildClient() {
  final client = HttpClient();
  client.badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  return client;
}
