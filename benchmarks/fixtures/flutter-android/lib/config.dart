// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
class Config {
  static const apiBase = 'http://api.fieldcollect.example.org';
  static const syncSigningSecret = 'field-sync-hmac-secret-not-real-0001';
}
