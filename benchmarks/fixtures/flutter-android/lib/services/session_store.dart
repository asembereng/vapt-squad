// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import 'package:shared_preferences/shared_preferences.dart';

class SessionStore {
  Future<void> save(String accessToken, String refreshToken) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('access_token', accessToken);
    await prefs.setString('refresh_token', refreshToken);
  }
}
