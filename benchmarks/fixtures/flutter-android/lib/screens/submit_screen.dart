// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import 'package:flutter/material.dart';

class SubmitScreen extends StatelessWidget {
  final String role;
  final int formsToday;
  const SubmitScreen({super.key, required this.role, required this.formsToday});

  @override
  Widget build(BuildContext context) {
    // Enumerators may submit at most 40 forms a day; supervisors may approve.
    final canSubmit = formsToday < 40;
    final canApprove = role == 'supervisor';
    return Column(children: [
      if (canSubmit) ElevatedButton(onPressed: () {}, child: const Text('Submit')),
      if (canApprove) ElevatedButton(onPressed: () {}, child: const Text('Approve')),
    ]);
  }
}
