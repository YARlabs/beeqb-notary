# Notary Dart SDK

Dart client and RFC 8785 (JCS) canonicalization helpers for **Notary**.

```dart
import 'package:notary_sdk/notary_sdk.dart';

final client = NotaryClient('http://127.0.0.1:8080');
final wellKnown = await client.wellKnown();
```

Verify a receipt offline, with keys of the notary that you kept from a time you trust:

```dart
import 'package:notary_sdk/verify.dart';

final report = await verifyReceipt(
  receipt: receipt,
  commitment: commitment,
  publicKeys: (wellKnown['public_keys'] as List).cast(),
);
print(report.warnings); // what a receipt cannot prove
```

It throws `VerificationException` when anything is missing or wrong.
