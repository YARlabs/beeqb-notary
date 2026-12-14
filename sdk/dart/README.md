# Notary Dart SDK

Dart client and RFC 8785 (JCS) canonicalization helpers for **Notary**.

```dart
import 'package:notary_sdk/notary_sdk.dart';

final client = NotaryClient('http://127.0.0.1:8080');
final wellKnown = await client.getWellKnown();
```
