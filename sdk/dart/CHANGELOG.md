## 0.3.1

- No changes; released together with the server.

## 0.3.0

- `verifyReceipt` (`package:notary_sdk/verify.dart`) checks a receipt offline, by the same test
  vectors as the other implementations.
- `listCommitments`: the commitments of a key, newest first.
- `acceptMandate`: a mandate takes effect once the agent accepts it.
- `rotateKey` also sends the signature of the new key, which the server now requires.
- `jcsEncode` writes numbers as RFC 8785 asks (`1`, not `1.0`) and refuses NaN and infinity.
- Requests time out (`timeout`, 60 seconds by default).

## 0.2.0

- Release version 0.2.0

## 0.0.1

- Release version 0.0.1

## 0.1.0

- Release version 0.1.0
