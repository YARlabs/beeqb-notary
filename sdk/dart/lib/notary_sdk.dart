import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:http/http.dart' as http;

/// RFC 8785: numbers as JavaScript writes them (`1`, not `1.0`), so that hashes agree with the
/// server and the other SDKs.
String _jcsNumber(num value) {
  if (!value.isFinite) throw ArgumentError('JSON has no $value');
  if (value == 0) return '0';
  final text = value.toString();
  return text.endsWith('.0') ? text.substring(0, text.length - 2) : text;
}

String jcsEncode(dynamic value) {
  if (value is num) return _jcsNumber(value);
  if (value == null || value is bool || value is String) {
    return jsonEncode(value);
  }
  if (value is List) {
    return '[${value.map(jcsEncode).join(',')}]';
  }
  if (value is Map) {
    final keys = value.keys.map((k) => k.toString()).toList()..sort();
    final parts = keys.map((k) => '${jsonEncode(k)}:${jcsEncode(value[k])}');
    return '{${parts.join(',')}}';
  }
  throw ArgumentError('Unsupported type for JCS encoding: ${value.runtimeType}');
}

String _b64UrlNoPad(List<int> bytes) {
  return base64UrlEncode(bytes).replaceAll('=', '');
}

List<int> _decodeB64UrlNoPad(String input) {
  var s = input;
  while (s.length % 4 != 0) {
    s += '=';
  }
  return base64Url.decode(s);
}

String sha256Prefixed(List<int> data) {
  return 'sha256:${crypto.sha256.convert(data)}';
}

String termsHash(dynamic terms, {List<int>? salt}) {
  final s = salt ?? List<int>.generate(16, (_) => Random.secure().nextInt(256));
  final canonical = utf8.encode(jcsEncode(terms));
  return sha256Prefixed([...s, ...canonical]);
}

String commitmentId(Map<String, dynamic> commitment) {
  return sha256Prefixed(utf8.encode(jcsEncode(commitment)));
}

String partiesHash(List<dynamic> parties) {
  return sha256Prefixed(utf8.encode(jcsEncode(parties)));
}

List<int> hashLeaf(List<int> data) => crypto.sha256.convert([0x00, ...data]).bytes;
List<int> hashNode(List<int> left, List<int> right) =>
    crypto.sha256.convert([0x01, ...left, ...right]).bytes;

bool verifyInclusionProof(
  int leafIndex,
  int treeSize,
  List<int> leafHash,
  List<List<int>> proof,
  List<int> root,
) {
  if (treeSize <= 0 || leafIndex < 0 || leafIndex >= treeSize) return false;
  if (treeSize == 1) {
    return proof.isEmpty && _bytesEqual(leafHash, root);
  }
  var fn = leafIndex;
  var sn = treeSize - 1;
  var r = leafHash;
  for (final p in proof) {
    if (sn == 0) return false;
    if ((fn & 1) == 1 || fn == sn) {
      r = hashNode(p, r);
      if ((fn & 1) == 0) {
        while (fn != 0 && (fn & 1) == 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      r = hashNode(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn == 0 && _bytesEqual(r, root);
}

bool _bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

class NotaryKeyPair {
  final SimpleKeyPair keyPair;
  final String keyId;

  NotaryKeyPair._(this.keyPair, this.keyId);

  static Future<NotaryKeyPair> generate() async {
    final algo = Ed25519();
    final kp = await algo.newKeyPair();
    final pub = await kp.extractPublicKey();
    final keyId = 'ed25519:${_b64UrlNoPad(pub.bytes)}';
    return NotaryKeyPair._(kp, keyId);
  }

  Future<String> signBytes(List<int> msg) async {
    final algo = Ed25519();
    final sig = await algo.sign(msg, keyPair: keyPair);
    return 'ed25519sig:${_b64UrlNoPad(sig.bytes)}';
  }

  static Future<bool> verifyBytes(String keyId, List<int> msg, String sigStr) async {
    final pubBytes = _decodeB64UrlNoPad(keyId.replaceFirst('ed25519:', ''));
    final sigBytes = _decodeB64UrlNoPad(sigStr.replaceFirst('ed25519sig:', ''));
    final algo = Ed25519();
    return algo.verify(
      msg,
      signature: Signature(sigBytes, publicKey: SimplePublicKey(pubBytes, type: KeyPairType.ed25519)),
    );
  }

  Future<String> signCommitment(String cid, String tHash, String pHash) =>
      signBytes(utf8.encode('NOTARY-v1/commit\x00$cid$tHash$pHash'));

  Future<String> signEvent(String cid, String eventType, {String payloadHash = ''}) =>
      signBytes(utf8.encode('NOTARY-v1/event\x00$cid\x00$eventType\x00$payloadHash'));

  Future<String> signMandate(String mandateId) =>
      signBytes(utf8.encode('NOTARY-v1/mandate\x00$mandateId'));

  Future<String> signKeyRotation(String oldKeyId, String newKeyId) =>
      signBytes(utf8.encode('NOTARY-v1/key-rotate\x00$oldKeyId\x00$newKeyId'));

  /// Signed with the new key: whoever rotates must hold both.
  Future<String> signKeyRotationAcceptance(String oldKeyId, String newKeyId) =>
      signBytes(utf8.encode('NOTARY-v1/key-rotate-accept\x00$oldKeyId\x00$newKeyId'));

  /// Signed with the agent's key: a mandate has no effect before that.
  Future<String> signMandateAcceptance(String mandateId) =>
      signBytes(utf8.encode('NOTARY-v1/mandate-accept\x00$mandateId'));

  Future<String> signKeyRevocation() =>
      signBytes(utf8.encode('NOTARY-v1/key-revoke\x00$keyId'));

  Future<String> signMandateRevocation(String mandateId) =>
      signBytes(utf8.encode('NOTARY-v1/mandate-revoke\x00$mandateId'));
}

class NotaryResponse {
  final int status;
  final dynamic data;
  NotaryResponse(this.status, this.data);
}

class NotaryClient {
  final String baseUrl;
  final http.Client _http;
  final Random _rng = Random.secure();

  /// For the headers and for the body of an answer, each.
  final Duration timeout;

  NotaryClient(String url, {http.Client? client, this.timeout = const Duration(seconds: 60)})
      : baseUrl = url.endsWith('/') ? url.substring(0, url.length - 1) : url,
        _http = client ?? http.Client();

  Uri endpoint(String path) => Uri.parse('$baseUrl$path');

  String _nonce() {
    final bytes = Uint8List.fromList(List<int>.generate(16, (_) => _rng.nextInt(256)));
    return _b64UrlNoPad(bytes);
  }

  Future<NotaryResponse> _public(String method, String path, {Object? body, Map<String, String>? headers}) async {
    final uri = endpoint(path);
    final req = http.Request(method, uri);
    if (headers != null) req.headers.addAll(headers);
    if (body != null) {
      req.headers['content-type'] = 'application/json';
      req.body = jsonEncode(body);
    }
    final streamed = await _http.send(req).timeout(timeout);
    final resp = await http.Response.fromStream(streamed).timeout(timeout);
    dynamic decoded = resp.body;
    try {
      decoded = jsonDecode(resp.body);
    } catch (_) {}
    return NotaryResponse(resp.statusCode, decoded);
  }

  Future<NotaryResponse> _signed(
    NotaryKeyPair kp,
    String method,
    String path, {
    Object? body,
    Map<String, String>? extraHeaders,
  }) async {
    final bodyStr = body != null ? jsonEncode(body) : '';
    final bodyBytes = utf8.encode(bodyStr);
    final bodyHash = crypto.sha256.convert(bodyBytes).toString();
    final ts = (DateTime.now().millisecondsSinceEpoch ~/ 1000).toString();
    final nonce = _nonce();
    final sig = await kp.signBytes(
      utf8.encode('NOTARY-v1/http\x00$method\x00$path\x00$ts\x00$nonce\x00$bodyHash'),
    );
    final req = http.Request(method, endpoint(path));
    req.headers.addAll({
      'content-type': 'application/json',
      'x-notary-key': kp.keyId,
      'x-notary-signature': sig,
      'x-notary-timestamp': ts,
      'x-notary-nonce': nonce,
      ...?extraHeaders,
    });
    if (body != null) req.body = bodyStr;
    final streamed = await _http.send(req).timeout(timeout);
    final resp = await http.Response.fromStream(streamed).timeout(timeout);
    dynamic decoded = resp.body;
    try {
      decoded = jsonDecode(resp.body);
    } catch (_) {}
    return NotaryResponse(resp.statusCode, decoded);
  }

  Future<NotaryResponse> healthz() => _public('GET', '/healthz');
  Future<NotaryResponse> readyz() => _public('GET', '/readyz');
  Future<NotaryResponse> wellKnown() => _public('GET', '/.well-known/notary');

  // Keys & Identity
  Future<NotaryResponse> registerKey(NotaryKeyPair kp, {String? encPubkey, String identityLevel = 'L0'}) =>
      _signed(kp, 'POST', '/v1/keys', body: {
        'key_id': kp.keyId,
        'pubkey': kp.keyId,
        'enc_pubkey': encPubkey,
        'identity_level': identityLevel,
      });

  Future<NotaryResponse> rotateKey(NotaryKeyPair oldKp, NotaryKeyPair newKp, {String? newEncPubkey}) async =>
      _signed(oldKp, 'POST', '/v1/keys/${Uri.encodeComponent(oldKp.keyId)}/rotate', body: {
        'new_key_id': newKp.keyId,
        'new_pubkey': newKp.keyId,
        'new_enc_pubkey': newEncPubkey,
        'signature': await oldKp.signKeyRotation(oldKp.keyId, newKp.keyId),
        'new_key_signature': await newKp.signKeyRotationAcceptance(oldKp.keyId, newKp.keyId),
      });

  Future<NotaryResponse> revokeKey(NotaryKeyPair kp) async =>
      _signed(kp, 'POST', '/v1/keys/${Uri.encodeComponent(kp.keyId)}/revoke', body: {
        'signature': await kp.signKeyRevocation(),
      });

  Future<NotaryResponse> attestKey(NotaryKeyPair providerKp, String keyId, Map<String, dynamic> body) =>
      _signed(providerKp, 'POST', '/v1/keys/${Uri.encodeComponent(keyId)}/attest', body: body);

  // Mandates & Approvals
  Future<NotaryResponse> createMandate(NotaryKeyPair principalKp, Map<String, dynamic> mandate) =>
      _signed(principalKp, 'POST', '/v1/mandates', body: mandate);

  Future<NotaryResponse> listMandates(NotaryKeyPair kp) => _signed(kp, 'GET', '/v1/mandates');

  /// Agree, as the agent, to act under a mandate.
  Future<NotaryResponse> acceptMandate(NotaryKeyPair agentKp, String mandateId) async =>
      _signed(agentKp, 'POST', '/v1/mandates/${Uri.encodeComponent(mandateId)}/accept', body: {
        'signature': await agentKp.signMandateAcceptance(mandateId),
      });

  Future<NotaryResponse> revokeMandate(NotaryKeyPair principalKp, String mandateId) async =>
      _signed(principalKp, 'POST', '/v1/mandates/${Uri.encodeComponent(mandateId)}/revoke', body: {
        'signature': await principalKp.signMandateRevocation(mandateId),
      });

  Future<NotaryResponse> listPendingApprovals(NotaryKeyPair kp) =>
      _signed(kp, 'GET', '/v1/approvals/pending');

  // Commitments, Receipts, Webhooks, Disclosure
  Future<NotaryResponse> createCommitment(NotaryKeyPair kp, Map<String, dynamic> body, {String? idempotencyKey}) =>
      _signed(
        kp,
        'POST',
        '/v1/commitments',
        body: body,
        extraHeaders: idempotencyKey != null ? {'idempotency-key': idempotencyKey} : null,
      );

  /// Commitments of this key, newest first; `next` in the answer is [before] of the following page.
  Future<NotaryResponse> listCommitments(NotaryKeyPair kp, {String? status, int? before, int? limit}) {
    final query = Uri(queryParameters: {
      if (status != null) 'status': status,
      if (before != null) 'before': '$before',
      if (limit != null) 'limit': '$limit',
    }).query;
    return _signed(kp, 'GET', '/v1/commitments${query.isEmpty ? '' : '?$query'}');
  }

  Future<NotaryResponse> getCommitment(NotaryKeyPair kp, String cid) =>
      _signed(kp, 'GET', '/v1/commitments/${Uri.encodeComponent(cid)}');

  Future<NotaryResponse> getCommitmentChain(NotaryKeyPair kp, String cid) =>
      _signed(kp, 'GET', '/v1/commitments/${Uri.encodeComponent(cid)}/chain');

  Future<NotaryResponse> addSignature(NotaryKeyPair kp, String cid, Map<String, dynamic> body) =>
      _signed(kp, 'POST', '/v1/commitments/${Uri.encodeComponent(cid)}/signatures', body: body);

  Future<NotaryResponse> recordEvent(NotaryKeyPair kp, String cid, Map<String, dynamic> body) =>
      _signed(kp, 'POST', '/v1/commitments/${Uri.encodeComponent(cid)}/events', body: body);

  Future<NotaryResponse> getReceipt(NotaryKeyPair kp, String cid) =>
      _signed(kp, 'GET', '/v1/commitments/${Uri.encodeComponent(cid)}/receipt');

  Future<NotaryResponse> verifyDisclosure(String cid, Map<String, dynamic> proof) =>
      _public('POST', '/v1/commitments/${Uri.encodeComponent(cid)}/verify-disclosure', body: proof);

  Future<NotaryResponse> listWebhooks(NotaryKeyPair kp, String cid) =>
      _signed(kp, 'GET', '/v1/commitments/${Uri.encodeComponent(cid)}/webhooks');

  Future<NotaryResponse> registerWebhook(NotaryKeyPair kp, String cid, String url) =>
      _signed(kp, 'POST', '/v1/commitments/${Uri.encodeComponent(cid)}/webhooks', body: {'url': url});

  // Evidence
  Future<NotaryResponse> putEvidence(NotaryKeyPair kp, String evidenceRoot, Map<String, dynamic> body) =>
      _signed(kp, 'PUT', '/v1/evidence/${Uri.encodeComponent(evidenceRoot)}', body: body);

  Future<NotaryResponse> getEvidence(NotaryKeyPair kp, String evidenceRoot) =>
      _signed(kp, 'GET', '/v1/evidence/${Uri.encodeComponent(evidenceRoot)}');

  // Merkle Log & Federation
  Future<NotaryResponse> getCheckpoint() => _public('GET', '/v1/log/checkpoint');

  Future<NotaryResponse> getCheckpointC2sp() => _public('GET', '/v1/log/checkpoint.txt');

  Future<NotaryResponse> getInclusionProof(int leaf, {int? treeSize}) =>
      _public('GET', '/v1/log/proof/inclusion?leaf=$leaf${treeSize != null ? '&tree_size=$treeSize' : ''}');

  Future<NotaryResponse> getConsistencyProof(int from, int to) =>
      _public('GET', '/v1/log/proof/consistency?from=$from&to=$to');

  /// One page; `next` in the answer is where the following page starts.
  Future<NotaryResponse> getLogEntries({int from = 0, int? to}) =>
      _public('GET', '/v1/log/entries?from=$from${to != null ? '&to=$to' : ''}');

  Future<NotaryResponse> postWitnessCosignature(Map<String, dynamic> body) =>
      _public('POST', '/v1/log/witness', body: body);

  Future<NotaryResponse> listWitnesses() => _public('GET', '/v1/log/witnesses');

  Future<NotaryResponse> registerWitness(
    String witnessId,
    String pubkey, {
    String? endpointUrl,
    String? adminToken,
  }) =>
      _public(
        'POST',
        '/v1/log/witnesses',
        body: {
          'witness_id': witnessId,
          'pubkey': pubkey,
          'endpoint_url': endpointUrl,
        },
        headers: adminToken != null ? {'x-notary-admin-token': adminToken} : null,
      );

  Future<NotaryResponse> revokeWitness(String witnessId, {String? adminToken}) =>
      _public(
        'DELETE',
        '/v1/log/witnesses/${Uri.encodeComponent(witnessId)}',
        headers: adminToken != null ? {'x-notary-admin-token': adminToken} : null,
      );

  Future<NotaryResponse> listFederationPeers() => _public('GET', '/v1/federation/peers');

  Future<NotaryResponse> registerFederationPeer(
    Map<String, dynamic> wellKnown, {
    String? endpointUrl,
    String? adminToken,
  }) =>
      _public(
        'POST',
        '/v1/federation/peers',
        body: {'well_known': wellKnown, 'endpoint_url': endpointUrl},
        headers: adminToken != null ? {'x-notary-admin-token': adminToken} : null,
      );

  Future<NotaryResponse> federationCosign(Map<String, dynamic> checkpoint, {List<String>? consistencyProof}) =>
      _public('POST', '/v1/federation/cosign', body: {
        'checkpoint': checkpoint,
        'consistency_proof': consistencyProof,
      });

  Future<NotaryResponse> federationVerifyReceipt(Map<String, dynamic> body) =>
      _public('POST', '/v1/federation/verify-receipt', body: body);
}
