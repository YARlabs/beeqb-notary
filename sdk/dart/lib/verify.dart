/// Offline verification of receipts, by the same rules as `notary-core/src/verify.rs`.
///
/// `testdata/receipts.json` holds what every SDK must accept and refuse.
library;

import 'dart:convert';

import 'notary_sdk.dart';

typedef Json = Map<String, dynamic>;

/// The receipt does not prove what it says.
class VerificationException implements Exception {
  final String message;
  VerificationException(this.message);
  @override
  String toString() => 'VerificationException: $message';
}

void _require(bool condition, String message) {
  if (!condition) throw VerificationException(message);
}

// --- Timestamps ---

/// A point in time. `DateTime` stops at microseconds (milliseconds on the web), the notary does not.
class _Instant implements Comparable<_Instant> {
  final int seconds;
  final int nanos;
  _Instant(this.seconds, this.nanos);

  static final _format =
      RegExp(r'^(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:[Zz]|([+-])(\d\d):(\d\d))$');

  factory _Instant.parse(dynamic text) {
    final m = text is String ? _format.firstMatch(text) : null;
    if (m == null) throw VerificationException('invalid timestamp: $text');
    int number(int group) => int.parse(m[group] ?? '0');
    final (year, month, day) = (number(1), number(2), number(3));
    final date = DateTime.utc(year, month, day);
    _require(
      date.month == month &&
          date.day == day &&
          number(4) < 24 &&
          number(5) < 60 &&
          number(6) < 60 &&
          number(9) < 24 &&
          number(10) < 60,
      'invalid timestamp: $text',
    );
    final offset = (number(9) * 3600 + number(10) * 60) * (m[8] == '-' ? -1 : 1);
    return _Instant(
      date.millisecondsSinceEpoch ~/ 1000 + number(4) * 3600 + number(5) * 60 + number(6) - offset,
      int.parse((m[7] ?? '').padRight(9, '0').substring(0, 9)),
    );
  }

  _Instant get truncatedToMicros => _Instant(seconds, nanos - nanos % 1000);

  @override
  int compareTo(_Instant other) =>
      seconds != other.seconds ? seconds.compareTo(other.seconds) : nanos.compareTo(other.nanos);

  @override
  String toString() {
    final date = DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true).toIso8601String();
    var fraction = nanos.toString().padLeft(9, '0');
    while (fraction.endsWith('000')) {
      fraction = fraction.substring(0, fraction.length - 3);
    }
    return '${date.substring(0, 19)}${fraction.isEmpty ? '' : '.$fraction'}Z';
  }
}

/// The one way the notary writes a point in time; signatures and hashes cover that text.
String canonicalTimestamp(String text) => _Instant.parse(text).toString();

// --- Hashes and signatures ---

List<int> _fromHex(String text) =>
    [for (var i = 0; i < text.length; i += 2) int.parse(text.substring(i, i + 2), radix: 16)];

final _hash = RegExp(r'^sha256:[0-9a-fA-F]{64}$');

List<int> _hashBytes(dynamic text) {
  _require(text is String && _hash.hasMatch(text), 'expected a sha256: hash, got $text');
  return _fromHex((text as String).substring('sha256:'.length));
}

String _leafHash(dynamic value) {
  final bytes = hashLeaf(utf8.encode(jcsEncode(value)));
  return 'sha256:${bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';
}

// The last character carries unused bits, which must be zero.
final _keyId = RegExp(r'^ed25519:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$');
final _signature = RegExp(r'^ed25519sig:[A-Za-z0-9_-]{85}[AQgw]$');

/// Whether the owner of [keyId] signed [message].
Future<bool> verifySignature(dynamic keyId, String message, dynamic signature) async {
  if (keyId is! String || !_keyId.hasMatch(keyId)) return false;
  if (signature is! String || !_signature.hasMatch(signature)) return false;
  return NotaryKeyPair.verifyBytes(keyId, utf8.encode(message), signature);
}

void _checkInclusion(String leafHash, dynamic index, dynamic size, List<dynamic> proof, String root) {
  _require(index is int && size is int && index >= 0 && index < size, 'invalid leaf_index or tree_size');
  _require(
    verifyInclusionProof(index as int, size as int, _hashBytes(leafHash), proof.map(_hashBytes).toList(), _hashBytes(root)),
    'the inclusion proof does not lead to the root',
  );
}

// --- Commitments and mandates ---

/// Same field rules as the server, so commitment_id matches whatever shape the JSON came in.
Json normalizeCommitment(Json c) {
  for (final p in (c['parties'] as List?) ?? const []) {
    _require(p['must_sign'] == null || p['must_sign'] is bool, 'must_sign must be true or false');
  }
  final out = <String, dynamic>{
    'version': c['version'] ?? 1,
    'kind': c['kind'],
    'terms_hash': c['terms_hash'],
    'storage_mode': c['storage_mode'] ?? 'sealed',
    'parties': [
      for (final p in (c['parties'] as List?) ?? const [])
        {'key_id': p['key_id'], 'role': p['role'], 'must_sign': p['must_sign'] == true},
    ],
    'prev': c['prev'],
  };
  for (final k in ['evidence_root', 'quorum', 'valid_until', 'meta']) {
    if (c[k] != null) out[k] = c[k];
  }
  if (out['valid_until'] != null) out['valid_until'] = canonicalTimestamp(out['valid_until'] as String);
  return out;
}

/// `a > b` for decimal strings, without rounding.
bool _decimalAbove(dynamic a, dynamic b) {
  final parts = [a, b].map((v) {
    final m = v is String ? RegExp(r'^([0-9]+)(?:\.([0-9]+))?$').firstMatch(v) : null;
    if (m == null) throw VerificationException('not a decimal number written as a string: $v');
    return (m[1]!, m[2] ?? '');
  }).toList();
  final scale = parts.map((p) => p.$2.length).reduce((x, y) => x > y ? x : y);
  final values = parts.map((p) => BigInt.parse(p.$1 + p.$2.padRight(scale, '0'))).toList();
  return values[0] > values[1];
}

/// Parties whose signature is still needed before the commitment is in force.
List<String> _missingSignatures(Json commitment, List<String> signed) {
  final parties = commitment['parties'] as List;
  final open = parties.where((p) => !signed.contains(p['key_id'])).toList();
  final quorum = commitment['quorum'] as int?;
  final int needed;
  if (commitment['kind'] == 'multilateral' && quorum != null) {
    needed = quorum < 1 ? 1 : quorum;
  } else if (!parties.any((p) => p['must_sign'] == true)) {
    needed = 1;
  } else {
    return [
      for (final p in open)
        if (p['must_sign'] == true) p['key_id'] as String,
    ];
  }
  return parties.length - open.length >= needed ? [] : [for (final p in open) p['key_id'] as String];
}

/// The mandate is what its principal signed, and what its agent accepted if it says so.
Future<bool> _mandateIsGenuine(Json m) async {
  final id = m['mandate_id'];
  final payload = Json.of(m)..removeWhere((k, _) => const {'mandate_id', 'signature', 'agent_signature'}.contains(k));
  if (sha256Prefixed(utf8.encode(jcsEncode(payload))) != id) return false;
  if (!await verifySignature(m['principal'], 'NOTARY-v1/mandate\x00$id', m['signature'])) return false;
  final accepted = m['agent_signature'];
  return accepted == null || await verifySignature(m['agent'], 'NOTARY-v1/mandate-accept\x00$id', accepted);
}

String? _mandateScopeProblem(Json m, Json commitment, dynamic signedAt) {
  final at = _Instant.parse(signedAt);
  if (at.compareTo(_Instant.parse(m['valid_from'])) < 0 || at.compareTo(_Instant.parse(m['valid_until'])) > 0) {
    return 'it was not valid at $signedAt';
  }
  if (!(m['scope']['kinds'] as List).contains(commitment['kind'])) {
    return 'it does not cover the kind "${commitment['kind']}"';
  }
  final schema = commitment['meta']?['schema'];
  final schemas = m['scope']['schemas'] as List?;
  if (schemas != null && !schemas.contains(schema)) return 'it does not cover the schema "$schema"';
  final allowed = m['limits']?['counterparties'];
  if (allowed is List) {
    for (final p in commitment['parties'] as List) {
      final key = p['key_id'];
      if (key != m['agent'] && key != m['principal'] && !allowed.contains(key)) {
        return 'it does not allow the counterparty $key';
      }
    }
  }
  return null;
}

/// Who stands behind one signature record: returns the key that must have signed.
Future<String> _checkAuthority(Json record, Json commitment, List<Json> mandates, List<String> warnings) async {
  final agent = record['party_key_id'] as String;
  final principal = record['principal'] as String?;
  final mandateId = record['mandate_id'] as String?;
  _require(
    (commitment['parties'] as List).any((p) => p['key_id'] == agent),
    'signature from a key that is not a party: $agent',
  );
  if (record['signed_by'] == 'human') {
    if (principal == null) return agent;
    final linked = mandates.where((m) =>
        m['principal'] == principal &&
        m['agent'] == agent &&
        m['agent_signature'] != null &&
        (mandateId == null || mandateId == m['mandate_id']) &&
        _mandateScopeProblem(m, commitment, record['signed_at']) == null);
    _require(
      linked.isNotEmpty,
      '$principal signed for the agent $agent: add the mandate that links them, accepted by the agent',
    );
    for (final m in linked) {
      if (await _mandateIsGenuine(m)) return principal;
    }
    throw VerificationException('the mandate behind the signature of $agent is not genuine');
  }
  _require(record['signed_by'] == 'agent' && mandateId != null, 'agent signature without mandate_id');
  final m = mandates.where((m) => m['mandate_id'] == mandateId).firstOrNull;
  if (m == null) {
    throw VerificationException('the agent $agent signed under mandate $mandateId: add that mandate to check it');
  }
  _require(m['agent'] == agent, 'the mandate belongs to a different agent');
  _require(principal == null || principal == m['principal'], 'signature principal differs from mandate principal');
  final problem = _mandateScopeProblem(m, commitment, record['signed_at']);
  _require(problem == null, 'mandate $mandateId: $problem');
  if (m['agent_signature'] == null) warnings.add('mandate $mandateId carries no acceptance by its agent');
  final max = m['limits']?['max_amount'];
  final above = m['confirm']?['above'];
  final amount = commitment['meta']?['amount'];
  if ((max != null || above != null) && amount == null) {
    warnings.add('the commitment carries no meta.amount: the money limits of mandate $mandateId cannot be checked');
  } else {
    bool exceeds(dynamic limit) =>
        amount['currency'] != limit['currency'] || _decimalAbove(amount['value'], limit['value']);
    _require(max == null || !exceeds(max), 'the amount exceeds mandate $mandateId');
    _require(
      above == null || !exceeds(above),
      'the amount is above confirm.above of mandate $mandateId and the principal did not sign',
    );
  }
  _require(await _mandateIsGenuine(m), 'the mandate behind the signature of $agent is not genuine');
  return agent;
}

// --- Receipts ---

/// What [verifyReceipt] established.
class VerificationReport {
  final String commitmentId;
  final String event;
  final String notaryId;
  final String notaryKeyId;
  final int treeSize;
  final int leafIndex;
  final List<String> verifiedParties;
  final List<String> missingSignatures;
  final List<String> verifiedWitnesses;
  final bool disclosureVerified;
  final bool termsVerified;

  /// What a receipt cannot prove. Read them before relying on it.
  final List<String> warnings;

  bool get fullySigned => missingSignatures.isEmpty;

  VerificationReport._({
    required this.commitmentId,
    required this.event,
    required this.notaryId,
    required this.notaryKeyId,
    required this.treeSize,
    required this.leafIndex,
    required this.verifiedParties,
    required this.missingSignatures,
    required this.verifiedWitnesses,
    required this.disclosureVerified,
    required this.termsVerified,
    required this.warnings,
  });
}

/// The logged entry must be about this commitment and say what the receipt claims. Otherwise any
/// valid entry of the log could pass as proof of an unrelated commitment.
Future<void> _checkLeaf(Json receipt, Json commitment, String cid) async {
  final e = receipt['leaf_payload'] as Json;
  final events = {
    'commitment_created': 'created',
    'signature_added': 'signed',
    'commitment_activated': 'activated',
    'commitment_amended': 'amended',
    'event_recorded': e['event_type'],
  };
  final kind = e['entry_type'];
  _require(events.containsKey(kind), 'the log entry is not about a commitment');
  _require(e['commitment_id'] == cid, 'the log entry is about a different commitment');
  _require(
    receipt['event'] == events[kind],
    'the receipt says "${receipt['event']}" but the log entry says "${events[kind]}"',
  );
  if (kind == 'commitment_created') {
    _require(
      jcsEncode(normalizeCommitment(e['commitment'] as Json)) == jcsEncode(commitment),
      'the logged commitment differs from the given one',
    );
  }
  if (kind == 'signature_added') {
    _require(
      ((receipt['signatures'] as List?) ?? const [])
          .any((s) => s['party_key_id'] == e['party_key_id'] && s['signature'] == e['signature']),
      'the logged signature is missing from the receipt',
    );
  }
  if (kind == 'event_recorded') {
    final actor = e['actor_key_id'];
    _require(
      (commitment['parties'] as List).any((p) => p['key_id'] == actor),
      'the logged event was not recorded by a party',
    );
    final message = 'NOTARY-v1/event\x00$cid\x00${e['event_type']}\x00${e['payload_hash'] ?? ''}';
    _require(await verifySignature(actor, message, e['signature']), 'the signature of the logged event is invalid');
  }
  _require(receipt['leaf_hash'] == _leafHash(e), 'leaf_hash does not match the log entry');
}

/// Checks the notary's signature and returns the signed text.
Future<String> _checkCheckpoint(Json cp, List<Json> publicKeys) async {
  final key = publicKeys.where((k) => k['notary_key_id'] == cp['notary_key_id']).firstOrNull;
  if (key == null) {
    throw VerificationException('notary key ${cp['notary_key_id']} not found in the pinned public_keys of the notary');
  }
  final retired = key['rotated_at'];
  _require(
    retired == null || _Instant.parse(cp['timestamp']).compareTo(_Instant.parse(retired)) <= 0,
    'the checkpoint was signed by a notary key retired at $retired',
  );
  final text = jcsEncode({
    'version': cp['version'] ?? 1,
    for (final k in ['notary_id', 'notary_key_id', 'tree_size', 'root_hash', 'timestamp']) k: cp[k],
  });
  _require(
    await verifySignature(key['pubkey'], 'NOTARY-v1/checkpoint\x00$text', cp['signature']),
    'the signature of the checkpoint is invalid',
  );
  return text;
}

void _checkDisclosure(Json d, dynamic evidenceRoot) {
  _require(evidenceRoot != null, 'disclosure given but the commitment has no evidence_root');
  _require(d['evidence_root'] == evidenceRoot, 'disclosure is for a different evidence_root');
  _require(_leafHash(d['leaf']) == d['leaf_hash'], 'the disclosed item does not match its leaf_hash');
  _checkInclusion(
    d['leaf_hash'] as String,
    d['leaf_index'],
    d['tree_size'],
    (d['inclusion_proof'] as List?) ?? const [],
    d['evidence_root'] as String,
  );
}

void _checkTerms(Json proof, dynamic expected) {
  final salt = proof['salt'];
  _require(salt is String && proof.containsKey('terms'), "terms_proof must contain 'terms' and 'salt'");
  _require(RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(salt as String), 'terms_proof.salt must be 16 bytes (32 hex chars)');
  _require(
    termsHash(proof['terms'], salt: _fromHex(salt)) == expected,
    'terms_proof does not match terms_hash of the commitment',
  );
}

Future<List<String>> _checkWitnesses(Json cp, String text, List<Json> trusted, int required) async {
  final verified = <String>[];
  for (final cosig in (cp['witness_cosignatures'] as List?) ?? const []) {
    final name = cosig['witness_id'] as String;
    final witness = trusted.where((w) => (w['active'] ?? true) == true && w['witness_id'] == name).firstOrNull;
    if (witness == null) continue;
    final key = witness['pubkey'];
    _require(
      key == cosig['witness_key_id'],
      "witness key mismatch for '$name': receipt has '${cosig['witness_key_id']}', trusted '$key'",
    );
    final at = _Instant.parse(cosig['timestamp']).truncatedToMicros;
    var genuine = false;
    for (final message in [
      'NOTARY-v1/witness\x00$text\x00$at',
      'NOTARY-v1/federation\x00$text',
      'NOTARY-v1/witness\x00$text',
    ]) {
      genuine = genuine || await verifySignature(key, message, cosig['signature']);
    }
    _require(genuine, "invalid witness cosignature from '$name'");
    if (!verified.contains(name)) verified.add(name);
  }
  _require(verified.length >= required, 'witness quorum not met: verified ${verified.length}, required $required');
  return verified;
}

/// Verify a receipt offline. Throws [VerificationException] when anything is missing or wrong.
///
/// [publicKeys] are the `public_keys` of the notary's `/.well-known/notary`, kept from a time you
/// trust: the key named inside a receipt proves nothing. [mandates] are needed when an agent signed.
/// [minWitnesses] is 1 by default when [witnesses] are given.
Future<VerificationReport> verifyReceipt({
  required Json receipt,
  required Json commitment,
  required List<Json> publicKeys,
  List<Json> mandates = const [],
  bool allowIncomplete = false,
  Json? disclosure,
  Json? termsProof,
  List<Json> witnesses = const [],
  int? minWitnesses,
}) async {
  try {
    final c = normalizeCommitment(commitment);
    final cid = commitmentId(c);
    _require(receipt['commitment_id'] == cid, 'commitment_id mismatch: receipt=${receipt['commitment_id']}, computed=$cid');

    await _checkLeaf(receipt, c, cid);
    final cp = receipt['checkpoint'] as Json;
    _checkInclusion(
      receipt['leaf_hash'] as String,
      receipt['leaf_index'],
      cp['tree_size'],
      (receipt['inclusion_proof'] as List?) ?? const [],
      cp['root_hash'] as String,
    );
    final text = await _checkCheckpoint(cp, publicKeys);

    final signed = 'NOTARY-v1/commit\x00$cid${c['terms_hash']}${partiesHash(c['parties'] as List)}';
    final verified = <String>[];
    final warnings = <String>[];
    for (final s in (receipt['signatures'] as List?) ?? const []) {
      final party = s['party_key_id'] as String;
      final signer = await _checkAuthority(s as Json, c, mandates, warnings);
      _require(await verifySignature(signer, signed, s['signature']), 'the signature of $party is invalid');
      if (!verified.contains(party)) verified.add(party);
    }
    final missing = _missingSignatures(c, verified);
    _require(
      missing.isEmpty || allowIncomplete,
      'the commitment is not fully signed: no signature from ${missing.join(', ')}',
    );

    if (disclosure != null) _checkDisclosure(disclosure, c['evidence_root']);
    if (termsProof != null) _checkTerms(termsProof, c['terms_hash']);
    final required = minWitnesses ?? (witnesses.isEmpty ? 0 : 1);
    final trusted =
        witnesses.isEmpty && required == 0 ? <String>[] : await _checkWitnesses(cp, text, witnesses, required);
    return VerificationReport._(
      commitmentId: cid,
      event: receipt['event'] as String,
      notaryId: cp['notary_id'] as String,
      notaryKeyId: cp['notary_key_id'] as String,
      treeSize: cp['tree_size'] as int,
      leafIndex: receipt['leaf_index'] as int,
      verifiedParties: verified,
      missingSignatures: missing,
      verifiedWitnesses: trusted,
      disclosureVerified: disclosure != null,
      termsVerified: termsProof != null,
      warnings: warnings,
    );
    // Fields of the wrong type or missing: the input comes from somebody else.
    // ignore: avoid_catching_errors
  } on Error catch (e) {
    throw VerificationException('malformed input: $e');
  } on FormatException catch (e) {
    throw VerificationException('malformed input: $e');
  }
}
