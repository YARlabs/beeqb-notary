import 'dart:convert';
import 'dart:io';
import 'package:notary_sdk/notary_sdk.dart';
import 'package:test/test.dart';

void main() {
  test('JCS, termsHash, commitmentId, Ed25519, and RFC 9162 inclusion proof', () async {
    final a = {
      'b': 2,
      'a': 1,
      'nested': {
        'z': true,
        'a': [3, 2, 1],
      },
    };
    final b = {
      'nested': {
        'a': [3, 2, 1],
        'z': true,
      },
      'a': 1,
      'b': 2,
    };
    expect(jcsEncode(a), equals(jcsEncode(b)));
    expect(jcsEncode(a), equals('{"a":1,"b":2,"nested":{"a":[3,2,1],"z":true}}'));

    final tHash = termsHash(a, salt: List<int>.filled(16, 7));
    expect(tHash.startsWith('sha256:'), isTrue);

    final kp = await NotaryKeyPair.generate();
    expect(kp.keyId.startsWith('ed25519:'), isTrue);

    final parties = [
      {'key_id': kp.keyId, 'role': 'issuer', 'must_sign': true},
    ];
    final commitment = {
      'version': 1,
      'kind': 'unilateral',
      'terms_hash': tHash,
      'storage_mode': 'public',
      'parties': parties,
      'prev': null,
    };
    final cid = commitmentId(commitment);
    final pHash = partiesHash(parties);
    final sig = await kp.signCommitment(cid, tHash, pHash);
    expect(sig.startsWith('ed25519sig:'), isTrue);

    final ok = await NotaryKeyPair.verifyBytes(
      kp.keyId,
      utf8.encode('NOTARY-v1/commit\x00$cid$tHash$pHash'),
      sig,
    );
    expect(ok, isTrue);

    final l0 = hashLeaf(utf8.encode('a'));
    final l1 = hashLeaf(utf8.encode('b'));
    final l2 = hashLeaf(utf8.encode('c'));
    final n01 = hashNode(l0, l1);
    final root = hashNode(n01, l2);
    expect(verifyInclusionProof(0, 3, l0, [l1, l2], root), isTrue);
    expect(verifyInclusionProof(2, 3, l2, [n01], root), isTrue);
    expect(verifyInclusionProof(2, 3, l0, [n01], root), isFalse);
  });

  test('NotaryClient covers all endpoints against local HTTP server', () async {
    final seen = <String>[];
    final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    srv.listen((req) async {
      seen.add('${req.method} ${req.uri.path}');
      req.response
        ..statusCode = 200
        ..headers.contentType = ContentType.json
        ..write('{"ok":true}');
      await req.response.close();
    });

    final client = NotaryClient('http://127.0.0.1:${srv.port}');
    final kp = await NotaryKeyPair.generate();
    final kp2 = await NotaryKeyPair.generate();

    await client.healthz();
    await client.readyz();
    await client.wellKnown();
    await client.registerKey(kp);
    await client.rotateKey(kp, kp2);
    await client.revokeKey(kp2);
    await client.attestKey(kp, kp2.keyId, {'provider_id': 'p1'});
    await client.createMandate(kp, {'mandate_id': 'sha256:00'});
    await client.listMandates(kp);
    await client.revokeMandate(kp, 'sha256:00');
    await client.listPendingApprovals(kp);
    await client.createCommitment(kp, {'commitment': {}}, idempotencyKey: 'idem-1');
    await client.getCommitment(kp, 'sha256:01');
    await client.getCommitmentChain(kp, 'sha256:01');
    await client.addSignature(kp, 'sha256:01', {'signature': 's'});
    await client.recordEvent(kp, 'sha256:01', {'event_type': 'fulfilled', 'signature': 's'});
    await client.getReceipt(kp, 'sha256:01');
    await client.verifyDisclosure('sha256:01', {'leaf_index': 0});
    await client.registerWebhook(kp, 'sha256:01', 'https://example.com/hook');
    await client.listWebhooks(kp, 'sha256:01');
    await client.putEvidence(kp, 'sha256:02', {'storage_mode': 'public'});
    await client.getEvidence(kp, 'sha256:02');
    await client.getCheckpoint();
    await client.getInclusionProof(0, treeSize: 1);
    await client.getConsistencyProof(1, 2);
    await client.getLogEntries(from: 0, to: 10);
    await client.postWitnessCosignature({'tree_size': 1});
    await client.listFederationPeers();
    await client.registerFederationPeer({'notary_id': 'n2'}, adminToken: 'adm');
    await client.federationCosign({'tree_size': 1});
    await client.federationVerifyReceipt({'receipt': {}, 'commitment': {}});

    await srv.close(force: true);
    expect(seen.length, equals(31));
    expect(seen, contains('GET /v1/commitments/sha256%3A01/chain'));
    expect(seen, contains('GET /healthz'));
    expect(seen, contains('PUT /v1/evidence/sha256%3A02'));
    expect(seen, contains('POST /v1/federation/verify-receipt'));
  });
}
