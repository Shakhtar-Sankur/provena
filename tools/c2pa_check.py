"""Check a Provena photo with the official C2PA library (c2pa-python, Content Authenticity Initiative).
Passes if the manifest validates and the only failure is the expected untrusted signer (the device issuer is not
on the C2PA trust list). python3 tools/c2pa_check.py photo.jpg"""
import json, sys
import c2pa
r = c2pa.Reader(sys.argv[1])
state = r.get_validation_state()
res = r.get_validation_results().get('activeManifest', {})
fail = [x['code'] for x in res.get('failure', [])]
ok = [x['code'] for x in res.get('success', [])]
man = json.loads(r.json())
active = man['manifests'][man['active_manifest']]
labels = [a['label'] for a in active.get('assertions', [])]
print(json.dumps(dict(state=state, failures=fail, successes=sorted(set(ok)), assertions=labels), indent=1))
assert state in ('Valid', 'Trusted'), state
assert set(fail) <= {'signingCredential.untrusted'}, fail
assert 'claimSignature.validated' in ok and 'assertion.dataHash.match' in ok, ok
assert 'io.github.shakhtarsankur.provena.proof' in labels, labels
print('C2PA check passed')
