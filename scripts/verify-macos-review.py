#!/usr/bin/env python3
"""Verify an independently captured unsigned Review bundle transport offline."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('Use isolated Python in the Linux verification sandbox')
import argparse
import base64
import importlib.util
import json
from pathlib import Path

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('review_assembly',HERE/'assemble-macos-review.py')
assembly=importlib.util.module_from_spec(spec);spec.loader.exec_module(assembly)
transport=assembly.transport;worker=assembly.worker;resources=assembly.resources;require=resources.require


def phase_capture(binary,files,role):
    """Expected byte identity of the canonical phase transport, not provenance."""
    carrier=resources.canonical({'schema':1,'kind':worker.carrier_kind(role),'files':{name:base64.b64encode(raw).decode('ascii')for name,raw in files.items()}})
    values={'agent.bin':binary,'resources.json':carrier}
    return {'kind':'post-sandbox-byte-capture','files':{name:{'bytes':len(raw),'sha256':resources.sha(raw)}for name,raw in values.items()},
        'bytes':sum(len(raw)for raw in values.values()),'signed':False,'source_provenance_verified':False,'installable':False}


def verify(source_root,freeze,resource_freeze,plan,reservation,transport_root,target,capture_record,recipe=None):
    freeze,resource_freeze,plan,reservation,recipe=assembly.snapshot_inputs(freeze,resource_freeze,plan,reservation,recipe)
    capture_record=transport._snapshot(capture_record,65536)
    transport.validate_capture_record(capture_record)
    captured,profile,_=worker.source_context(source_root,freeze,resource_freeze)
    prefix=profile['resource_root']+'/'if profile['resource_root']else''
    require(captured.get(prefix+'scripts/verify-macos-review.py')==Path(__file__).read_bytes())
    require(captured.get(prefix+'scripts/assemble-macos-review.py')==Path(assembly.__file__).read_bytes())
    admitted=worker.admit_factory_recipe(source_root,freeze,resource_freeze,plan,reservation,recipe,captured,profile)
    checksum=None if admitted is None else admitted.digest()
    payload=transport.capture_transport(transport_root)
    for name,raw in payload.items():require(resources.same(capture_record['files'][name],{'bytes':len(raw),'sha256':resources.sha(raw)}))
    carrier=resources.json_data(payload['resources.json'],worker.ARTIFACT_LIMIT)
    resources.exact(carrier,('schema','kind','files'))
    require(type(carrier['schema'])is int and carrier['schema']==1 and carrier['kind']==assembly.TRANSPORT_KIND)
    require(type(carrier['files'])is dict and set(carrier['files'])==set(assembly.TRANSPORT_FILES))
    require(resources.canonical(carrier)==payload['resources.json'])
    decoded={}
    for name,limit in assembly.TRANSPORT_FILES.items():
        value=carrier['files'][name]
        require(type(value)is str and len(value)<=((limit+2)//3)*4)
        raw=base64.b64decode(value,validate=True)
        require(0<len(raw)<=limit and base64.b64encode(raw).decode('ascii')==value)
        decoded[name]=raw
    review_binary=payload['agent.bin'];verifier_binary=decoded[assembly.APP+'MacOS/milvago-code-verifier']
    review_path,review_files,review_facts,_=transport.expected_phase(source_root,freeze,resource_freeze,plan,reservation,review_binary,target,'review',factory_recipe_sha256=checksum)
    verifier_path,verifier_files,verifier_facts,_=transport.expected_phase(source_root,freeze,resource_freeze,plan,reservation,verifier_binary,target,'code-verifier',factory_recipe_sha256=checksum)
    review_capture=phase_capture(review_binary,review_files,'review');verifier_capture=phase_capture(verifier_binary,verifier_files,'code-verifier')
    review_files={**review_files,review_path:review_binary};verifier_files={**verifier_files,verifier_path:verifier_binary}
    extra={}if checksum is None else {'factory_recipe_sha256':checksum}
    expected,receipt=assembly.compose(freeze,reservation,target,review_files,{'review':review_facts,**extra},verifier_files,{'verifier':verifier_facts,**extra},review_capture,verifier_capture)
    expected[assembly.RECEIPT]=resources.canonical(receipt)+b'\n'
    decoded[assembly.PRIMARY]=review_binary
    require(set(expected)==set(decoded) and all(decoded[name]==raw for name,raw in expected.items()))
    require(worker.capture_source(source_root,freeze)==captured)
    if admitted is not None:admitted.recheck()
    return decoded,{**extra,'schema':1,'kind':'unsigned-review-bundle-transport-consistency','edition':freeze['edition'],'release':freeze['release'],
        'source_sha256':freeze['source_sha256'],'target':target,'review':review_facts,'verifier':verifier_facts,
        'files':{name:{'bytes':len(raw),'sha256':resources.sha(raw)}for name,raw in sorted(decoded.items())},
        'signed':False,'source_provenance_verified':False,'source_to_signed_artifact_verified':False,'installable':False,
        'global_release_availability_verified':False,'signing_authorized':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','native-freeze','resource-freeze','plan','reservation','transport-root','target','capture-record'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--factory-recipe')
    args=parser.parse_args()
    try:
        _,summary=verify(args.source,worker.config(args.native_freeze,True),worker.config(args.resource_freeze),worker.config(args.plan),worker.config(args.reservation),args.transport_root,args.target,worker.config(args.capture_record),None if args.factory_recipe is None else worker.config(args.factory_recipe))
        print(json.dumps({'status':'unsigned_review_bundle_transport_consistent',**summary}))
    except BaseException:
        print(json.dumps({'status':'refused','signed':False,'source_provenance_verified':False,'installable':False,'signing_authorized':False}))
        raise SystemExit(2)


if __name__=='__main__':main()
