#!/usr/bin/env python3
"""Assemble two verified unsigned role transports in an offline Linux sandbox."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('Use isolated Python inside the Linux OS assembly sandbox')
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('review_assembly_transport',HERE/'verify-macos-native.py')
transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)
worker=transport.worker
resources=worker.resources
require=resources.require
APP='Milvago Review.app/Contents/'
RECEIPT='UNSIGNED_REVIEW_BUNDLE.json'


def _write(root,relative,raw):
    """Create private independent leaves; no pre-existing leaf is reusable."""
    require(type(raw)is bytes and 0<len(raw)<=worker.ARTIFACT_LIMIT)
    parts=worker.relative(relative).split('/')
    directory=os.dup(root)
    try:
        for part in parts[:-1]:
            try:os.mkdir(part,0o700,dir_fd=directory)
            except FileExistsError:pass
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
            previous=directory;directory=child;os.close(previous)
            info=os.fstat(directory)
            require(info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700 and resources.acl_safe(directory))
        fd=os.open(parts[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
        try:
            info=os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1
                and stat.S_IMODE(info.st_mode)==0o600 and resources.acl_safe(fd))
            remaining=memoryview(raw)
            while remaining:
                count=os.write(fd,remaining);require(count>0);remaining=remaining[count:]
            os.fsync(fd)
            require(os.fstat(fd).st_size==len(raw))
        finally:os.close(fd)
        os.fsync(directory)
    finally:os.close(directory)


def _check(root,expected):
    directories=set()
    for name in expected:
        parts=name.split('/');directories.update('/'.join(parts[:i])for i in range(1,len(parts)))
    require(worker.inventory(root)==(set(expected),directories))
    for name in ['']+sorted(directories):
        directory=os.dup(root)
        try:
            for part in name.split('/')if name else []:
                child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
                previous=directory;directory=child;os.close(previous)
            info=os.fstat(directory)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700 and resources.acl_safe(directory))
        finally:os.close(directory)
    for name,raw in expected.items():
        require(resources.read_file(root,name,worker.ARTIFACT_LIMIT,trusted=True)==raw)
        parts=name.split('/');directory=os.dup(root)
        try:
            for part in parts[:-1]:
                child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
                previous=directory;directory=child;os.close(previous)
            info=os.stat(parts[-1],dir_fd=directory,follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600)
        finally:os.close(directory)


def snapshot_inputs(freeze,resource_freeze,plan,reservation,recipe):
    # Preserve the planner's manifest order while owning the complete context.
    return tuple(None if value is None else transport._snapshot(value,limit)for value,limit in
        ((freeze,transport.MANIFEST_LIMIT),(resource_freeze,65536),(plan,65536),(reservation,65536),(recipe,65536)))


def recipe_digest(summaries):
    require(type(summaries)is list and summaries and all(type(value)is dict for value in summaries))
    present=['factory_recipe_sha256'in value for value in summaries]
    if not any(present):return None
    require(all(present))
    values=[resources.digest(value['factory_recipe_sha256'])for value in summaries]
    require(all(value==values[0]for value in values))
    return values[0]


def prepare(source_root,freeze,resource_freeze,plan,reservation,review_root,review_capture,verifier_root,verifier_capture,target,recipe=None):
    """Return immutable role-bound bytes; no stage path conveys authority.

    Both capture records are supplied by the trusted coordinator after their
    respective workers have stopped. The records are expectations, not proof
    that a compiler or independent capture actually ran.
    """
    freeze,resource_freeze,plan,reservation,recipe=snapshot_inputs(freeze,resource_freeze,plan,reservation,recipe)
    review_capture=transport._snapshot(review_capture,65536);verifier_capture=transport._snapshot(verifier_capture,65536)
    captured,profile,_=worker.source_context(source_root,freeze,resource_freeze)
    prefix=profile['resource_root']+'/'if profile['resource_root']else''
    own=prefix+'scripts/assemble-macos-review.py'
    require(own in captured and captured[own]==Path(__file__).read_bytes())
    review_result=transport.verify_capture(source_root,freeze,resource_freeze,plan,reservation,review_root,target,review_capture,'review',recipe=recipe)
    verifier_result=transport.verify_capture(source_root,freeze,resource_freeze,plan,reservation,verifier_root,target,verifier_capture,'code-verifier',recipe=recipe)
    review_files,review=dict(review_result.files()),review_result.summary()
    verifier_files,verifier=dict(verifier_result.files()),verifier_result.summary()
    require(recipe_digest([review,verifier])==(None if recipe is None else resources.sha(resources.canonical(recipe))))
    for value in (review,verifier):
        require(value['edition']==freeze['edition'] and value['release']==freeze['release']
            and value['source_sha256']==freeze['source_sha256'] and value['target']==target)
    require(worker.capture_source(source_root,freeze)==captured)
    return compose(freeze,reservation,target,review_files,review,verifier_files,verifier,review_capture,verifier_capture)


def compose(freeze,reservation,target,review_files,review,verifier_files,verifier,review_capture,verifier_capture):
    output={
        APP+'Info.plist':review_files['Review/'+APP+'Info.plist'],
        APP+'MacOS/milvago-macos-review':review_files['Review/'+APP+'MacOS/milvago-macos-review'],
        APP+'MacOS/milvago-code-verifier':verifier_files['Helpers/code-verifier/'+target+'/milvago-code-verifier'],
        'Signing/review.entitlements':review_files['Signing/review.entitlements'],
        'Signing/code-verifier.entitlements':verifier_files['Signing/code-verifier.entitlements'],
    }
    require(sum(len(raw)for raw in output.values())<=2*worker.ARTIFACT_LIMIT+65536)
    receipt={'schema':1,'kind':'unsigned-review-bundle-assembly','edition':freeze['edition'],'release':freeze['release'],
        'source_sha256':freeze['source_sha256'],'resources_sha256':reservation['resources_sha256'],
        'reservation_id':reservation['reservation_id'],'target':target,'review':review['review'],'verifier':verifier['verifier'],
        'files':{name:{'bytes':len(raw),'sha256':resources.sha(raw)}for name,raw in sorted(output.items())},
        'transports':resources.json_data(resources.canonical({'review':review_capture,'code-verifier':verifier_capture})),
        'signed':False,'installable':False,'source_provenance_verified':False,'source_to_signed_artifact_verified':False,
        'global_release_availability_verified':False,'signing_authorized':False,'needs_trusted_parent_capture_after_sandbox_exit':True}
    checksum=recipe_digest([review,verifier])
    if checksum is not None:receipt['factory_recipe_sha256']=checksum
    return output,receipt


TRANSPORT_KIND='unsigned-review-bundle-carrier'
PRIMARY=APP+'MacOS/milvago-macos-review'
TRANSPORT_FILES={APP+'Info.plist':65536,APP+'MacOS/milvago-code-verifier':worker.ARTIFACT_LIMIT,
    'Signing/review.entitlements':65536,'Signing/code-verifier.entitlements':65536,RECEIPT:65536}


def export_bundle(output_root,output,receipt):
    files={**output,RECEIPT:resources.canonical(receipt)+b'\n'}
    require(PRIMARY in files)
    binary=files.pop(PRIMARY)
    require(set(files)==set(TRANSPORT_FILES))
    for name,raw in files.items():require(type(raw)is bytes and 0<len(raw)<=TRANSPORT_FILES[name])
    carrier=resources.canonical({'schema':1,'kind':TRANSPORT_KIND,'files':{name:base64.b64encode(raw).decode('ascii')for name,raw in files.items()}})
    return worker._export_encoded(output_root,binary,carrier)


def assemble(source_root,freeze,resource_freeze,plan,reservation,review_root,review_capture,verifier_root,verifier_capture,target,output_parent,state=None,stage_nonce=None,export_root=None,recipe=None):
    state={}if state is None else state
    output,receipt=prepare(source_root,freeze,resource_freeze,plan,reservation,review_root,review_capture,verifier_root,verifier_capture,target,recipe)
    nonce=resources.secrets.token_hex(16)if stage_nonce is None else stage_nonce
    require(type(nonce)is str and re.fullmatch('[0-9a-f]{32}',nonce)is not None)
    name='review-bundle-'+receipt['edition']+'-'+receipt['release']+'-'+nonce
    with resources.root_directory(output_parent,safe_ancestors=True)as parent:
        info=os.fstat(parent)
        require(info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700 and resources.acl_safe(parent))
        # A late error, including close, always requires reconciliation. There
        # is no rename/overwrite shortcut and no cleanup through returned paths.
        state['candidate_path']=output_parent+'/'+name
        try:os.mkdir(name,0o700,dir_fd=parent)
        except FileExistsError:
            state.pop('candidate_path',None)
            raise
        root=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:
            require(stat.S_IMODE(os.fstat(root).st_mode)==0o700 and resources.acl_safe(root))
            for path,raw in sorted(output.items()):_write(root,path,raw)
            _check(root,output);resources.sync_directories(root)
            _write(root,RECEIPT,resources.canonical(receipt)+b'\n')
            _check(root,{**output,RECEIPT:resources.canonical(receipt)+b'\n'})
            resources.sync_directories(root);os.fsync(parent)
            if export_root is not None:export_bundle(export_root,output,receipt)
        finally:os.close(root)
    return state['candidate_path'],receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','native-freeze','resource-freeze','plan','reservation','review-root','review-capture','verifier-root','verifier-capture','target','output-parent'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--stage-nonce')
    parser.add_argument('--export-root')
    parser.add_argument('--factory-recipe')
    args=parser.parse_args();state={}
    try:
        path,receipt=assemble(args.source,worker.config(args.native_freeze,True),worker.config(args.resource_freeze),worker.config(args.plan),worker.config(args.reservation),
            args.review_root,worker.config(args.review_capture),args.verifier_root,worker.config(args.verifier_capture),args.target,args.output_parent,state,args.stage_nonce,args.export_root,None if args.factory_recipe is None else worker.config(args.factory_recipe))
        print(json.dumps({'status':'unsigned_review_bundle_assembled','path':path,'source_sha256':receipt['source_sha256'],
            **({'factory_recipe_sha256':receipt['factory_recipe_sha256']}if 'factory_recipe_sha256'in receipt else {}),
            'signed':False,'installable':False,'signing_authorized':False,'needs_trusted_parent_capture_after_sandbox_exit':True}))
    except BaseException:
        path=state.get('candidate_path')
        print(json.dumps({'status':'needs_validation'if path else'refused','path':path,'requires_reconciliation':bool(path),'transport_requires_reconciliation':bool(path and args.export_root),
            'signed':False,'installable':False,'signing_authorized':False,'source_provenance_verified':False}))
        raise SystemExit(3 if path else 2)


if __name__=='__main__':main()
