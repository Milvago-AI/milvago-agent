#!/usr/bin/env python3
"""Re-derive a captured unsigned containing application in an isolated sandbox."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('Use isolated Python inside the Linux verification sandbox')
import argparse,base64,importlib.util,json
from pathlib import Path
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('containing_application_assembly',HERE/'assemble-macos-application.py')
assembly=importlib.util.module_from_spec(spec);spec.loader.exec_module(assembly)
transport=assembly.transport;worker=assembly.worker;resources=assembly.resources;require=resources.require


def phase_capture(binary,files,role):
    # This re-derives expected byte identities, not a historical observation of
    # compiler execution, independent capture, or signer authority.
    carrier=resources.canonical({'schema':1,'kind':worker.carrier_kind(role),'files':{path:base64.b64encode(raw).decode('ascii')for path,raw in files.items()}})
    values={'agent.bin':binary,'resources.json':carrier}
    return {'kind':'post-sandbox-byte-capture','files':{name:{'bytes':len(raw),'sha256':resources.sha(raw)}for name,raw in values.items()},
        'bytes':sum(len(raw)for raw in values.values()),'signed':False,'source_provenance_verified':False,'installable':False}


def verify(source_root,freeze,resource_freeze,plan,reservation,transport_root,target,capture_record,safari_input,safari_input_sha256,recipe=None,application_input=None,application_input_sha256=None):
    freeze,resource_freeze,plan,reservation,recipe=assembly.files.snapshot_inputs(freeze,resource_freeze,plan,reservation,recipe)
    capture_record=transport._snapshot(capture_record,65536);safari_input=transport._snapshot(safari_input,65536)
    application_input=transport._snapshot(application_input,65536)
    transport.validate_capture_record(capture_record)
    captured,profile,_=worker.source_context(source_root,freeze,resource_freeze);prefix=profile['resource_root']+'/'if profile['resource_root']else''
    require(captured.get(prefix+'scripts/verify-macos-application.py')==Path(__file__).read_bytes())
    require(captured.get(prefix+'scripts/assemble-macos-application.py')==Path(assembly.__file__).read_bytes())
    admitted=worker.admit_factory_recipe(source_root,freeze,resource_freeze,plan,reservation,recipe,captured,profile)
    checksum=None if admitted is None else admitted.digest()
    recipe_fields={}if checksum is None else {'factory_recipe_sha256':checksum}
    pin_context=worker.safari_input_context(freeze,resource_freeze,reservation,profile,'safari-extension',safari_input,safari_input_sha256)
    app_context=worker.application_input_context(freeze,resource_freeze,reservation,profile,'containing-app',target,application_input,application_input_sha256)
    payload=transport.capture_transport(transport_root)
    for name,raw in payload.items():require(resources.same(capture_record['files'][name],{'bytes':len(raw),'sha256':resources.sha(raw)}))
    carrier=resources.json_data(payload['resources.json'],worker.ARTIFACT_LIMIT);resources.exact(carrier,('schema','kind','files'))
    require(type(carrier['schema'])is int and carrier['schema']==1 and carrier['kind']==assembly.TRANSPORT_KIND)
    limits=assembly.transport_files(freeze['edition'])
    require(type(carrier['files'])is dict and set(carrier['files'])==set(limits)and resources.canonical(carrier)==payload['resources.json'])
    decoded={};total=0
    for name,limit in limits.items():
        value=carrier['files'][name];require(type(value)is str and len(value)<=((limit+2)//3)*4)
        raw=base64.b64decode(value,validate=True);total+=len(raw)
        require(0<len(raw)<=limit and total<=worker.ARTIFACT_LIMIT and base64.b64encode(raw).decode('ascii')==value);decoded[name]=raw
    app,safari,provider=assembly.roots(freeze['edition'])
    binaries={'containing-app':payload['agent.bin'],'safari-extension':decoded[safari+'MacOS/milvago-safari-extension'],'network-provider':decoded[provider+'MacOS/milvago-network-proxy']}
    phases={};summaries={};captures={}
    for role in assembly.ROLES:
        extra={'safari_input':safari_input,'safari_input_sha256':safari_input_sha256}if role=='safari-extension'else{'application_input':application_input,'application_input_sha256':application_input_sha256}if role=='containing-app'else{}
        path,files,facts,_=transport.expected_phase(source_root,freeze,resource_freeze,plan,reservation,binaries[role],target,role,factory_recipe_sha256=checksum,**extra)
        captures[role]=phase_capture(binaries[role],files,role);phases[role]={**files,path:binaries[role]};summaries[role]={worker.role_fact_key(role):facts,**recipe_fields}
    expected,receipt=assembly.compose(freeze,reservation,target,phases,summaries,captures,pin_context,app_context)
    expected[assembly.RECEIPT]=resources.canonical(receipt)+b'\n';decoded[assembly.primary(freeze['edition'])]=binaries['containing-app']
    require(set(decoded)==set(expected)and all(decoded[name]==raw for name,raw in expected.items()))
    require(worker.capture_source(source_root,freeze)==captured)
    if admitted is not None:admitted.recheck()
    return decoded,{**recipe_fields,'schema':1,'kind':'unsigned-containing-application-transport-consistency','edition':freeze['edition'],'release':freeze['release'],
        'source_sha256':freeze['source_sha256'],'target':target,**{worker.role_fact_key(role):summaries[role][worker.role_fact_key(role)]for role in assembly.ROLES},
        'safari_input_sha256':pin_context['binding_sha256'],'compiled_agent_pins_sha256':pin_context['pins_sha256'],
        'application_input_sha256':app_context['binding_sha256'],'compiled_root_agent_pins_sha256':app_context['pins_sha256'],'root_agent_pin_authenticated':False,
        'provider_pins_sha256':receipt['provider_pins_sha256'],'files':{name:{'bytes':len(raw),'sha256':resources.sha(raw)}for name,raw in sorted(decoded.items())},
        'signed':False,'source_provenance_verified':False,'source_to_signed_artifact_verified':False,'installable':False,'global_release_availability_verified':False,'signing_authorized':False,
        'agent_pins_authenticated':False,'needs_authenticated_agent_pins':True,'network_activation_implemented':True,'network_activation_qualified':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','native-freeze','resource-freeze','plan','reservation','transport-root','target','capture-record','safari-input','safari-input-sha256','application-input','application-input-sha256'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--factory-recipe')
    args=parser.parse_args()
    try:
        _,summary=verify(args.source,worker.config(args.native_freeze,True),worker.config(args.resource_freeze),worker.config(args.plan),worker.config(args.reservation),args.transport_root,args.target,worker.config(args.capture_record),worker.config(args.safari_input),args.safari_input_sha256,None if args.factory_recipe is None else worker.config(args.factory_recipe),worker.config(args.application_input),args.application_input_sha256)
        print(json.dumps({'status':'unsigned_containing_application_transport_consistent',**summary}))
    except BaseException:
        print(json.dumps({'status':'refused','signed':False,'installable':False,'agent_pins_authenticated':False,'signing_authorized':False}));raise SystemExit(2)


if __name__=='__main__':main()
