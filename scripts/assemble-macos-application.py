#!/usr/bin/env python3
"""Compose verified unsigned app, Safari and provider phases in an offline sandbox."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('Use isolated Python inside the Linux assembly sandbox')
import argparse,base64,importlib.util,json,os,re,stat
from pathlib import Path
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('application_assembly_files',HERE/'assemble-macos-review.py')
files=importlib.util.module_from_spec(spec);spec.loader.exec_module(files)
transport=files.transport;worker=transport.worker;resources=worker.resources;require=resources.require
RECEIPT='UNSIGNED_CONTAINING_APPLICATION.json'
TRANSPORT_KIND='unsigned-containing-application-carrier'
ROLES=('containing-app','safari-extension','network-provider')


def roots(edition):
    require(edition in ('community','commercial'))
    app='Milvago '+('Community'if edition=='community'else'Enterprise')+'.app/Contents/'
    return app,app+'PlugIns/Milvago Safari.appex/Contents/',app+'Library/SystemExtensions/ai.milvago.'+edition+'.network-proxy.systemextension/Contents/'


def primary(edition):return roots(edition)[0]+'MacOS/milvago-safari-app'


def transport_files(edition):
    app,safari,provider=roots(edition)
    limits={app+'Info.plist':65536,safari+'Info.plist':65536,provider+'Info.plist':65536,
        safari+'MacOS/milvago-safari-extension':64*1024*1024,provider+'MacOS/milvago-network-proxy':64*1024*1024,
        safari+'Resources/manifest.json':2*1024*1024,provider+'Resources/milvago-agent-pins.json':8192,
        RECEIPT:65536}
    for role in ('containing-app','safari-extension','network-provider'):limits['Signing/'+role+'.entitlements']=65536
    for language in resources.LANGUAGES:
        limits[app+'Resources/'+language+'.lproj/Localizable.strings']=65536
        limits[app+'Resources/'+language+'.lproj/InfoPlist.strings']=4096
        limits[provider+'Resources/'+language+'.lproj/InfoPlist.strings']=4096
    for name in resources.ASSETS:limits[safari+'Resources/'+name]=resources.FILE_LIMIT
    # Eight fixed entries, three entitlement files and three strings files per locale.
    require(len(limits)==11+3*len(resources.LANGUAGES)+len(resources.ASSETS))
    return limits


def prepare(source_root,freeze,resource_freeze,plan,reservation,application_root,application_capture,safari_root,safari_capture,provider_root,provider_capture,target,safari_input,safari_input_sha256,recipe=None,application_input=None,application_input_sha256=None):
    freeze,resource_freeze,plan,reservation,recipe=files.snapshot_inputs(freeze,resource_freeze,plan,reservation,recipe)
    application_capture=transport._snapshot(application_capture,65536);safari_capture=transport._snapshot(safari_capture,65536);provider_capture=transport._snapshot(provider_capture,65536)
    safari_input=transport._snapshot(safari_input,65536)
    application_input=transport._snapshot(application_input,65536)
    captured,profile,_=worker.source_context(source_root,freeze,resource_freeze)
    prefix=profile['resource_root']+'/'if profile['resource_root']else''
    require(captured.get(prefix+'scripts/assemble-macos-application.py')==Path(__file__).read_bytes())
    require(prefix+'src/proxy/root_pins.rs'in captured)
    phases={};summaries={};captures=dict(zip(ROLES,(application_capture,safari_capture,provider_capture)))
    for role,path in zip(ROLES,(application_root,safari_root,provider_root)):
        extra={'safari_input':safari_input,'safari_input_sha256':safari_input_sha256}if role=='safari-extension'else{'application_input':application_input,'application_input_sha256':application_input_sha256}if role=='containing-app'else{}
        accepted=transport.verify_capture(source_root,freeze,resource_freeze,plan,reservation,path,target,captures[role],role,recipe=recipe,**extra)
        phases[role],summaries[role]=dict(accepted.files()),accepted.summary()
        require(summaries[role]['edition']==freeze['edition']and summaries[role]['release']==freeze['release']
            and summaries[role]['source_sha256']==freeze['source_sha256']and summaries[role]['target']==target)
    require(files.recipe_digest(list(summaries.values()))==(None if recipe is None else resources.sha(resources.canonical(recipe))))
    pin_context=worker.safari_input_context(freeze,resource_freeze,reservation,profile,'safari-extension',safari_input,safari_input_sha256)
    app_context=worker.application_input_context(freeze,resource_freeze,reservation,profile,'containing-app',target,application_input,application_input_sha256)
    require(worker.capture_source(source_root,freeze)==captured)
    return compose(freeze,reservation,target,phases,summaries,captures,pin_context,app_context)


def compose(freeze,reservation,target,phases,summaries,captures,pin_context,app_context):
    app,safari,provider=roots(freeze['edition']);output={}
    source_roots={'containing-app':'Application/'+app,'safari-extension':'Safari/Milvago Safari.appex/Contents/',
        'network-provider':'Provider/ai.milvago.'+freeze['edition']+'.network-proxy.systemextension/Contents/'}
    destination_roots=dict(zip(ROLES,(app,safari,provider)))
    for role in ROLES:
        source=source_roots[role];destination=destination_roots[role]
        for name,raw in phases[role].items():
            if name.startswith(source):
                path=destination+name[len(source):];require(path not in output);output[path]=raw
        name='Signing/'+role+'.entitlements';output[name]=phases[role][name]
    pins=resources.json_data(pin_context['bytes'],16384)
    require(type(app_context)is dict and type(app_context.get('bytes'))is bytes and len(app_context['bytes'])==128
        and app_context['bytes'][92:112].hex()in pins['agent_cdhashes'])
    provider_pins=resources.canonical({'schema':1,'edition':pins['edition'],'release':pins['release'],'team_id':pins['team_id'],'agent':{'cdhashes':pins['agent_cdhashes']}})
    require(0<len(provider_pins)<=8192)
    output[provider+'Resources/milvago-agent-pins.json']=provider_pins
    limits=transport_files(freeze['edition'])
    expected={primary(freeze['edition']),*limits}-{RECEIPT}
    require(set(output)==expected and len(output)==len(limits))
    require(all(type(raw)is bytes and 0<len(raw)<=64*1024*1024 for raw in output.values()))
    require(sum(len(raw)for path,raw in output.items()if path.startswith(app))<=128*1024*1024)
    receipt={'schema':1,'kind':'unsigned-containing-application-assembly','edition':freeze['edition'],'release':freeze['release'],
        'source_sha256':freeze['source_sha256'],'resources_sha256':reservation['resources_sha256'],'reservation_id':reservation['reservation_id'],'target':target,
        'application':summaries['containing-app']['application'],'safari':summaries['safari-extension']['safari'],'provider':summaries['network-provider']['provider'],
        'safari_input_sha256':pin_context['binding_sha256'],'compiled_agent_pins_sha256':pin_context['pins_sha256'],'provider_pins_sha256':resources.sha(provider_pins),
        'application_input_sha256':app_context['binding_sha256'],'compiled_root_agent_pins_sha256':app_context['pins_sha256'],'root_agent_pin_authenticated':False,
        'files':{name:{'bytes':len(raw),'sha256':resources.sha(raw)}for name,raw in sorted(output.items())},
        'transports':resources.json_data(resources.canonical(captures)),
        'signed':False,'installable':False,'agent_pins_authenticated':False,'needs_authenticated_agent_pins':True,'network_activation_implemented':True,'network_activation_qualified':False,
        'source_provenance_verified':False,'source_to_signed_artifact_verified':False,'global_release_availability_verified':False,'signing_authorized':False,
        'needs_trusted_parent_capture_after_sandbox_exit':True}
    checksum=files.recipe_digest([summaries[role]for role in ROLES])
    if checksum is not None:receipt['factory_recipe_sha256']=checksum
    return output,receipt


def export_bundle(output_root,output,receipt):
    limits=transport_files(receipt['edition']);main=primary(receipt['edition'])
    values={**output,RECEIPT:resources.canonical(receipt)+b'\n'}
    require(set(values)=={main,*limits})
    binary=values.pop(main)
    for path,raw in values.items():require(type(raw)is bytes and 0<len(raw)<=limits[path])
    carrier=resources.canonical({'schema':1,'kind':TRANSPORT_KIND,'files':{name:base64.b64encode(raw).decode('ascii')for name,raw in values.items()}})
    return worker._export_encoded(output_root,binary,carrier)


def assemble(source_root,freeze,resource_freeze,plan,reservation,application_root,application_capture,safari_root,safari_capture,provider_root,provider_capture,target,safari_input,safari_input_sha256,output_parent,state=None,stage_nonce=None,export_root=None,recipe=None,application_input=None,application_input_sha256=None):
    state={}if state is None else state
    output,receipt=prepare(source_root,freeze,resource_freeze,plan,reservation,application_root,application_capture,safari_root,safari_capture,provider_root,provider_capture,target,safari_input,safari_input_sha256,recipe,application_input,application_input_sha256)
    nonce=resources.secrets.token_hex(16)if stage_nonce is None else stage_nonce
    require(type(nonce)is str and re.fullmatch('[0-9a-f]{32}',nonce)is not None)
    name='containing-application-'+receipt['edition']+'-'+receipt['release']+'-'+nonce
    with resources.root_directory(output_parent,safe_ancestors=True)as parent:
        info=os.fstat(parent);require(info.st_uid==os.geteuid()and stat.S_IMODE(info.st_mode)==0o700 and resources.acl_safe(parent))
        state['candidate_path']=output_parent+'/'+name
        try:os.mkdir(name,0o700,dir_fd=parent)
        except FileExistsError:state.pop('candidate_path',None);raise
        root=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:
            for path,raw in sorted(output.items()):files._write(root,path,raw)
            files._check(root,output);resources.sync_directories(root)
            files._write(root,RECEIPT,resources.canonical(receipt)+b'\n')
            files._check(root,{**output,RECEIPT:resources.canonical(receipt)+b'\n'});resources.sync_directories(root);os.fsync(parent)
            if export_root is not None:export_bundle(export_root,output,receipt)
        finally:os.close(root)
    return state['candidate_path'],receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','native-freeze','resource-freeze','plan','reservation','application-root','application-capture','safari-root','safari-capture','provider-root','provider-capture','target','safari-input','safari-input-sha256','application-input','application-input-sha256','output-parent'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--stage-nonce');parser.add_argument('--export-root');parser.add_argument('--factory-recipe');args=parser.parse_args();state={}
    try:
        path,receipt=assemble(args.source,worker.config(args.native_freeze,True),worker.config(args.resource_freeze),worker.config(args.plan),worker.config(args.reservation),
            args.application_root,worker.config(args.application_capture),args.safari_root,worker.config(args.safari_capture),args.provider_root,worker.config(args.provider_capture),
            args.target,worker.config(args.safari_input),args.safari_input_sha256,args.output_parent,state,args.stage_nonce,args.export_root,None if args.factory_recipe is None else worker.config(args.factory_recipe),worker.config(args.application_input),args.application_input_sha256)
        print(json.dumps({'status':'unsigned_containing_application_assembled','path':path,'source_sha256':receipt['source_sha256'],**({'factory_recipe_sha256':receipt['factory_recipe_sha256']}if 'factory_recipe_sha256'in receipt else {}),'signed':False,'installable':False,'agent_pins_authenticated':False,'signing_authorized':False,'needs_trusted_parent_capture_after_sandbox_exit':True}))
    except BaseException:
        path=state.get('candidate_path');print(json.dumps({'status':'needs_validation'if path else'refused','path':path,'requires_reconciliation':bool(path),'transport_requires_reconciliation':bool(path and args.export_root),'signed':False,'installable':False,'agent_pins_authenticated':False,'signing_authorized':False}));raise SystemExit(3 if path else 2)


if __name__=='__main__':main()
