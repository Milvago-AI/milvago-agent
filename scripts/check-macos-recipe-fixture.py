"""Benign unsigned qualification flow with explicitly UNAPPROVED recipe pins.

This fixture measures the current mounts to make expectations for a test only.
Production admission never regenerates approved expectations this way.
"""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):raise SystemExit('isolated Linux OS sandbox required')
import importlib.util,json,os,subprocess,tempfile
from pathlib import Path
HERE=Path(__file__).parent

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
fixture=module('recipe_pipeline_fixture',HERE/'test-build-macos-native.py');worker=fixture.worker;b=worker.resources
role=os.environ['NATIVE_FIXTURE_ROLE']
if role not in (*worker.ROLES,'review-bundle','application-bundle'):raise RuntimeError('unknown unsigned fixture role')
root,native,freeze,plan,reserve=fixture.settings()
binding=binding_sha=None
application_args={}
if os.environ.get('NATIVE_PREPARED_CONTEXT'):
    context=module('recipe_pipeline_context',HERE/'macos-qualification-context.py')
    prepared=context.from_environment(root,native,role,fixture.TARGET)
    native,freeze,plan,reserve,recipe,binding,application=(prepared[key]for key in context.DOCUMENTS)
    if application is not None:application_args={"application_input":application,"application_input_sha256":b.sha(b.canonical(application))}
    binding_sha=None if binding is None else b.sha(b.canonical(binding))
    print('FROZEN_CONTEXT_USED:'+json.dumps({'context_sha256':b.sha(context.encode(prepared)),'inputs':context.commitments(prepared),'recipe_expectations_approved':False}))
else:
    captured,profile,_=worker.source_context(root,native,freeze)
    # Legacy qualification-only expectations, never an approved release recipe.
    recipe=worker.factory_recipe.describe(native,freeze,plan,reserve,profile,worker.factory_recipe.measure_tools())
    if role in ('safari-extension','application-bundle'):
        binding=module('recipe_pipeline_pins',HERE/'test-build-macos-safari.py').pin_input(native,reserve)
        if role=='application-bundle':binding['pins']['agent_cdhashes']=['07'*20,'0b'*20]
        binding_sha=b.sha(b.canonical(binding))
    if role in ('containing-app','application-bundle'):application_args=fixture.application_input_args()
with tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK'])as temp:
    base=Path(temp);stages=base/'stages';stages.mkdir(mode=0o700);output=base/'output';output.mkdir(mode=0o700)
    stage,_=b.assemble(fixture.RESOURCE_ROOT,str(stages),freeze,plan,reserve)
    if role in worker.ROLES:
        candidate,receipt=worker.build(root,native,freeze,plan,reserve,stage,str(output),fixture.TARGET,
            stage_nonce=os.environ['NATIVE_STAGE_NONCE'],export_root=os.environ['RECIPE_EXPORT_ROOT'],role=role,
            safari_input=binding,safari_input_sha256=binding_sha,recipe=recipe,**application_args)
    else:
        kind='review'if role=='review-bundle'else'application'
        assembly=module('recipe_pipeline_bundle',HERE/('assemble-macos-'+kind+'.py'))
        roles=('review','code-verifier')if kind=='review'else assembly.ROLES
        args=[sys.executable,'-I','-B',str(HERE/('assemble-macos-'+kind+'.py')),'--source',root,'--target',fixture.TARGET,
            '--output-parent',str(output),'--export-root',os.environ['RECIPE_EXPORT_ROOT'],'--stage-nonce',os.environ['NATIVE_STAGE_NONCE']]
        def config(name,value):
            path=base/(name+'.json');path.write_bytes(json.dumps(value,ensure_ascii=False).encode());path.chmod(0o600);args.extend(['--'+name,str(path)])
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('factory-recipe',recipe)]:config(name,value)
        labels={'review':'review','code-verifier':'verifier','containing-app':'application','safari-extension':'safari','network-provider':'provider'}
        for selected in roles:
            extra={'safari_input':binding,'safari_input_sha256':binding_sha}if selected=='safari-extension'else{}
            if selected=='containing-app':extra=application_args
            phase,_=worker.build(root,native,freeze,plan,reserve,stage,str(output),fixture.TARGET,role=selected,recipe=recipe,**extra)
            selected_profile=worker.select_role_profile(captured,profile,native,selected);binary,_,_=worker.role_paths(selected_profile,fixture.TARGET,selected)
            with b.root_directory(phase)as directory:
                names,_=worker.inventory(directory);executable=b.read_file(directory,binary,worker.ARTIFACT_LIMIT)
                files={name:b.read_file(directory,name,2*1024*1024)for name in names-{binary}}
            carrier=base/selected;carrier.mkdir(mode=0o700)
            for name in ('agent.bin','resources.json'):(carrier/name).touch(mode=0o600)
            worker.export_bytes(str(carrier),executable,files,selected)
            rows={name:{'bytes':len(raw),'sha256':b.sha(raw)}for name in ('agent.bin','resources.json')for raw in [(carrier/name).read_bytes()]}
            record={'kind':'post-sandbox-byte-capture','files':rows,'bytes':sum(row['bytes']for row in rows.values()),'signed':False,'source_provenance_verified':False,'installable':False}
            # Scratch-local phase records are synthetic expectations. Only the
            # final bundle is captured by the parent after this sandbox exits.
            label=labels[selected];args.extend(['--'+label+'-root',str(carrier)]);config(label+'-capture',record)
        if kind=='application':
            config('safari-input',binding);args.extend(['--safari-input-sha256',binding_sha])
            config('application-input',application_args['application_input']);args.extend(['--application-input-sha256',application_args['application_input_sha256']])
        result=subprocess.run(args,env={'PATH':os.environ['PATH']},capture_output=True,timeout=300)
        assert result.returncode==0,(result.stdout[-4096:],result.stderr[-4096:])
        summary=json.loads(result.stdout);assert summary['factory_recipe_sha256']==b.sha(b.canonical(recipe))
        assert summary['signed']is False and summary['installable']is False
        candidate=summary['path']
        with b.root_directory(candidate)as directory:receipt=b.json_data(b.read_file(directory,assembly.RECEIPT,65536))
    with b.root_directory(candidate)as directory:files,_=worker.inventory(directory)
    with b.root_directory(os.environ['RECIPE_EXPORT_ROOT'])as directory:
        values={name:b.read_file(directory,name,worker.ARTIFACT_LIMIT)for name in ('agent.bin','resources.json')}
    checksum=b.sha(b.canonical(recipe))
    assert receipt['factory_recipe_sha256']==checksum and receipt['source_sha256']==native['source_sha256']
    assert all(receipt[key]is False for key in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified'))
    print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in values.items()},'candidate_files':len(files),'source_provenance_verified':False}))
    print('FIXTURE_RECIPE:'+json.dumps({'factory_recipe_sha256':checksum,'role':role,'target':fixture.TARGET,'source_sha256':native['source_sha256'],'recipe_expectations_approved':False,'image_identity_observed':False}))
