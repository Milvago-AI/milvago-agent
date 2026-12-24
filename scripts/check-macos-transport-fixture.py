"""Independent post-stop fixture check; no signing or host extraction."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('Use isolated Python inside the Linux verification sandbox')
import importlib.util,json,os,subprocess,tempfile
from pathlib import Path
HERE=Path(__file__).parent
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
fixture=module('post_stop_fixture',HERE/'test-build-macos-native.py')
verifier=module('post_stop_verifier',HERE/'verify-macos-native.py')
transport=os.environ['NATIVE_CAPTURED_ROOT']
if not os.statvfs(transport).f_flag&os.ST_RDONLY:raise RuntimeError('captured transport must be readonly')
record=verifier.worker.config(os.environ['NATIVE_EXPECTED_CAPTURE'])
role=os.environ.get('NATIVE_FIXTURE_ROLE','agent')
if role not in (*verifier.worker.ROLES,'review-bundle','application-bundle'):raise RuntimeError('unknown fixture role')
root,native,freeze,plan,reserve=fixture.settings()
input_format=os.environ.get('NATIVE_CAPTURE_FORMAT','worker-transport')
export_root=os.environ.get('NATIVE_ACCEPTED_EXPORT')
if input_format not in ('worker-transport','accepted-export'):raise RuntimeError('unknown capture format')
if role not in verifier.worker.ROLES and (input_format!='worker-transport' or export_root):raise RuntimeError('assembled bundles have a separate verifier')
accepted=None
recipe=None
prepared=None
application_args={}
if os.environ.get('NATIVE_PREPARED_CONTEXT'):
    if os.environ.get('NATIVE_RECIPE_PIPELINE')!='1':raise RuntimeError('prepared context requires recipe admission')
    context=module('post_stop_frozen_context',HERE/'macos-qualification-context.py')
    prepared=context.from_environment(root,native,role,fixture.TARGET)
    native,freeze,plan,reserve,recipe,_,application=(prepared[key]for key in context.DOCUMENTS)
    if application is not None:application_args={"application_input":application,"application_input_sha256":verifier.resources.sha(verifier.resources.canonical(application))}
    print('FROZEN_CONTEXT_USED:'+json.dumps({'context_sha256':verifier.resources.sha(context.encode(prepared)),'inputs':context.commitments(prepared),'recipe_expectations_approved':False}))
elif os.environ.get('NATIVE_RECIPE_PIPELINE')=='1':
    captured,profile,_=verifier.worker.source_context(root,native,freeze)
    recipe=verifier.worker.factory_recipe.describe(native,freeze,plan,reserve,profile,verifier.worker.factory_recipe.measure_tools())
if prepared is None and role in ('containing-app','application-bundle'):application_args=fixture.application_input_args()
if role=='application-bundle':
    bundle=module('post_stop_application_bundle',HERE/'verify-macos-application.py')
    binding=module('post_stop_application_pins',HERE/'test-build-macos-safari.py').pin_input(native,reserve)
    binding['pins']['agent_cdhashes']=['07'*20,'0b'*20]
    values,summary=bundle.verify(root,native,freeze,plan,reserve,transport,fixture.TARGET,record,binding,verifier.resources.sha(verifier.resources.canonical(binding)),recipe,**application_args)
elif role=='review-bundle':
    bundle=module('post_stop_bundle',HERE/'verify-macos-review.py')
    values,summary=bundle.verify(root,native,freeze,plan,reserve,transport,fixture.TARGET,record,recipe)
else:
    binding=None;binding_sha=None
    if role=='safari-extension':
        binding=prepared['safari_input']if prepared is not None else module('post_stop_safari_binding',HERE/'test-build-macos-safari.py').pin_input(native,reserve)
        binding_sha=verifier.resources.sha(verifier.resources.canonical(binding))
    inspect=verifier.verify_capture if input_format=='worker-transport' else verifier.verify_export_capture
    accepted=inspect(root,native,freeze,plan,reserve,transport,fixture.TARGET,record,role,binding,binding_sha,recipe,**application_args)
    values=dict(accepted.files());summary=accepted.summary()
    if export_root:
        with verifier.resources.root_directory(export_root,safe_ancestors=True)as output:
            exported=accepted.export(output,precreated=True)
        print('ACCEPTED_EXPORT:'+json.dumps(exported))
    if input_format=='accepted-export':
        print('ACCEPTED_EXPORT_REVERIFIED:'+json.dumps({'manifest_sha256':verifier.resources.sha(accepted.manifest_bytes()),'input_capture_files':len(record['files']),'signing_authorized':False,'source_provenance_verified':False,'installable':False}))
        manifest=verifier.resources.json_data(accepted.manifest_bytes(),verifier.MANIFEST_LIMIT)
        print('FULL_MANIFEST_REVERIFIED:'+json.dumps({'manifest_sha256':verifier.resources.sha(accepted.manifest_bytes()),'manifest_bytes':len(accepted.manifest_bytes()),
            'inputs':{key:manifest['inputs'].get(key)for key in ('native_freeze','resource_freeze','reservation','plan','factory_recipe','safari_input','application_input','capture_record')},
            'source_sha256':manifest['phase']['source_sha256'],'edition':manifest['phase']['edition'],'release':manifest['phase']['release'],'team_id':freeze['team_id'],
            'role':manifest['role'],'target':manifest['target'],'phase_recipe_sha256':manifest['phase'].get('factory_recipe_sha256'),
            'signed':manifest['signed'],'source_provenance_verified':manifest['source_provenance_verified'],'signing_authorized':manifest['signing_authorized'],'installable':manifest['installable']}))
if recipe is not None and role in ('review-bundle','application-bundle'):
    extra=(binding,verifier.resources.sha(verifier.resources.canonical(binding)))if role=='application-bundle'else()
    try:bundle.verify(root,native,freeze,plan,reserve,transport,fixture.TARGET,record,*extra,**application_args)
    except ValueError:pass
    else:raise AssertionError('recipe downgrade was accepted')
    with tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK'])as directory:
        args=[sys.executable,'-I','-B',str(bundle.__file__),'--source',root,'--target',fixture.TARGET,'--transport-root',transport]
        configs=[('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('capture-record',record),('factory-recipe',recipe)]
        if role=='application-bundle':
            configs.extend([('safari-input',binding),('application-input',application_args['application_input'])]);args.extend(['--safari-input-sha256',extra[1],'--application-input-sha256',application_args['application_input_sha256']])
        for name,value in configs:
            path=Path(directory)/(name+'.json');path.write_bytes(json.dumps(value,ensure_ascii=False).encode());path.chmod(0o600);args.extend(['--'+name,str(path)])
        result=subprocess.run(args,env={'PATH':os.environ['PATH']},capture_output=True,timeout=120)
        assert result.returncode==0,(result.stdout[-4096:],result.stderr[-4096:])
        cli=json.loads(result.stdout);assert cli.pop('status')in ('unsigned_review_bundle_transport_consistent','unsigned_containing_application_transport_consistent')
        assert cli==summary
    print('BUNDLE_RECIPE_CLI:'+json.dumps({'bundle':role,'factory_recipe_sha256':summary['factory_recipe_sha256'],'downgrade_refused':True,'signing_authorized':False}))
assert len(values)==len(summary['files']) and len(values)>2
assert summary['application'if role=='application-bundle'else'review'if role=='review-bundle'else verifier.worker.role_fact_key(role)]['sha256']==record['files']['agent.bin']['sha256']
assert all(summary[key]is False for key in ('signed','source_provenance_verified','source_to_signed_artifact_verified','installable','global_release_availability_verified','signing_authorized'))
print('POST_STOP_VERIFY:'+json.dumps(summary))
