"""Unsigned composite app fixtures; source and pins remain synthetic qualification inputs."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import copy,importlib.util,json,os,plistlib,shutil,stat,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
sf=module('app_assembly_safari_fixture','test-build-macos-safari.py');fixture=sf.fixture
assembly=module('app_assembly','assemble-macos-application.py');worker=assembly.worker;b=assembly.resources


class ApplicationAssembly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);cls.roles={}
        root,native,freeze,plan,reserve=fixture.settings();cls.binding=sf.pin_input(native,reserve);cls.binding['pins']['agent_cdhashes']=['07'*20,'0b'*20];cls.binding_sha=b.sha(b.canonical(cls.binding))
        captured,profile,_=worker.source_context(root,native,freeze)
        for role in assembly.ROLES:
            base=Path(cls.saved.name)/role;base.mkdir(mode=0o700);stage_root=base/'resources';stage_root.mkdir(mode=0o700);out=base/'output';out.mkdir(mode=0o700)
            stage,_=b.assemble(fixture.RESOURCE_ROOT,str(stage_root),freeze,plan,reserve)
            extra={'safari_input':cls.binding,'safari_input_sha256':cls.binding_sha}if role=='safari-extension'else fixture.application_input_args()if role=='containing-app'else{}
            candidate,receipt=worker.build(root,native,freeze,plan,reserve,stage,str(out),fixture.TARGET,role=role,**extra)
            selected=worker.select_role_profile(captured,profile,native,role);binary,_,_=worker.role_paths(selected,fixture.TARGET,role)
            with b.root_directory(candidate)as fd:files,_=worker.inventory(fd)
            cls.roles[role]={'receipt':receipt,'binary':(Path(candidate)/binary).read_bytes(),'files':{name:(Path(candidate)/name).read_bytes()for name in files if name!=binary}}
    @classmethod
    def tearDownClass(cls):cls.saved.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);self.output=self.base/'output';self.output.mkdir(mode=0o700);self.carriers={};self.captures={}
        for role in assembly.ROLES:
            root=self.base/role;root.mkdir(mode=0o700)
            for name in assembly.transport.FILES:(root/name).touch(mode=0o600)
            worker.export_bytes(str(root),self.roles[role]['binary'],self.roles[role]['files'],role)
            self.carriers[role]=root;self.captures[role]=self.record(role)
    def record(self,role):
        files={name:{'bytes':(self.carriers[role]/name).stat().st_size,'sha256':b.sha((self.carriers[role]/name).read_bytes())}for name in assembly.transport.FILES}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(value['bytes']for value in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def args(self):
        return (*fixture.settings(),*[value for role in assembly.ROLES for value in (str(self.carriers[role]),self.captures[role])],fixture.TARGET,self.binding,self.binding_sha)
    def build(self,**kwargs):
        options=fixture.application_input_args();options.update(kwargs);return assembly.assemble(*self.args(),str(self.output),**options)
    def test_composite_assembly_places_all_three_binaries_in_the_fixed_app(self):
        path,receipt=self.build();app,safari,provider=assembly.roots(fixture.settings()[1]['edition'])
        for role,name in [('containing-app',app+'MacOS/milvago-safari-app'),('safari-extension',safari+'MacOS/milvago-safari-extension'),('network-provider',provider+'MacOS/milvago-network-proxy')]:
            self.assertEqual((Path(path)/name).read_bytes(),self.roles[role]['binary'])
        with b.root_directory(path)as fd:files,_=worker.inventory(fd)
        self.assertEqual(len(files),57);self.assertEqual(files,set(receipt['files'])|{assembly.RECEIPT})
    def test_provider_pins_are_derived_from_the_same_canonical_safari_input(self):
        path,receipt=self.build();_,_,provider=assembly.roots(fixture.settings()[1]['edition'])
        raw=(Path(path)/(provider+'Resources/milvago-agent-pins.json')).read_bytes();value=json.loads(raw);pins=self.binding['pins']
        self.assertEqual(value,{'schema':1,'edition':pins['edition'],'release':pins['release'],'team_id':pins['team_id'],'agent':{'cdhashes':pins['agent_cdhashes']}})
        self.assertEqual(receipt['provider_pins_sha256'],b.sha(raw));self.assertEqual(receipt['compiled_agent_pins_sha256'],b.sha(b.canonical(pins)))
    def test_selected_app_pin_must_belong_to_the_children_union(self):
        root,native,freeze,_,reserve=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze)
        phases={};summaries={}
        for role in assembly.ROLES:
            selected=worker.select_role_profile(captured,profile,native,role);binary,_,_=worker.role_paths(selected,fixture.TARGET,role)
            phases[role]={**self.roles[role]['files'],binary:self.roles[role]['binary']};summaries[role]=self.roles[role]['receipt']
        safari=worker.safari_input_context(native,freeze,reserve,profile,'safari-extension',self.binding,self.binding_sha)
        args=fixture.application_input_args();app=worker.application_input_context(native,freeze,reserve,profile,'containing-app',fixture.TARGET,**args)
        assembly.compose(native,reserve,fixture.TARGET,phases,summaries,self.captures,safari,app)
        changed=copy.deepcopy(args['application_input']);changed['agent']['cdhash']='55'*20
        frame=bytearray.fromhex(changed['section']['hex']);frame[92:112]=b'\x55'*20;changed['section']['hex']=bytes(frame).hex()
        foreign=worker.application_input_context(native,freeze,reserve,profile,'containing-app',fixture.TARGET,changed,b.sha(b.canonical(changed)))
        with self.assertRaises(ValueError):assembly.compose(native,reserve,fixture.TARGET,phases,summaries,self.captures,safari,foreign)
    def test_role_entitlements_remain_separate_and_activation_is_not_claimed(self):
        path,receipt=self.build()
        self.assertEqual(plistlib.loads((Path(path)/'Signing/containing-app.entitlements').read_bytes()),worker.resources.activation_entitlements(fixture.settings()[2]['team_id'],fixture.settings()[1]['edition']))
        self.assertEqual(len(list((Path(path)/'Signing').iterdir())),3)
        for name in ('signed','installable','agent_pins_authenticated','network_activation_qualified','source_provenance_verified','source_to_signed_artifact_verified','global_release_availability_verified','signing_authorized'):self.assertIs(receipt[name],False)
        self.assertTrue(receipt['needs_authenticated_agent_pins'])
    def test_output_is_private_and_has_no_preexisting_signature(self):
        path,_=self.build()
        for file in Path(path).rglob('*'):self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o700 if file.is_dir()else 0o600)
        self.assertFalse(any(file.name=='_CodeSignature'for file in Path(path).rglob('*')))
    def test_swapped_role_roots_and_capture_records_are_refused_before_writing(self):
        args=list(self.args());args[5],args[7]=args[7],args[5];args[6],args[8]=args[8],args[6]
        with self.assertRaises(ValueError):assembly.assemble(*args,str(self.output),**fixture.application_input_args())
        args=list(self.args());args[6],args[8]=args[8],args[6]
        with self.assertRaises(ValueError):assembly.assemble(*args,str(self.output),**fixture.application_input_args())
        self.assertEqual(list(self.output.iterdir()),[])
    def test_changed_expected_input_reaches_the_binary_pin_check(self):
        args=list(self.args());binding=copy.deepcopy(self.binding);binding['pins']['agent_cdhashes']=['08'*20];args[-2]=binding;args[-1]=b.sha(b.canonical(binding))
        with self.assertRaises(ValueError):assembly.assemble(*args,str(self.output),**fixture.application_input_args())
        self.assertEqual(list(self.output.iterdir()),[])
    def test_changed_reservation_or_target_cannot_be_assembled(self):
        for index in (4,11):
            args=list(self.args())
            if index==4:args[index]['release']='9.99.2'
            else:args[index]='x86_64-apple-darwin'if fixture.TARGET.startswith('aarch64')else'aarch64-apple-darwin'
            with self.assertRaises(ValueError):assembly.assemble(*args,str(self.output),**fixture.application_input_args())
        self.assertEqual(list(self.output.iterdir()),[])
    def test_extra_files_in_a_role_transport_are_refused(self):
        (self.carriers['network-provider']/'extra').touch()
        with self.assertRaises(ValueError):self.build()
        self.assertEqual(list(self.output.iterdir()),[])
    def test_existing_stage_is_never_overwritten(self):
        nonce='e'*32;path,_=self.build(stage_nonce=nonce);receipt=(Path(path)/assembly.RECEIPT).read_bytes();state={}
        with self.assertRaises(FileExistsError):self.build(stage_nonce=nonce,state=state)
        self.assertNotIn('candidate_path',state);self.assertEqual((Path(path)/assembly.RECEIPT).read_bytes(),receipt)
    def test_symlinked_output_parent_is_not_followed(self):
        alias=self.base/'alias';alias.symlink_to(self.output,target_is_directory=True)
        with self.assertRaises((ValueError,OSError)):assembly.assemble(*self.args(),str(alias),**fixture.application_input_args())
        self.assertEqual(list(self.output.iterdir()),[])
    def test_partial_write_never_produces_a_completion_receipt(self):
        state={};original=assembly.files._write;calls=0
        def failing(*args):
            nonlocal calls
            calls+=1
            if calls==2:raise OSError('synthetic write failure')
            return original(*args)
        with mock.patch.object(assembly.files,'_write',side_effect=failing),self.assertRaises(OSError):self.build(state=state)
        self.assertIn('candidate_path',state);self.assertFalse((Path(state['candidate_path'])/assembly.RECEIPT).exists())
    def test_verified_bytes_survive_removal_of_the_original_transports(self):
        output,receipt=assembly.prepare(*self.args(),**fixture.application_input_args())
        for root in self.carriers.values():shutil.rmtree(root)
        self.assertEqual(len(output),56);self.assertEqual(output[assembly.primary(fixture.settings()[1]['edition'])],self.roles['containing-app']['binary'])
        self.assertFalse(receipt['signing_authorized'])
    def test_nonprivate_output_is_refused_without_repair(self):
        self.output.chmod(0o755)
        with self.assertRaises(ValueError):self.build()
        self.assertEqual(self.output.stat().st_mode&0o777,0o755)
    def test_export_bounds_are_enforced_before_any_transport_write(self):
        output,receipt=assembly.prepare(*self.args(),**fixture.application_input_args());exports=self.base/'exports';exports.mkdir(mode=0o700)
        for name in assembly.transport.FILES:(exports/name).touch(mode=0o600)
        with mock.patch.object(worker,'ARTIFACT_LIMIT',1),self.assertRaises(ValueError):assembly.export_bundle(str(exports),output,receipt)
        self.assertTrue(all((exports/name).stat().st_size==0 for name in assembly.transport.FILES))
    def test_cli_assembles_the_fixed_bundle_and_exports_it(self):
        root,native,freeze,plan,reserve=fixture.settings();args=[sys.executable,'-I','-B',str(HERE/'assemble-macos-application.py'),'--source',root,'--target',fixture.TARGET,'--output-parent',str(self.output),'--safari-input-sha256',self.binding_sha]
        for role,prefix in [('containing-app','application'),('safari-extension','safari'),('network-provider','provider')]:
            args+=['--'+prefix+'-root',str(self.carriers[role])];path=self.base/(prefix+'-capture.json');path.write_bytes(b.canonical(self.captures[role]));path.chmod(0o600);args+=['--'+prefix+'-capture',str(path)]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('safari-input',self.binding)]:
            path=self.base/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        if os.environ.get('APPLICATION_BUNDLE_EXPORT_ROOT'):args+=['--export-root',os.environ['APPLICATION_BUNDLE_EXPORT_ROOT']]
        app_args=fixture.application_input_args();app_path=self.base/'application-input.json';app_path.write_bytes(b.canonical(app_args['application_input']));app_path.chmod(0o600)
        args+=['--application-input',str(app_path),'--application-input-sha256',app_args['application_input_sha256']]
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(json.loads(result.stdout)['status'],'unsigned_containing_application_assembled')
        if os.environ.get('APPLICATION_BUNDLE_EXPORT_ROOT'):
            with b.root_directory(os.environ['APPLICATION_BUNDLE_EXPORT_ROOT'])as fd:values={name:b.read_file(fd,name,worker.ARTIFACT_LIMIT)for name in assembly.transport.FILES}
            self.assertEqual(len(json.loads(values['resources.json'])['files']),56)
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in values.items()},'candidate_files':len(json.loads(values['resources.json'])['files'])+1,'source_provenance_verified':False}))


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ApplicationAssembly);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('APPLICATION_ASSEMBLY_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
