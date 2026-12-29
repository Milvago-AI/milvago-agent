"""Real Safari source compilation with synthetic, explicitly unauthenticated pins."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import base64,copy,importlib.util,json,os,plistlib,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('safari_build_fixture',HERE/'test-build-macos-native.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
worker=fixture.worker;b=worker.resources
spec=importlib.util.spec_from_file_location('safari_build_transport',HERE/'verify-macos-native.py')
transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)
BUNDLE='Safari/Milvago Safari.appex/Contents/'


def pin_input(native,reserve):
    return {'schema':1,'kind':'safari-agent-pin-input','reservation_sha256':b.sha(b.canonical(reserve)),
        'native_source_sha256':native['source_sha256'],'pins':{'schema':1,'edition':native['edition'],'release':native['release'],
        'team_id':'AAAAAAAAAA','agent_cdhashes':['07'*20]}}


class SafariBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);base=Path(cls.saved.name)
        staging=base/'staging';staging.mkdir(mode=0o700);output=base/'output';output.mkdir(mode=0o700)
        root,native,freeze,plan,reserve=fixture.settings();cls.binding=pin_input(native,reserve);cls.binding_sha=b.sha(b.canonical(cls.binding))
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(staging),freeze,plan,reserve)
        cls.candidate,cls.receipt=worker.build(root,native,freeze,plan,reserve,stage,str(output),fixture.TARGET,role='safari-extension',safari_input=cls.binding,safari_input_sha256=cls.binding_sha)
        cls.binary=(Path(cls.candidate)/(BUNDLE+'MacOS/milvago-safari-extension')).read_bytes()
        with b.root_directory(cls.candidate)as fd:files,_=worker.inventory(fd)
        cls.files={name:(Path(cls.candidate)/name).read_bytes()for name in files if name!=BUNDLE+'MacOS/milvago-safari-extension'}
    @classmethod
    def tearDownClass(cls):cls.saved.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name);self.output=base/'out';self.output.mkdir(mode=0o700);self.resource=base/'resource';self.resource.mkdir(mode=0o700)
        self.carrier=base/'carrier';self.carrier.mkdir(mode=0o700)
        for name in ('agent.bin','resources.json'):(self.carrier/name).touch(mode=0o600)
    def stage(self,case='valid'):return fixture.NativeBuilder.stage(self,case)
    def build(self,args=None,binding=None,digest=None,role='safari-extension'):
        return worker.build(*(self.stage()if args is None else args),str(self.output),fixture.TARGET,role=role,
            safari_input=self.binding if binding is None else binding,safari_input_sha256=self.binding_sha if digest is None else digest)
    def record(self):
        files={name:{'bytes':(self.carrier/name).stat().st_size,'sha256':b.sha((self.carrier/name).read_bytes())}for name in ('agent.bin','resources.json')}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(value['bytes']for value in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def export(self,files=None):
        worker.export_bytes(str(self.carrier),self.binary,self.files if files is None else files,'safari-extension');return self.record()
    def verify(self,record,role='safari-extension',binding=None,digest=None):
        return transport.verify(*fixture.settings(),str(self.carrier),fixture.TARGET,record,role,
            self.binding if binding is None else binding,self.binding_sha if digest is None else digest)
    def test_safari_role_metadata_uses_the_shared_agent_release(self):
        native=fixture.settings()[1];info=plistlib.loads(self.files[BUNDLE+'Info.plist'])
        self.assertEqual(info['CFBundleIdentifier'],'ai.milvago.'+native['edition']+'.safari-extension')
        self.assertEqual(info['CFBundleVersion'],'9.99.1');self.assertEqual(info['CFBundlePackageType'],'XPC!')
        self.assertEqual(info['NSExtension']['NSExtensionPrincipalClass'],'MLVSafariRequestHandler')
        self.assertEqual(self.receipt['kind'],'unsigned-safari-extension-phase')
    def test_safari_compiled_input_and_external_info_are_exact(self):
        native=fixture.settings()[1];captured,profile,_=worker.source_context(fixture.ROOT,native,fixture.settings()[2])
        profile=worker.select_role_profile(captured,profile,native,'safari-extension');info=worker.role_info(native,profile,'safari-extension')
        expected=b.canonical(self.binding['pins'])
        facts=worker.artifact.inspect_safari_pins(self.binary,fixture.TARGET,info,'AAAAAAAAAA',expected,b)
        self.assertEqual(facts['compiled_agent_pins_sha256'],b.sha(expected))
        self.assertEqual(worker.artifact.safari_bundle_info(self.binary,fixture.TARGET,info,b),self.files[BUNDLE+'Info.plist'])
    def test_safari_complete_resource_inventory_and_entitlements(self):
        self.assertEqual(set(self.files),{BUNDLE+'Info.plist',BUNDLE+'Resources/manifest.json',*[BUNDLE+'Resources/'+name for name in b.ASSETS],'Signing/safari-extension.entitlements','UNSIGNED_SAFARI_EXTENSION_PHASE.json'})
        expected={'com.apple.security.app-sandbox':True,'com.apple.security.application-groups':['AAAAAAAAAA.ai.milvago.'+fixture.settings()[1]['edition']+'.browser']}
        self.assertEqual(plistlib.loads(self.files['Signing/safari-extension.entitlements']),expected)
        for key,value in [('com.apple.application-identifier','AAAAAAAAAA.ai.milvago.'+fixture.settings()[1]['edition']+'.safari-extension'),('com.apple.developer.team-identifier','AAAAAAAAAA'),('application-identifier','AAAAAAAAAA.ai.milvago.'+fixture.settings()[1]['edition']+'.safari-extension')]:
            mutant=dict(expected);mutant[key]=value
            with self.assertRaises(b.Refused):b.plist_data(plistlib.dumps(mutant),{},expected)
        self.assertEqual(len(self.files)+1,38)
    def test_safari_input_is_never_treated_as_authenticated(self):
        for flag in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified','agent_pins_authenticated'):self.assertIs(self.receipt[flag],False)
        self.assertIs(self.receipt['needs_authenticated_agent_pins'],True)
        self.assertEqual(self.receipt['safari_input_sha256'],self.binding_sha)
        self.assertEqual(self.receipt['compiled_agent_pins_sha256'],b.sha(b.canonical(self.binding['pins'])))
    def test_safari_missing_inputs_refuse_before_candidate_creation(self):
        args=self.stage()
        for binding,digest in [(None,None),(self.binding,None),(None,self.binding_sha)]:
            with self.assertRaises(ValueError):worker.build(*args,str(self.output),fixture.TARGET,role='safari-extension',safari_input=binding,safari_input_sha256=digest)
        self.assertEqual(list(self.output.iterdir()),[])
    def test_safari_binding_hash_and_resource_reservation_are_independent_inputs(self):
        args=self.stage()
        for field,value in [('schema',True),('kind','other'),('reservation_sha256','0'*64),('native_source_sha256','0'*64)]:
            binding=copy.deepcopy(self.binding);binding[field]=value
            with self.assertRaises(ValueError):self.build(args,binding,b.sha(b.canonical(binding)))
        binding=copy.deepcopy(self.binding);binding['extra']=True
        with self.assertRaises(ValueError):self.build(args,binding,b.sha(b.canonical(binding)))
        with self.assertRaises(ValueError):self.build(args,digest='f'*64)
        self.assertEqual(list(self.output.iterdir()),[])
    def test_safari_pin_context_must_match_frozen_edition_release_and_team(self):
        args=self.stage()
        for field,value in [('schema',False),('edition','foreign'),('release','9.99.2'),('team_id','BBBBBBBBBB'),('agent_cdhashes',['0'*40]),('agent_cdhashes',['07'*20,'07'*20])]:
            binding=copy.deepcopy(self.binding);binding['pins'][field]=value
            with self.assertRaises(ValueError):self.build(args,binding,b.sha(b.canonical(binding)))
        self.assertEqual(list(self.output.iterdir()),[])
    def test_safari_changed_pin_set_cannot_reuse_the_expected_binding_hash(self):
        binding=copy.deepcopy(self.binding);binding['pins']['agent_cdhashes']=['08'*20]
        self.assertNotEqual(b.sha(b.canonical(binding)),self.binding_sha)
        with self.assertRaises(ValueError):self.build(binding=binding)
        record=self.export()
        with self.assertRaises(ValueError):self.verify(record,binding=binding)
        with self.assertRaises(ValueError):self.verify(record,binding=binding,digest=b.sha(b.canonical(binding)))
    def test_safari_complete_transport_verifies_all_files(self):
        values,summary=self.verify(self.export());self.assertEqual(len(values),38)
        self.assertEqual(summary['safari']['sha256'],b.sha(self.binary));self.assertEqual(summary['safari_input_sha256'],self.binding_sha)
        self.assertIs(summary['agent_pins_authenticated'],False)
    def test_safari_cannot_be_reinterpreted_as_any_other_role(self):
        record=self.export()
        for role in ('agent','code-verifier','review','network-provider','containing-app'):
            with self.assertRaises(ValueError):transport.verify(*fixture.settings(),str(self.carrier),fixture.TARGET,record,role)
    def test_safari_changed_resources_or_extra_executables_are_refused(self):
        for path,raw in [(BUNDLE+'Resources/manifest.json',b'{}'),(BUNDLE+'Resources/safari-entry.js',b'foreign bytes'),(BUNDLE+'Info.plist',b'<image/>'),(BUNDLE+'MacOS/extra',b'extra')]:
            files=dict(self.files);files[path]=raw;self.export(files)
            with self.assertRaises(ValueError):self.verify(self.record())
            for name in ('agent.bin','resources.json'):(self.carrier/name).write_bytes(b'')
    def test_safari_receipt_cannot_claim_new_pins_or_authentication(self):
        for field,value in [('safari_input_sha256','f'*64),('compiled_agent_pins_sha256','f'*64),('agent_pins_authenticated',True)]:
            files=dict(self.files);receipt=copy.deepcopy(self.receipt);receipt[field]=value;files['UNSIGNED_SAFARI_EXTENSION_PHASE.json']=b.canonical(receipt)+b'\n';self.export(files)
            with self.assertRaises(ValueError):self.verify(self.record())
            for name in ('agent.bin','resources.json'):(self.carrier/name).write_bytes(b'')
    def test_safari_pin_inputs_are_refused_by_other_build_roles(self):
        args=self.stage()
        for role in ('agent','code-verifier','review','network-provider','containing-app'):
            with self.assertRaises(ValueError):self.build(args,role=role)
        self.assertEqual(list(self.output.iterdir()),[])
    def test_safari_cli_builds_real_sources_and_exports_complete_appex(self):
        root,native,freeze,plan,reserve,stage=self.stage();args=[sys.executable,'-I','-B',str(Path(root)/fixture.CFG['prefix']/'scripts/build-macos-native.py'),'--source',root,'--resource-stage',stage,'--output-parent',str(self.output),'--target',fixture.TARGET,'--role','safari-extension','--stage-nonce',os.environ.get('NATIVE_STAGE_NONCE','d'*32),'--safari-input-sha256',self.binding_sha]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('safari-input',self.binding)]:
            path=Path(self.temp.name)/(name+'.json');path.write_bytes(b.canonical(value)if name=='safari-input'else json.dumps(value,ensure_ascii=False).encode());path.chmod(0o600);args+=['--'+name,str(path)]
        if os.environ.get('SAFARI_EXPORT_ROOT'):args+=['--export-root',os.environ['SAFARI_EXPORT_ROOT']]
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=240)
        self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(json.loads(result.stdout)['status'],'unsigned_safari_extension_phase_built')
        if os.environ.get('SAFARI_EXPORT_ROOT'):
            with b.root_directory(os.environ['SAFARI_EXPORT_ROOT'])as output:carriers={name:b.read_file(output,name,worker.ARTIFACT_LIMIT)for name in ('agent.bin','resources.json')}
            self.assertEqual(set(json.loads(carriers['resources.json'])['files']),set(self.files))
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in carriers.items()},'candidate_files':len(self.files)+1,'source_provenance_verified':False}))


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(SafariBuilder);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('SAFARI_BUILD_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
