"""Build the real containing-app Objective-C source in the isolated fixture."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import base64,copy,importlib.util,json,os,plistlib,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('application_build_fixture',HERE/'test-build-macos-native.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
worker=fixture.worker;b=worker.resources
spec=importlib.util.spec_from_file_location('application_transport',HERE/'verify-macos-native.py')
transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)


class ApplicationBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);base=Path(cls.saved.name)
        staging=base/'staging';staging.mkdir(mode=0o700);output=base/'output';output.mkdir(mode=0o700)
        root,native,freeze,plan,reserve=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze)
        cls.profile=worker.select_role_profile(captured,profile,native,'containing-app');cls.bundle=worker.application_bundle_root(cls.profile)
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(staging),freeze,plan,reserve)
        cls.candidate,cls.receipt=worker.build(root,native,freeze,plan,reserve,stage,str(output),fixture.TARGET,role='containing-app',**fixture.application_input_args())
        cls.binary=(Path(cls.candidate)/(cls.bundle+'MacOS/milvago-safari-app')).read_bytes()
        with b.root_directory(cls.candidate)as fd:files,_=worker.inventory(fd)
        cls.files={name:(Path(cls.candidate)/name).read_bytes()for name in files if name!=cls.bundle+'MacOS/milvago-safari-app'}
    @classmethod
    def tearDownClass(cls):cls.saved.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name);self.output=base/'out';self.output.mkdir(mode=0o700);self.resource=base/'resource';self.resource.mkdir(mode=0o700)
        self.carrier=base/'carrier';self.carrier.mkdir(mode=0o700)
        for name in ('agent.bin','resources.json'):(self.carrier/name).touch(mode=0o600)
    def stage(self,case='valid'):return fixture.NativeBuilder.stage(self,case)
    def record(self):
        files={name:{'bytes':(self.carrier/name).stat().st_size,'sha256':b.sha((self.carrier/name).read_bytes())}for name in ('agent.bin','resources.json')}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(value['bytes']for value in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def export(self,files=None):
        worker.export_bytes(str(self.carrier),self.binary,self.files if files is None else files,'containing-app');return self.record()
    def verify(self,record,role='containing-app'):return transport.verify(*fixture.settings(),str(self.carrier),fixture.TARGET,record,role,**fixture.application_input_args())
    def test_application_has_the_exact_edition_path_and_shared_agent_release(self):
        native=fixture.settings()[1];info=plistlib.loads(self.files[self.bundle+'Info.plist'])
        name='Community'if native['edition']=='community'else'Enterprise'
        self.assertEqual(self.bundle,'Application/Milvago '+name+'.app/Contents/')
        self.assertEqual(info['CFBundleIdentifier'],'ai.milvago.'+native['edition'])
        self.assertEqual(info['CFBundlePackageType'],'APPL');self.assertEqual(info['CFBundleVersion'],'9.99.1')
        self.assertEqual(info['CFBundleExecutable'],'milvago-safari-app');self.assertEqual(len(info),12)
        self.assertEqual(self.receipt['application']['kind'],'unsigned-containing-app-macho')
    def test_application_external_info_is_the_exact_embedded_info(self):
        native=fixture.settings()[1]
        raw=worker.artifact.application_bundle_info(self.binary,fixture.TARGET,worker.role_info(native,self.profile,'containing-app'),b)
        self.assertEqual(raw,self.files[self.bundle+'Info.plist'])
        self.assertEqual(plistlib.loads(raw)['CFBundleLocalizations'],['en','fr','es','pt-BR'])
    def test_application_links_the_actual_objective_c_class(self):
        path=Path(self.temp.name)/'app';path.write_bytes(self.binary)
        result=fixture.subprocess.run(['/clang/usr/lib/llvm-19/bin/llvm-nm','--defined-only','--extern-only','--just-symbol-name',str(path)],capture_output=True,timeout=15,env={'PATH':'/usr/bin:/bin','HOME':self.temp.name,'TMPDIR':self.temp.name,'LD_LIBRARY_PATH':'/clang/usr/lib/llvm-19/lib:/clang/usr/lib/aarch64-linux-gnu'})
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn(b'_OBJC_CLASS_$_MLVSafariApp',result.stdout.splitlines());self.assertIn(b'_main',result.stdout.splitlines())
        self.assertNotIn(b'_mlv_network_provider_run_v4',result.stdout.splitlines())
        for name in (b'_OBJC_CLASS_$_MLVActivationController',b'_OBJC_CLASS_$_MLVActivationIdentity',b'_mlv_activation_begin',b'_mlv_application_open',b'_mlv_identity_application_expected_open',b'_mlv_identity_application_expected_check',b'_mlv_identity_application_expected_close',b'_mlv_identity_application_installed_open',b'_mlv_identity_application_delivery_check',b'_mlv_identity_application_delivery_close',b'_mlv_application_expected_decode'):
            self.assertIn(name,result.stdout.splitlines())
    def test_application_identity_entitlements_are_exact_and_role_scoped(self):
        for edition in ('community','commercial'):
            for team in ('AAAAAAAAAA','BBBBBBBBBB'):
                expected={'com.apple.security.app-sandbox':True,'com.apple.developer.system-extension.install':True,
                    'com.apple.developer.networking.networkextension':['app-proxy-provider-systemextension'],
                    'com.apple.application-identifier':team+'.ai.milvago.'+edition,
                    'com.apple.security.application-groups':[team+'.ai.milvago.'+edition],
                    'com.apple.developer.team-identifier':team}
                self.assertEqual(b.activation_entitlements(team,edition),expected)
                altered=b.activation_entitlements(team,edition)
                altered['com.apple.developer.networking.networkextension'].append('packet-tunnel-provider')
                altered['com.apple.security.application-groups'].append('AAAAAAAAAA.ai.milvago.foreign')
                self.assertEqual(b.activation_entitlements(team,edition),expected)
                for key in expected:
                    mutant=dict(expected);del mutant[key]
                    with self.assertRaises(b.Refused):b.plist_data(plistlib.dumps(mutant),{},expected)
                for key,value in [('application-identifier',expected['com.apple.application-identifier']),('com.apple.security.network.client',True),('com.apple.security.app-sandbox',1),('com.apple.application-identifier',team+'.ai.milvago.'+edition+'.network-proxy')]:
                    mutant=dict(expected);mutant[key]=value
                    with self.assertRaises(b.Refused):b.plist_data(plistlib.dumps(mutant),{},expected)
                group=team+'.ai.milvago.'+edition
                for value in (group,[],[group,group],[group+'.browser'],[group+'.network-proxy'],
                              ['CCCCCCCCCC.ai.milvago.'+edition],[team+'.ai.milvago.*'],[b'PNG'],[True],[1]):
                    mutant=dict(expected);mutant['com.apple.security.application-groups']=value
                    with self.assertRaises(b.Refused):b.plist_data(plistlib.dumps(mutant),{},expected)
        for team in ('','AAAAAAAAA','aaaaaaaaaa',{'image':'bad'}):
            with self.assertRaises(b.Refused):b.activation_entitlements(team,'community')

    def test_application_is_partial_and_requests_only_its_activation_entitlements(self):
        self.assertEqual(plistlib.loads(self.files['Signing/containing-app.entitlements']),b.activation_entitlements(fixture.settings()[2]['team_id'],fixture.settings()[1]['edition']))
        for flag in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified','network_activation_qualified'):
            self.assertIs(self.receipt[flag],False)
        self.assertIs(self.receipt['network_activation_implemented'],True)
        self.assertIs(self.receipt['needs_safari_extension'],True);self.assertIs(self.receipt['needs_network_provider'],True)
        for path in ('PlugIns','Library/SystemExtensions'):self.assertFalse((Path(self.candidate)/self.bundle/path).exists())
    def test_application_transport_preserves_all_twelve_files(self):
        values,summary=self.verify(self.export());self.assertEqual(len(values),12)
        self.assertEqual(summary['application']['sha256'],b.sha(self.binary));self.assertNotIn('agent',summary)
        for language in ('en','fr','es','pt-BR'):
            self.assertIn(self.bundle+'Resources/'+language+'.lproj/Localizable.strings',values)
            self.assertIn(b'NSSystemExtensionUsageDescription',values[self.bundle+'Resources/'+language+'.lproj/InfoPlist.strings'])
    def test_application_cannot_be_reinterpreted_as_any_existing_role(self):
        record=self.export()
        for role in ('agent','code-verifier','review','network-provider'):
            with self.assertRaises(ValueError):self.verify(record,role)
    def test_application_changed_resources_and_extra_executables_are_refused(self):
        for path,raw in [(self.bundle+'Info.plist',b'<image/>'),(self.bundle+'Resources/fr.lproj/Localizable.strings',b'"image" = "text";'),('Signing/containing-app.entitlements',plistlib.dumps({'com.apple.security.network.client':True})),(self.bundle+'MacOS/extra',b'executable')]:
            files=dict(self.files);files[path]=raw;self.export(files)
            with self.assertRaises(ValueError):self.verify(self.record())
            for name in ('agent.bin','resources.json'):(self.carrier/name).write_bytes(b'')
    def test_application_profile_checks_endpoint_version_templates_and_entitlements(self):
        root,native,freeze,_,_=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze);prefix=profile['resource_root']+'/'if profile['resource_root']else''
        for path,raw in [(prefix+'packaging/macos/safari-app-Info.plist.in',b'<image/>'),(prefix+'packaging/macos/safari-app.entitlements',plistlib.dumps({'com.apple.security.network.client':True})),(prefix+'Cargo.toml',captured[prefix+'Cargo.toml'].replace(b'9.99.1',b'9.99.2'))]:
            changed=dict(captured);changed[path]=raw
            with self.assertRaises(ValueError):worker.select_role_profile(changed,profile,native,'containing-app')
        self.assertEqual(self.profile['agent_features'],[])
    def test_application_carrier_cannot_claim_signature_or_another_role(self):
        self.export();original=json.loads((self.carrier/'resources.json').read_bytes())
        for field,value in [('kind','unsigned-review-resource-carrier'),('schema',True)]:
            changed=copy.deepcopy(original);changed[field]=value;(self.carrier/'resources.json').write_bytes(b.canonical(changed))
            with self.assertRaises(ValueError):self.verify(self.record())
        changed=copy.deepcopy(original);receipt=copy.deepcopy(self.receipt);receipt['signed']=True
        changed['files']['UNSIGNED_CONTAINING_APP_PHASE.json']=base64.b64encode(b.canonical(receipt)+b'\n').decode();(self.carrier/'resources.json').write_bytes(b.canonical(changed))
        with self.assertRaises(ValueError):self.verify(self.record())
    def test_application_invalid_source_is_refused_before_candidate_creation(self):
        with self.assertRaises((ValueError,OSError)):worker.build(*self.stage('symlink'),str(self.output),fixture.TARGET,role='containing-app',**fixture.application_input_args())
        self.assertEqual(list(self.output.iterdir()),[])
    def test_application_compiler_failure_never_emits_completion_receipt(self):
        args=self.stage();state={};original=worker.command
        def fail_clang(arguments,*positional,**keyword):
            if arguments[0].endswith('/clang'):raise ValueError('synthetic compiler failure')
            return original(arguments,*positional,**keyword)
        with mock.patch.object(worker,'command',side_effect=fail_clang),self.assertRaises(ValueError):
            worker.build(*args,str(self.output),fixture.TARGET,state=state,role='containing-app',**fixture.application_input_args())
        self.assertIn('candidate_path',state);self.assertFalse((Path(state['candidate_path'])/'UNSIGNED_CONTAINING_APP_PHASE.json').exists())
    def test_application_cli_builds_real_ui_and_exports_the_closed_phase(self):
        root,native,freeze,plan,reserve,stage=self.stage();args=[sys.executable,'-I','-B',str(Path(root)/fixture.CFG['prefix']/'scripts/build-macos-native.py'),'--source',root,'--resource-stage',stage,'--output-parent',str(self.output),'--target',fixture.TARGET,'--role','containing-app','--stage-nonce',os.environ.get('NATIVE_STAGE_NONCE','c'*32)]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve)]:
            path=Path(self.temp.name)/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        pin_args=fixture.application_input_args();pin_path=Path(self.temp.name)/'application-input.json';pin_path.write_bytes(b.canonical(pin_args['application_input']));pin_path.chmod(0o600)
        args+=['--application-input',str(pin_path),'--application-input-sha256',pin_args['application_input_sha256']]
        if os.environ.get('APPLICATION_EXPORT_ROOT'):args+=['--export-root',os.environ['APPLICATION_EXPORT_ROOT']]
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=120)
        self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(json.loads(result.stdout)['status'],'unsigned_containing_app_phase_built')
        if os.environ.get('APPLICATION_EXPORT_ROOT'):
            with b.root_directory(os.environ['APPLICATION_EXPORT_ROOT'])as output:carriers={name:b.read_file(output,name,worker.ARTIFACT_LIMIT)for name in ('agent.bin','resources.json')}
            self.assertEqual(len(json.loads(carriers['resources.json'])['files']),11)
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in carriers.items()},'candidate_files':12,'source_provenance_verified':False}))

    def test_application_pin_input_is_independent_and_never_replaced_by_candidate_data(self):
        _,native,freeze,_,reserve=fixture.settings();args=fixture.application_input_args();value=args['application_input']
        context=worker.application_input_context(native,freeze,reserve,self.profile,'containing-app',fixture.TARGET,**args)
        self.assertEqual(context['bytes'],bytes.fromhex(value['section']['hex']));self.assertEqual(len(context['bytes']),128)
        for path,replacement in [(('target',),'other'),(('claim_sha256',),'00'*32),(('agent','bytes'),True),(('signing_authorized',),True),(('native_freeze_sha256',),'11'*32),(('agent','cdhash'),'55'*20),(('section','bytes'),True)]:
            changed=copy.deepcopy(value);at=changed
            for key in path[:-1]:at=at[key]
            at[path[-1]]=replacement
            with self.assertRaises(ValueError,msg=str(path)):worker.application_input_context(native,freeze,reserve,self.profile,'containing-app',fixture.TARGET,changed,b.sha(b.canonical(changed)))
        with self.assertRaises(ValueError):worker.application_input_context(native,freeze,reserve,self.profile,'containing-app',fixture.TARGET,None,None)
        with self.assertRaises(ValueError):worker.application_input_context(native,freeze,reserve,self.profile,'containing-app',fixture.TARGET,value,'11'*32)

    def test_application_root_pin_section_is_exact_readonly_and_not_a_bundle_leaf(self):
        native=fixture.settings()[1];team=fixture.settings()[2]['team_id'];args=fixture.application_input_args();expected=bytes.fromhex(args['application_input']['section']['hex'])
        inspect=lambda raw:worker.artifact.inspect_application_pins(raw,fixture.TARGET,worker.role_info(native,self.profile,'containing-app'),team,native['source_sha256'],expected,b)
        facts=inspect(self.binary);self.assertEqual(facts['compiled_root_agent_pins_sha256'],b.sha(expected));self.assertFalse(facts['root_agent_pin_authenticated'])
        struct=fixture.struct;cursor=32;found=[]
        for _ in range(struct.unpack_from('<I',self.binary,16)[0]):
            command,length=struct.unpack_from('<II',self.binary,cursor)
            if command==0x19:
                for index in range(struct.unpack_from('<I',self.binary,cursor+64)[0]):
                    start=cursor+72+index*80
                    if self.binary[start:start+16]==b'__mlv_rpins'+b'\0'*5:found.append((cursor,start,struct.unpack_from('<I',self.binary,start+48)[0]))
            cursor+=length
        self.assertEqual(len(found),1);segment,section,offset=found[0];self.assertEqual(self.binary[offset:offset+128],expected)
        for index in (offset,offset+92,offset+127,section):
            changed=bytearray(self.binary);changed[index]^=1
            with self.assertRaises(ValueError):inspect(bytes(changed))
        changed=bytearray(self.binary);struct.pack_into('<I',changed,segment+56,7)
        with self.assertRaises(ValueError):inspect(bytes(changed))
        changed=bytearray(self.binary);struct.pack_into('<Q',changed,segment+32,1)
        with self.assertRaises(ValueError):inspect(bytes(changed))
        changed=bytearray(self.binary);struct.pack_into('<I',changed,segment+68,1)
        with self.assertRaises(ValueError):inspect(bytes(changed))
        self.assertEqual(inspect(self.binary)['compiled_root_agent_pins_sha256'],b.sha(expected))
        self.assertFalse(any(name.endswith('application-root-pins.frame')for name in self.files))


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ApplicationBuilder);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('APPLICATION_BUILD_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
