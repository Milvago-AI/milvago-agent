"""Unsigned network-provider factory fixtures; not installed native routing."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import base64,copy,importlib.util,json,os,plistlib,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('provider_build_fixture',HERE/'test-build-macos-native.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
worker=fixture.worker;b=worker.resources
spec=importlib.util.spec_from_file_location('provider_transport',HERE/'verify-macos-native.py')
transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)


class ProviderBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);base=Path(cls.saved.name)
        staging=base/'staging';staging.mkdir(mode=0o700);output=base/'output';output.mkdir(mode=0o700)
        root,native,freeze,plan,reserve=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze)
        cls.profile=worker.select_role_profile(captured,profile,native,'network-provider');cls.bundle=worker.provider_bundle_root(cls.profile)
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(staging),freeze,plan,reserve)
        cls.candidate,cls.receipt=worker.build(root,native,freeze,plan,reserve,stage,str(output),fixture.TARGET,role='network-provider')
        cls.binary=(Path(cls.candidate)/(cls.bundle+'MacOS/milvago-network-proxy')).read_bytes()
        with b.root_directory(cls.candidate)as fd:files,_=worker.inventory(fd)
        cls.files={name:(Path(cls.candidate)/name).read_bytes()for name in files if name!=cls.bundle+'MacOS/milvago-network-proxy'}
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
        worker.export_bytes(str(self.carrier),self.binary,self.files if files is None else files,'network-provider');return self.record()
    def verify(self,record,role='network-provider'):return transport.verify(*fixture.settings(),str(self.carrier),fixture.TARGET,record,role)
    def test_provider_identity_uses_fixed_sysx_bundle_and_agent_release(self):
        native=fixture.settings()[1];info=plistlib.loads(self.files[self.bundle+'Info.plist'])
        self.assertEqual(info['CFBundleIdentifier'],'ai.milvago.'+native['edition']+'.network-proxy');self.assertEqual(info['CFBundlePackageType'],'SYSX')
        self.assertEqual(info['CFBundleVersion'],'9.99.1');self.assertEqual(len(info),15)
        self.assertIn(info['CFBundleIdentifier']+'.systemextension/Contents/',self.bundle)
        self.assertEqual(self.receipt['kind'],'unsigned-network-provider-phase');self.assertTrue(self.receipt['needs_signed_agent_pins'])
        self.assertFalse((Path(self.candidate)/(self.bundle+'Resources/milvago-agent-pins.json')).exists())
    def test_provider_external_info_matches_embedded_info_and_class_mapping(self):
        native=fixture.settings()[1];expected=worker.role_info(native,self.profile,'network-provider')
        self.assertEqual(worker.artifact.provider_bundle_info(self.binary,fixture.TARGET,expected,b),self.files[self.bundle+'Info.plist'])
        self.assertEqual(expected['NetworkExtension'],{'NEProviderClasses':{'com.apple.networkextension.app-proxy':'MLVTransparentProxyProvider'}})
    def test_provider_identity_entitlements_are_required_without_extra_privileges(self):
        for edition in ('community','commercial'):
            for team in ('AAAAAAAAAA','BBBBBBBBBB'):
                expected={'com.apple.security.app-sandbox':True,'com.apple.security.network.client':True,
                    'com.apple.security.application-groups':[team+'.ai.milvago.'+edition],
                    'com.apple.developer.networking.networkextension':['app-proxy-provider-systemextension'],
                    'com.apple.application-identifier':team+'.ai.milvago.'+edition+'.network-proxy','com.apple.developer.team-identifier':team}
                self.assertEqual(worker.provider_entitlements(team,edition),expected)
                for key in expected:
                    mutant=dict(expected);del mutant[key]
                    with self.assertRaises(b.Refused):b.plist_data(plistlib.dumps(mutant),{},expected)
                for key,value in [('application-identifier',expected['com.apple.application-identifier']),('com.apple.security.get-task-allow',True),('com.apple.security.network.client',1),('com.apple.developer.team-identifier','CCCCCCCCCC')]:
                    mutant=dict(expected);mutant[key]=value
                    with self.assertRaises(b.Refused):b.plist_data(plistlib.dumps(mutant),{},expected)

    def test_provider_entitlements_are_exact_and_locales_are_present(self):
        native=fixture.settings()[1];ent=plistlib.loads(self.files['Signing/network-provider.entitlements'])
        self.assertEqual(ent,worker.provider_entitlements('AAAAAAAAAA',native['edition']));self.assertEqual(len(ent),6)
        for language in ('en','fr','es','pt-BR'):
            raw=self.files[self.bundle+'Resources/'+language+'.lproj/InfoPlist.strings'];self.assertEqual(worker.provider_locale(raw),raw)
        self.assertNotIn('com.apple.security.network.server',ent);self.assertNotIn('com.apple.developer.system-extension.install',ent)
    def test_provider_transport_preserves_exactly_eight_files_without_authority(self):
        values,summary=self.verify(self.export());self.assertEqual(len(values),8);self.assertEqual(summary['provider']['sha256'],b.sha(self.binary))
        for key in ('signed','installable','source_provenance_verified','source_to_signed_artifact_verified','signing_authorized'):self.assertIs(summary[key],False)
        for key in ('agent','verifier','review'):self.assertNotIn(key,summary)
    def test_provider_cannot_be_reinterpreted_as_another_factory_role(self):
        record=self.export()
        for role in ('agent','code-verifier','review'):
            with self.assertRaises(ValueError):self.verify(record,role)
    def test_provider_profile_refuses_extra_privileges_and_malformed_locales(self):
        root,native,freeze,_,_=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze);prefix=profile['resource_root']+'/'if profile['resource_root']else''
        for path,raw in [('packaging/macos/network-provider.entitlements.in',plistlib.dumps({'com.apple.security.network.server':True})),('packaging/macos/network-proxy-resources/en.lproj/InfoPlist.strings',b'"CFBundleDisplayName" = "Other";')]:
            changed=dict(captured);changed[prefix+path]=raw
            with self.assertRaises(ValueError):worker.select_role_profile(changed,profile,native,'network-provider')
        for raw in [b'"CFBundleDisplayName" = "Milvago";\n"CFBundleDisplayName" = "Milvago";',b'"CFBundleDisplayName" = "Milvago";\n"NSSystemExtensionUsageDescription" = "\\u0000";']:
            with self.assertRaises(ValueError):worker.provider_locale(raw)
    def test_provider_carrier_receipt_and_resource_mutations_refuse(self):
        self.export();original=json.loads((self.carrier/'resources.json').read_bytes())
        for path in [self.bundle+'Info.plist','UNSIGNED_NETWORK_PROVIDER_PHASE.json',self.bundle+'Resources/en.lproj/InfoPlist.strings']:
            changed=copy.deepcopy(original);changed['files'][path]=base64.b64encode(b'changed').decode();(self.carrier/'resources.json').write_bytes(b.canonical(changed))
            with self.assertRaises(ValueError):self.verify(self.record())
    def test_provider_phase_stays_unsigned_and_requires_later_signed_pins(self):
        for key in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified'):self.assertIs(self.receipt[key],False)
        self.assertTrue(self.receipt['needs_signed_agent_pins']);self.assertEqual(self.profile['agent_features'],['network-extension'])
    def test_provider_invalid_source_stops_before_candidate_creation(self):
        with self.assertRaises((ValueError,OSError)):
            args=self.stage('symlink');worker.build(*args,str(self.output),fixture.TARGET,role='network-provider')
        self.assertEqual(list(self.output.iterdir()),[])
    def test_provider_cli_exports_the_role_bound_bundle(self):
        root,native,freeze,plan,reserve,stage=self.stage();args=[sys.executable,'-I','-B',str(Path(root)/fixture.CFG['prefix']/'scripts/build-macos-native.py'),'--source',root,'--resource-stage',stage,'--output-parent',str(self.output),'--target',fixture.TARGET,'--role','network-provider']
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve)]:
            path=Path(self.temp.name)/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        if os.environ.get('PROVIDER_EXPORT_ROOT'):args+=['--export-root',os.environ['PROVIDER_EXPORT_ROOT']]
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=120)
        self.assertEqual(result.returncode,0,result.stdout);self.assertEqual(json.loads(result.stdout)['status'],'unsigned_network_provider_phase_built')
        if os.environ.get('PROVIDER_EXPORT_ROOT'):
            with b.root_directory(os.environ['PROVIDER_EXPORT_ROOT'])as output:payload={name:b.read_file(output,name,worker.ARTIFACT_LIMIT)for name in ('agent.bin','resources.json')}
            self.assertEqual(json.loads(payload['resources.json'])['kind'],'unsigned-network-provider-resource-carrier')
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in payload.items()},'candidate_files':8,'source_provenance_verified':False}))


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ProviderBuilder);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('PROVIDER_BUILD_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
