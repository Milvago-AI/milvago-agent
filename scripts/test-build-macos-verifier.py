"""Isolated role-bound worker fixtures; never compile or sign a real release."""
import sys
if not sys.flags.isolated: raise SystemExit('Use isolated Python')
import base64,copy,importlib.util,json,os,plistlib,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('verifier_build_fixture',HERE/'test-build-macos-native.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
worker=fixture.worker;b=worker.resources
spec=importlib.util.spec_from_file_location('verifier_transport',HERE/'verify-macos-native.py')
transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)

class VerifierBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK'])
        stage_root=Path(cls.saved.name)/'stage';stage_root.mkdir(mode=0o700)
        output=Path(cls.saved.name)/'output';output.mkdir(mode=0o700)
        root,native,freeze,plan,reserve=fixture.settings()
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(stage_root),freeze,plan,reserve)
        cls.candidate,cls.receipt=worker.build(root,native,freeze,plan,reserve,stage,str(output),fixture.TARGET,role='code-verifier')
        cls.binary=(Path(cls.candidate)/'Helpers/code-verifier'/fixture.TARGET/'milvago-code-verifier').read_bytes()
        cls.files={'Signing/code-verifier.entitlements':(Path(cls.candidate)/'Signing/code-verifier.entitlements').read_bytes(),
            'UNSIGNED_CODE_VERIFIER_PHASE.json':b.canonical(cls.receipt)+b'\n'}
    @classmethod
    def tearDownClass(cls):cls.saved.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        self.resource=Path(self.temp.name)/'resource';self.resource.mkdir(mode=0o700)
        self.output=Path(self.temp.name)/'output';self.output.mkdir(mode=0o700)
        self.carrier=Path(self.temp.name)/'carrier';self.carrier.mkdir(mode=0o700)
        for name in ('agent.bin','resources.json'):(self.carrier/name).touch(mode=0o600)
    def stage(self,case='valid'):return fixture.NativeBuilder.stage(self,case)
    def export(self,files=None):
        worker.export_bytes(str(self.carrier),self.binary,self.files if files is None else files,role='code-verifier')
        return self.record()
    def record(self):
        files={name:{'bytes':(self.carrier/name).stat().st_size,'sha256':b.sha((self.carrier/name).read_bytes())}for name in ('agent.bin','resources.json')}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(value['bytes']for value in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def verify(self,record,role='code-verifier'):
        root,native,freeze,plan,reserve=fixture.settings()
        return transport.verify(root,native,freeze,plan,reserve,str(self.carrier),fixture.TARGET,record,role)
    def test_build_binds_fixed_binary_entitlement_and_package_reservation(self):
        root,native,freeze,plan,reserve=fixture.settings();receipt=self.receipt
        self.assertEqual(receipt['kind'],'unsigned-code-verifier-phase');self.assertNotIn('agent',receipt)
        self.assertEqual(receipt['verifier']['kind'],'unsigned-code-verifier-macho')
        self.assertEqual(receipt['reservation_id'],reserve['reservation_id']);self.assertEqual(receipt['source_sha256'],native['source_sha256'])
        self.assertEqual(receipt['verifier']['metadata']['CFBundleIdentifier'],'ai.milvago.'+native['edition']+'.code-verifier')
        self.assertEqual(plistlib.loads(self.files['Signing/code-verifier.entitlements']),{'com.apple.security.app-sandbox':True})
        self.assertFalse((Path(self.candidate)/'Agent').exists())
        for key in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified'):self.assertIs(receipt[key],False)
    def test_independent_transport_check_preserves_verifier_role(self):
        record=self.export();values,summary=self.verify(record)
        self.assertEqual(len(values),3);self.assertNotIn('agent',summary)
        self.assertEqual(summary['verifier']['sha256'],b.sha(self.binary));self.assertIn('Helpers/code-verifier/'+fixture.TARGET+'/milvago-code-verifier',values)
        self.assertFalse(summary['signing_authorized']);self.assertFalse(summary['installable'])
    def test_verifier_binary_cannot_be_checked_as_an_agent(self):
        record=self.export()
        with self.assertRaises(ValueError):self.verify(record,'agent')
    def test_wrong_carrier_role_and_invented_receipt_cannot_authorize_output(self):
        self.export();original=json.loads((self.carrier/'resources.json').read_bytes())
        for field,value in [('kind','unsigned-agent-resource-carrier'),('schema',2)]:
            row=copy.deepcopy(original);row[field]=value;(self.carrier/'resources.json').write_bytes(b.canonical(row))
            with self.assertRaises(ValueError):self.verify(self.record())
        row=copy.deepcopy(original);receipt=copy.deepcopy(self.receipt);receipt['signed']=True
        row['files']['UNSIGNED_CODE_VERIFIER_PHASE.json']=base64.b64encode(b.canonical(receipt)+b'\n').decode();(self.carrier/'resources.json').write_bytes(b.canonical(row))
        with self.assertRaises(ValueError):self.verify(self.record())
    def test_privileged_entitlements_and_extra_paths_are_refused(self):
        files=dict(self.files);files['Signing/code-verifier.entitlements']=plistlib.dumps({'com.apple.security.app-sandbox':True,'com.apple.security.network.client':True})
        self.export(files)
        with self.assertRaises(ValueError):self.verify(self.record())
        (self.carrier/'agent.bin').write_bytes(b'');(self.carrier/'resources.json').write_bytes(b'')
        files=dict(self.files);files['Resources/extra']=b'x';self.export(files)
        with self.assertRaises(ValueError):self.verify(self.record())
    def test_profile_role_types_features_and_package_version_remain_closed(self):
        root,native,freeze,plan,reserve=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze)
        for role in ('image',None,{},[],True):
            with self.assertRaises(ValueError):worker.select_role_profile(captured,profile,native,role)
        selected=worker.select_role_profile(captured,profile,native,'code-verifier');prefix=profile['resource_root']+'/'if profile['resource_root']else''
        self.assertEqual(selected['agent_manifest'],prefix+'Cargo.toml');self.assertEqual(selected['agent_binary'],'milvago-code-verifier')
        for bad in ([],['portable-proxy'],['safari-browser','unknown']):
            row={**profile,'agent_features':bad}
            with self.assertRaises(ValueError):worker.select_role_profile(captured,row,native,'code-verifier')
        changed=dict(captured);changed[prefix+'Cargo.toml']=changed[prefix+'Cargo.toml'].replace(b'9.99.1',b'9.99.2')
        with self.assertRaises(ValueError):worker.select_role_profile(changed,profile,native,'code-verifier')
    def test_source_entitlements_cannot_add_permissions_or_use_wrong_boolean_types(self):
        root,native,freeze,plan,reserve=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze)
        prefix=profile['resource_root']+'/'if profile['resource_root']else''
        for entitlements in ({},{'com.apple.security.app-sandbox':False},{'com.apple.security.app-sandbox':1},{'com.apple.security.app-sandbox':True,'com.apple.security.get-task-allow':True}):
            changed=dict(captured);changed[prefix+'packaging/macos/code-verifier.entitlements']=plistlib.dumps(entitlements)
            with self.assertRaises(ValueError):worker.select_role_profile(changed,profile,native,'code-verifier')
    def test_unknown_role_and_invalid_frozen_input_stop_before_candidate_creation(self):
        for case in ('extra-file','symlink','bad-manifest','bad-feature','bad-binary','bad-edition','unknown-feature'):
            with self.assertRaises((ValueError,OSError)):
                args=self.stage(case)
                worker.build(*args,str(self.output),fixture.TARGET,role='code-verifier')
            self.assertEqual(list(self.output.iterdir()),[])
        args=self.stage()
        with self.assertRaises(ValueError):worker.build(*args,str(self.output),fixture.TARGET,role='unknown')
        self.assertEqual(list(self.output.iterdir()),[])
    def test_capture_bytes_and_expected_role_must_match_before_trust(self):
        record=self.export();(self.carrier/'agent.bin').write_bytes(self.binary+b'x')
        with self.assertRaises(ValueError):self.verify(record)
        record=self.record()
        with self.assertRaises(ValueError):self.verify(record)
    def test_cli_exports_the_same_role_for_post_stop_capture(self):
        root,native,freeze,plan,reserve,stage=self.stage();paths={}
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve)]:
            path=Path(self.temp.name)/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);paths[name]=str(path)
        args=[sys.executable,'-I','-B',str(Path(root)/fixture.CFG['prefix']/'scripts/build-macos-native.py'),'--source',root,'--resource-stage',stage,'--output-parent',str(self.output),'--target',fixture.TARGET,'--role','code-verifier','--stage-nonce',os.environ.get('NATIVE_STAGE_NONCE','e'*32)]
        for name,path in paths.items():args+=['--'+name,path]
        if os.environ.get('VERIFIER_EXPORT_ROOT'):args+=['--export-root',os.environ['VERIFIER_EXPORT_ROOT']]
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=120)
        self.assertEqual(result.returncode,0,result.stderr);value=json.loads(result.stdout);self.assertEqual(value['status'],'unsigned_verifier_phase_built')
        if os.environ.get('VERIFIER_EXPORT_ROOT'):
            with b.root_directory(os.environ['VERIFIER_EXPORT_ROOT'])as output:
                carriers={name:b.read_file(output,name,worker.ARTIFACT_LIMIT)for name in ('agent.bin','resources.json')}
            files=json.loads(carriers['resources.json'])['files'];self.assertEqual(len(files),2)
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in carriers.items()},'candidate_files':3,'source_provenance_verified':False}))

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(VerifierBuilder);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('VERIFIER_BUILD_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
