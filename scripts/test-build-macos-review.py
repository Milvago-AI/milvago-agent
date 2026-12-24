"""Isolated unsigned Review bundle fixtures, not an installed or signed app."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import base64,copy,importlib.util,json,os,plistlib,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('review_build_fixture',HERE/'test-build-macos-native.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
worker=fixture.worker;b=worker.resources
spec=importlib.util.spec_from_file_location('review_transport',HERE/'verify-macos-native.py')
transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)
BUNDLE='Review/Milvago Review.app/Contents/'

class ReviewBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK'])
        staging=Path(cls.saved.name)/'staging';staging.mkdir(mode=0o700)
        output=Path(cls.saved.name)/'output';output.mkdir(mode=0o700)
        root,native,freeze,plan,reserve=fixture.settings()
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(staging),freeze,plan,reserve)
        cls.candidate,cls.receipt=worker.build(root,native,freeze,plan,reserve,stage,str(output),fixture.TARGET,role='review')
        cls.binary=(Path(cls.candidate)/(BUNDLE+'MacOS/milvago-macos-review')).read_bytes()
        cls.files={name:(Path(cls.candidate)/name).read_bytes()for name in (BUNDLE+'Info.plist','Signing/review.entitlements','UNSIGNED_REVIEW_PHASE.json')}
    @classmethod
    def tearDownClass(cls):cls.saved.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        self.resource=Path(self.temp.name)/'resource';self.resource.mkdir(mode=0o700)
        self.output=Path(self.temp.name)/'output';self.output.mkdir(mode=0o700)
        self.carrier=Path(self.temp.name)/'carrier';self.carrier.mkdir(mode=0o700)
        for name in ('agent.bin','resources.json'):(self.carrier/name).touch(mode=0o600)
    def stage(self,case='valid'):return fixture.NativeBuilder.stage(self,case)
    def record(self):
        files={name:{'bytes':(self.carrier/name).stat().st_size,'sha256':b.sha((self.carrier/name).read_bytes())}for name in ('agent.bin','resources.json')}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(x['bytes']for x in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def export(self,files=None):
        worker.export_bytes(str(self.carrier),self.binary,self.files if files is None else files,role='review');return self.record()
    def verify(self,record,role='review'):
        root,native,freeze,plan,reserve=fixture.settings()
        return transport.verify(root,native,freeze,plan,reserve,str(self.carrier),fixture.TARGET,record,role)
    def test_review_uses_agent_release_without_inheriting_library_version(self):
        _,native,_,_,reserve=fixture.settings();info=plistlib.loads(self.files[BUNDLE+'Info.plist'])
        self.assertEqual(info['CFBundleShortVersionString'],'9.99.1');self.assertEqual(info['CFBundleVersion'],'9.99.1')
        self.assertEqual(info['CFBundleIdentifier'],'ai.milvago.'+native['edition']+'.review')
        self.assertEqual(self.receipt['reservation_id'],reserve['reservation_id']);self.assertEqual(self.receipt['source_sha256'],native['source_sha256'])
        self.assertEqual(self.receipt['kind'],'unsigned-review-phase');self.assertEqual(self.receipt['review']['kind'],'unsigned-review-macho')
    def test_external_info_is_identical_to_the_validated_embedded_info(self):
        root,native,freeze,_,_=fixture.settings();_,profile,_=worker.source_context(root,native,freeze)
        selected=worker.select_role_profile(worker.capture_source(root,native),profile,native,'review')
        embedded=worker.artifact.review_bundle_info(self.binary,fixture.TARGET,worker.role_info(native,selected,'review'),b)
        self.assertEqual(embedded,self.files[BUNDLE+'Info.plist']);self.assertIs(plistlib.loads(embedded)['LSUIElement'],True)
        self.assertIs(plistlib.loads(embedded)['LSMultipleInstancesProhibited'],False)
    def test_review_has_no_extra_entitlements_and_is_not_claimed_installable(self):
        self.assertEqual(plistlib.loads(self.files['Signing/review.entitlements']),{})
        for key in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified'):self.assertIs(self.receipt[key],False)
        self.assertFalse((Path(self.candidate)/(BUNDLE+'MacOS/milvago-code-verifier')).exists())
    def test_complete_transport_preserves_all_four_review_files(self):
        values,summary=self.verify(self.export());self.assertEqual(len(values),4);self.assertIn(BUNDLE+'Info.plist',values)
        self.assertEqual(summary['review']['sha256'],b.sha(self.binary));self.assertNotIn('agent',summary);self.assertNotIn('verifier',summary)
    def test_review_cannot_be_reinterpreted_as_agent_or_code_verifier(self):
        record=self.export()
        for role in ('agent','code-verifier'):
            with self.assertRaises(ValueError):self.verify(record,role)
    def test_bundle_info_permissions_and_extra_helpers_are_rejected(self):
        for path,data in [(BUNDLE+'Info.plist',b'<image/>'),('Signing/review.entitlements',plistlib.dumps({'com.apple.security.network.client':True})),(BUNDLE+'MacOS/milvago-code-verifier',b'unqualified helper')]:
            files=dict(self.files);files[path]=data;self.export(files)
            with self.assertRaises(ValueError):self.verify(self.record())
            for name in ('agent.bin','resources.json'):(self.carrier/name).write_bytes(b'')
    def test_review_profile_requires_frozen_template_empty_entitlements_and_endpoint_release(self):
        root,native,freeze,_,_=fixture.settings();captured,profile,_=worker.source_context(root,native,freeze);prefix=profile['resource_root']+'/'if profile['resource_root']else''
        for path,data in [(prefix+'packaging/macos/review.entitlements',plistlib.dumps({'com.apple.security.app-sandbox':True})),(prefix+'packaging/macos/review-Info.plist.in',b'<image/>'),(prefix+'Cargo.toml',captured[prefix+'Cargo.toml'].replace(b'9.99.1',b'9.99.2'))]:
            changed=dict(captured);changed[path]=data
            with self.assertRaises(ValueError):worker.select_role_profile(changed,profile,native,'review')
        selected=worker.select_role_profile(captured,profile,native,'review')
        self.assertEqual(selected['agent_features'],['commercial']if native['edition']=='commercial'else[])
    def test_review_carrier_and_phase_cannot_claim_another_role_or_signature(self):
        self.export();original=json.loads((self.carrier/'resources.json').read_bytes())
        for field,value in [('kind','unsigned-agent-resource-carrier'),('schema',False)]:
            changed=copy.deepcopy(original);changed[field]=value;(self.carrier/'resources.json').write_bytes(b.canonical(changed))
            with self.assertRaises(ValueError):self.verify(self.record())
        changed=copy.deepcopy(original);receipt=copy.deepcopy(self.receipt);receipt['signed']=True
        changed['files']['UNSIGNED_REVIEW_PHASE.json']=base64.b64encode(b.canonical(receipt)+b'\n').decode();(self.carrier/'resources.json').write_bytes(b.canonical(changed))
        with self.assertRaises(ValueError):self.verify(self.record())
    def test_bad_inputs_stop_before_the_review_candidate_is_created(self):
        with self.assertRaises((ValueError,OSError)):
            args=self.stage('symlink');worker.build(*args,str(self.output),fixture.TARGET,role='review')
        self.assertEqual(list(self.output.iterdir()),[])
        args=self.stage()
        with self.assertRaises(ValueError):worker.build(*args,str(self.output),fixture.TARGET,role='unknown')
        self.assertEqual(list(self.output.iterdir()),[])
    def test_cli_builds_review_and_exports_a_role_bound_capture(self):
        root,native,freeze,plan,reserve,stage=self.stage();args=[sys.executable,'-I','-B',str(Path(root)/fixture.CFG['prefix']/'scripts/build-macos-native.py'),'--source',root,'--resource-stage',stage,'--output-parent',str(self.output),'--target',fixture.TARGET,'--role','review','--stage-nonce',os.environ.get('NATIVE_STAGE_NONCE','e'*32)]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve)]:
            path=Path(self.temp.name)/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        if os.environ.get('REVIEW_EXPORT_ROOT'):args+=['--export-root',os.environ['REVIEW_EXPORT_ROOT']]
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=120)
        self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(json.loads(result.stdout)['status'],'unsigned_review_phase_built')
        if os.environ.get('REVIEW_EXPORT_ROOT'):
            with b.root_directory(os.environ['REVIEW_EXPORT_ROOT'])as output:carriers={name:b.read_file(output,name,worker.ARTIFACT_LIMIT)for name in ('agent.bin','resources.json')}
            self.assertEqual(len(json.loads(carriers['resources.json'])['files']),3)
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in carriers.items()},'candidate_files':4,'source_provenance_verified':False}))

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ReviewBuilder);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('REVIEW_BUILD_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
