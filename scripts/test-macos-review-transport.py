"""Unsigned Review transport tests with bounded synthetic build inputs."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import base64,copy,importlib.util,json,os,shutil,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
fixtures=module('review_transport_fixtures','test-assemble-macos-review.py')
verifier=module('review_transport_verifier','verify-macos-review.py')
assembly=verifier.assembly;worker=assembly.worker;b=assembly.resources


class ReviewTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.ReviewAssembly.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.ReviewAssembly.tearDownClass()
    def setUp(self):
        self.fixture=fixtures.ReviewAssembly();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.root=self.fixture.base/'exports';self.root.mkdir(mode=0o700)
        for name in assembly.transport.FILES:(self.root/name).touch(mode=0o600)
        self.output,self.receipt=assembly.prepare(*self.fixture.args())
        assembly.export_bundle(str(self.root),self.output,self.receipt)
    def record(self):
        files={name:{'bytes':(self.root/name).stat().st_size,'sha256':b.sha((self.root/name).read_bytes())}for name in assembly.transport.FILES}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(v['bytes']for v in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def verify(self,record=None):return verifier.verify(*fixtures.fixture.settings(),str(self.root),fixtures.fixture.TARGET,self.record()if record is None else record)
    def carrier(self):return json.loads((self.root/'resources.json').read_bytes())
    def replace(self,value):(self.root/'resources.json').write_bytes(b.canonical(value))
    def test_six_file_roundtrip_recomputes_roles_receipt_and_all_byte_hashes(self):
        values,summary=self.verify();expected={**self.output,assembly.RECEIPT:b.canonical(self.receipt)+b'\n'}
        self.assertEqual(values,expected);self.assertEqual(len(values),6)
        self.assertEqual(summary['review']['sha256'],b.sha(values[assembly.PRIMARY]))
        self.assertEqual(summary['verifier']['sha256'],b.sha(values[assembly.APP+'MacOS/milvago-code-verifier']))
        for key in ['signed','source_provenance_verified','source_to_signed_artifact_verified','installable','global_release_availability_verified','signing_authorized']:self.assertIs(summary[key],False)
    def test_verified_result_retains_bytes_after_the_transport_directory_is_removed(self):
        values,_=self.verify();shutil.rmtree(self.root)
        self.assertEqual(values[assembly.PRIMARY],self.output[assembly.PRIMARY])
    def test_new_bundle_carrier_cannot_be_reinterpreted_as_an_old_role(self):
        for role in worker.ROLES:
            with self.assertRaises(ValueError):assembly.transport.verify(*fixtures.fixture.settings(),str(self.root),fixtures.fixture.TARGET,self.record(),role)
    def test_record_hashes_are_checked_before_a_carrier_can_change_identity(self):
        record=self.record();value=self.carrier();value['kind']='foreign';self.replace(value)
        with self.assertRaises(ValueError):self.verify(record)
    def test_closed_keys_role_schema_and_value_types_are_required(self):
        original=self.carrier()
        for field,value in [('kind','unsigned-agent-resource-carrier'),('schema',True),('files',[]),('extra',True)]:
            changed=copy.deepcopy(original);changed[field]=value;self.replace(changed)
            with self.assertRaises(ValueError):self.verify()
        for mutate in ['missing','extra','image']:
            changed=copy.deepcopy(original)
            if mutate=='missing':changed['files'].pop(assembly.RECEIPT)
            elif mutate=='extra':changed['files']['../outside']='eA=='
            else:changed['files'][assembly.RECEIPT]={'image':'bad'}
            self.replace(changed)
            with self.assertRaises(ValueError):self.verify()
    def test_each_embedded_file_is_recomputed_instead_of_trusting_the_receipt(self):
        original=self.carrier()
        for name in assembly.TRANSPORT_FILES:
            changed=copy.deepcopy(original);raw=bytearray(base64.b64decode(changed['files'][name]));raw[len(raw)//2]^=1
            changed['files'][name]=base64.b64encode(raw).decode();self.replace(changed)
            with self.assertRaises((ValueError,UnicodeError)):self.verify()
    def test_primary_and_nested_executables_cannot_be_swapped(self):
        carrier=self.carrier();old=(self.root/'agent.bin').read_bytes();nested=assembly.APP+'MacOS/milvago-code-verifier'
        (self.root/'agent.bin').write_bytes(base64.b64decode(carrier['files'][nested]));carrier['files'][nested]=base64.b64encode(old).decode();self.replace(carrier)
        with self.assertRaises(ValueError):self.verify()
    def test_noncanonical_base64_and_json_are_refused(self):
        original=self.carrier()
        for value in ['eB==','not base64','']:
            changed=copy.deepcopy(original);changed['files'][assembly.RECEIPT]=value;self.replace(changed)
            with self.assertRaises(ValueError):self.verify()
        (self.root/'resources.json').write_bytes(json.dumps(original,indent=2).encode())
        with self.assertRaises(ValueError):self.verify()
    def test_claimed_signing_or_changed_reservation_in_receipt_is_refused(self):
        original=self.carrier()
        for key,value in [('signed',True),('signing_authorized',True),('reservation_id','22222222-2222-4222-8222-222222222222')]:
            changed=copy.deepcopy(original);receipt=json.loads(base64.b64decode(changed['files'][assembly.RECEIPT]));receipt[key]=value
            changed['files'][assembly.RECEIPT]=base64.b64encode(b.canonical(receipt)+b'\n').decode();self.replace(changed)
            with self.assertRaises(ValueError):self.verify()
    def test_transport_links_modes_and_extra_leaves_refuse_without_repair(self):
        (self.root/'extra').touch()
        with self.assertRaises(ValueError):self.verify()
        (self.root/'extra').unlink();(self.root/'resources.json').chmod(0o644)
        with self.assertRaises(ValueError):self.verify()
        self.assertEqual((self.root/'resources.json').stat().st_mode&0o777,0o644)
    def test_export_caps_and_partial_write_never_report_success(self):
        for name in assembly.transport.FILES:(self.root/name).write_bytes(b'')
        with mock.patch.object(worker,'ARTIFACT_LIMIT',1),self.assertRaises(ValueError):assembly.export_bundle(str(self.root),self.output,self.receipt)
        self.assertTrue(all((self.root/name).stat().st_size==0 for name in assembly.transport.FILES))
        with mock.patch.object(worker.os,'write',return_value=0),self.assertRaises(worker.ExportIncomplete):assembly.export_bundle(str(self.root),self.output,self.receipt)
    def test_cli_uses_frozen_source_and_reports_only_unsigned_consistency(self):
        root,native,freeze,plan,reserve=fixtures.fixture.settings();args=[sys.executable,'-I','-B',str(HERE/'verify-macos-review.py'),'--source',root,'--target',fixtures.fixture.TARGET,'--transport-root',str(self.root)]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('capture-record',self.record())]:
            path=self.fixture.base/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        result=fixtures.fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stdout);value=json.loads(result.stdout)
        self.assertEqual(value['status'],'unsigned_review_bundle_transport_consistent');self.assertFalse(value['signing_authorized'])


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ReviewTransport);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('REVIEW_TRANSPORT_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
