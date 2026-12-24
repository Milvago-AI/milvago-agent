"""Bounded composite transport verification against real assembled source fixtures."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import base64,copy,importlib.util,json,shutil,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
fixtures=module('composite_transport_fixtures','test-assemble-macos-application.py')
v=module('composite_transport_verifier','verify-macos-application.py');assembly=v.assembly;worker=assembly.worker;b=assembly.resources


class ApplicationTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.ApplicationAssembly.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.ApplicationAssembly.tearDownClass()
    def setUp(self):
        self.fixture=fixtures.ApplicationAssembly();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.root=self.fixture.base/'exports';self.root.mkdir(mode=0o700)
        for name in assembly.transport.FILES:(self.root/name).touch(mode=0o600)
        self.output,self.receipt=assembly.prepare(*self.fixture.args(),**fixtures.fixture.application_input_args());assembly.export_bundle(str(self.root),self.output,self.receipt)
        self.app,self.safari,self.provider=assembly.roots(fixtures.fixture.settings()[1]['edition'])
    def record(self):
        files={name:{'bytes':(self.root/name).stat().st_size,'sha256':b.sha((self.root/name).read_bytes())}for name in assembly.transport.FILES}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(item['bytes']for item in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def verify(self,record=None,binding=None,digest=None):
        return v.verify(*fixtures.fixture.settings(),str(self.root),fixtures.fixture.TARGET,self.record()if record is None else record,
            self.fixture.binding if binding is None else binding,self.fixture.binding_sha if digest is None else digest,**fixtures.fixture.application_input_args())
    def carrier(self):return json.loads((self.root/'resources.json').read_bytes())
    def replace(self,value):(self.root/'resources.json').write_bytes(b.canonical(value))
    def test_full_composite_roundtrip_preserves_three_roles_and_same_agent_pins(self):
        values,summary=self.verify();self.assertEqual(len(values),51)
        self.assertEqual(values,{**self.output,assembly.RECEIPT:b.canonical(self.receipt)+b'\n'})
        self.assertEqual(summary['provider_pins_sha256'],b.sha(values[self.provider+'Resources/milvago-agent-pins.json']))
        for key in ('signed','installable','agent_pins_authenticated','network_activation_qualified','source_provenance_verified','source_to_signed_artifact_verified','global_release_availability_verified','signing_authorized'):self.assertIs(summary[key],False)
    def test_replacing_provider_pins_cannot_be_hidden_by_a_new_receipt_hash(self):
        carrier=self.carrier();path=self.provider+'Resources/milvago-agent-pins.json';raw=b.canonical({'schema':1,'agent':{'cdhashes':['08'*20]}})
        carrier['files'][path]=base64.b64encode(raw).decode();receipt=copy.deepcopy(self.receipt);receipt['provider_pins_sha256']=b.sha(raw);receipt['files'][path]={'bytes':len(raw),'sha256':b.sha(raw)}
        carrier['files'][assembly.RECEIPT]=base64.b64encode(b.canonical(receipt)+b'\n').decode();self.replace(carrier)
        with self.assertRaises(ValueError):self.verify()
    def test_changed_expected_pins_with_a_valid_new_hash_still_refuse_old_binaries(self):
        binding=copy.deepcopy(self.fixture.binding);binding['pins']['agent_cdhashes']=['08'*20]
        with self.assertRaises(ValueError):self.verify(binding=binding,digest=b.sha(b.canonical(binding)))
    def test_all_secondary_files_are_compared_with_rederived_expected_bytes(self):
        original=self.carrier()
        for name in assembly.transport_files(fixtures.fixture.settings()[1]['edition']):
            changed=copy.deepcopy(original);raw=bytearray(base64.b64decode(changed['files'][name]));raw[len(raw)//2]^=1
            changed['files'][name]=base64.b64encode(raw).decode();self.replace(changed)
            with self.assertRaises((ValueError,UnicodeError)):self.verify()
    def test_primary_or_nested_executables_cannot_be_swapped(self):
        original=self.carrier();old=(self.root/'agent.bin').read_bytes();nested=self.safari+'MacOS/milvago-safari-extension'
        (self.root/'agent.bin').write_bytes(base64.b64decode(original['files'][nested]));changed=copy.deepcopy(original);changed['files'][nested]=base64.b64encode(old).decode();self.replace(changed)
        with self.assertRaises(ValueError):self.verify()
    def test_claimed_authentication_activation_and_reservation_changes_are_refused(self):
        original=self.carrier()
        for key,value in [('agent_pins_authenticated',True),('network_activation_implemented',False),('signed',True),('reservation_id','22222222-2222-4222-8222-222222222222')]:
            changed=copy.deepcopy(original);receipt=copy.deepcopy(self.receipt);receipt[key]=value;changed['files'][assembly.RECEIPT]=base64.b64encode(b.canonical(receipt)+b'\n').decode();self.replace(changed)
            with self.assertRaises(ValueError):self.verify()
    def test_carrier_keys_schema_and_noncanonical_values_are_refused(self):
        original=self.carrier()
        for field,value in [('schema',True),('kind','unsigned-agent-resource-carrier'),('files',[])]:
            changed=copy.deepcopy(original);changed[field]=value;self.replace(changed)
            with self.assertRaises(ValueError):self.verify()
        for change in ('extra','missing','image'):
            changed=copy.deepcopy(original)
            if change=='extra':changed['files']['../outside']='eA=='
            elif change=='missing':changed['files'].pop(assembly.RECEIPT)
            else:changed['files'][assembly.RECEIPT]={'image':'synthetic'}
            self.replace(changed)
            with self.assertRaises(ValueError):self.verify()
        (self.root/'resources.json').write_bytes(json.dumps(original,indent=2).encode())
        with self.assertRaises(ValueError):self.verify()
    def test_capture_record_must_match_before_interpreting_changed_carrier(self):
        record=self.record();carrier=self.carrier();carrier['kind']='foreign';self.replace(carrier)
        with self.assertRaises(ValueError):self.verify(record)
    def test_old_phase_verifiers_do_not_accept_a_composite_carrier(self):
        for role in worker.ROLES:
            extra=(self.fixture.binding,self.fixture.binding_sha)if role=='safari-extension'else()
            with self.assertRaises(ValueError):assembly.transport.verify(*fixtures.fixture.settings(),str(self.root),fixtures.fixture.TARGET,self.record(),role,*extra)
    def test_transferred_bytes_remain_valid_after_transport_removal(self):
        values,_=self.verify();shutil.rmtree(self.root)
        self.assertEqual(values[assembly.primary(fixtures.fixture.settings()[1]['edition'])],self.output[assembly.primary(fixtures.fixture.settings()[1]['edition'])])
    def test_transport_limits_and_partial_writes_never_report_success(self):
        for name in assembly.transport.FILES:(self.root/name).write_bytes(b'')
        with mock.patch.object(worker,'ARTIFACT_LIMIT',1),self.assertRaises(ValueError):assembly.export_bundle(str(self.root),self.output,self.receipt)
        self.assertTrue(all((self.root/name).stat().st_size==0 for name in assembly.transport.FILES))
        with mock.patch.object(worker.os,'write',return_value=0),self.assertRaises(worker.ExportIncomplete):assembly.export_bundle(str(self.root),self.output,self.receipt)
    def test_cli_verifies_the_complete_unsigned_composite(self):
        root,native,freeze,plan,reserve=fixtures.fixture.settings();args=[sys.executable,'-I','-B',str(HERE/'verify-macos-application.py'),'--source',root,'--target',fixtures.fixture.TARGET,'--transport-root',str(self.root),'--safari-input-sha256',self.fixture.binding_sha]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('capture-record',self.record()),('safari-input',self.fixture.binding)]:
            path=self.fixture.base/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        app_args=fixtures.fixture.application_input_args();app_path=self.fixture.base/'application-input.json';app_path.write_bytes(b.canonical(app_args['application_input']));app_path.chmod(0o600)
        args+=['--application-input',str(app_path),'--application-input-sha256',app_args['application_input_sha256']]
        result=fixtures.fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stdout);summary=json.loads(result.stdout)
        self.assertEqual(summary['status'],'unsigned_containing_application_transport_consistent');self.assertFalse(summary['installable'])


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ApplicationTransport);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('APPLICATION_TRANSPORT_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
