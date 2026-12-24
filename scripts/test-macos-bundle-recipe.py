"""Bundle contract fixtures with small RO tool trees and synthetic phase receipts.

These are mutation tests, not evidence of compilation under the recipe. The
separate post-stop recipe pipeline uses the real five mounted tool trees.
"""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):raise SystemExit('isolated Linux OS sandbox required')
import base64,copy,importlib.util,json,os,unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,HERE/path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
kind=os.environ['NATIVE_BUNDLE_KIND']
if kind not in ('review','application'):raise SystemExit('unknown fixture bundle')
fixtures=module('bundle_recipe_fixtures','test-assemble-macos-'+kind+'.py')
verifier=module('bundle_recipe_verifier','verify-macos-'+kind+'.py')
a=verifier.assembly;w=a.worker;b=a.resources
Fixture=fixtures.ReviewAssembly if kind=='review'else fixtures.ApplicationAssembly
roles=('review','code-verifier')if kind=='review'else a.ROLES


class BundleRecipe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack=ExitStack();cls.addClassCleanup(cls.stack.close)
        tree=str(Path(os.environ['NATIVE_RECIPE_TREE_FIXTURES'])/'good')
        cls.stack.enter_context(mock.patch.object(w.factory_recipe,'ROOTS',{name:tree for name in w.factory_recipe.ROOTS}))
        Fixture.setUpClass();cls.addClassCleanup(Fixture.tearDownClass)
        cls.source,cls.native,cls.freeze,cls.plan,cls.reserve=fixtures.fixture.settings()
        captured,cls.profile,_=w.source_context(cls.source,cls.native,cls.freeze)
        cls.recipe=w.factory_recipe.describe(cls.native,cls.freeze,cls.plan,cls.reserve,cls.profile,w.factory_recipe.measure_tools())
        cls.checksum=b.sha(b.canonical(cls.recipe))
    def setUp(self):
        self.fixture=Fixture();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.recipe=copy.deepcopy(type(self).recipe)
        self.original=copy.deepcopy(Fixture.roles)
        self.fixture.roles=copy.deepcopy(self.original)
        for role in roles:
            phase=self.phase_path(role);row=json.loads(self.fixture.roles[role]['files'][phase]);row['factory_recipe_sha256']=self.checksum
            self.fixture.roles[role]['files'][phase]=b.canonical(row)+b'\n'
            self.export_role(role)
    def phase_path(self,role):
        selected=w.select_role_profile(w.capture_source(self.source,self.native),self.profile,self.native,role)
        return w.role_paths(selected,fixtures.fixture.TARGET,role)[2]
    def export_role(self,role):
        path=self.fixture.carriers[role]
        for name in a.transport.FILES:(path/name).write_bytes(b'')
        w.export_bytes(str(path),self.fixture.roles[role]['binary'],self.fixture.roles[role]['files'],role)
        self.fixture.captures[role]=self.fixture.record(role)
    def prepare(self,recipe=True,args=None):
        pins=fixtures.fixture.application_input_args()if kind=='application'else{}
        return a.prepare(*(self.fixture.args()if args is None else args),recipe=self.recipe if recipe else None,**pins)
    def record(self,path):
        rows={name:{'bytes':len(raw),'sha256':b.sha(raw)}for name in a.transport.FILES for raw in [(path/name).read_bytes()]}
        return {'kind':'post-sandbox-byte-capture','files':rows,'bytes':sum(row['bytes']for row in rows.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def bundle(self):
        output,receipt=self.prepare();path=self.fixture.base/'bundle';path.mkdir(mode=0o700)
        for name in a.transport.FILES:(path/name).touch(mode=0o600)
        a.export_bundle(str(path),output,receipt)
        return path,output,receipt
    def verify(self,path,recipe=True,args=None):
        args=list(fixtures.fixture.settings())if args is None else args
        extra=()if kind=='review'else(self.fixture.binding,self.fixture.binding_sha)
        pins=fixtures.fixture.application_input_args()if kind=='application'else{}
        return verifier.verify(*args,str(path),fixtures.fixture.TARGET,self.record(path),*extra,recipe=self.recipe if recipe else None,**pins)
    def test_recipe_roundtrip_compares_complete_bundle_bytes_and_grants_no_authority(self):
        path,output,receipt=self.bundle();values,summary=self.verify(path)
        self.assertEqual(values,{**output,a.RECEIPT:b.canonical(receipt)+b'\n'})
        self.assertEqual(receipt['factory_recipe_sha256'],self.checksum);self.assertEqual(summary['factory_recipe_sha256'],self.checksum)
        for row in (receipt,summary):
            for name in ('signed','installable','source_provenance_verified','source_to_signed_artifact_verified','global_release_availability_verified','signing_authorized'):self.assertIs(row[name],False)
        if kind=='application':self.assertFalse(summary['agent_pins_authenticated']);self.assertFalse(summary['network_activation_qualified'])
    def test_recipe_phase_cannot_downgrade_at_the_assembler(self):
        with self.assertRaises(ValueError):self.prepare(recipe=False)
        self.assertEqual(list(self.fixture.output.iterdir()),[])
    def test_recipe_bundle_cannot_downgrade_at_the_independent_verifier(self):
        path,_,_=self.bundle()
        with self.assertRaises(ValueError):self.verify(path,recipe=False)
        self.verify(path)
    def test_legacy_phases_cannot_claim_a_new_recipe(self):
        self.fixture.roles=copy.deepcopy(self.original)
        for role in roles:self.export_role(role)
        with self.assertRaises(ValueError):self.prepare()
        _,receipt=self.prepare(recipe=False);self.assertNotIn('factory_recipe_sha256',receipt)
    def test_each_role_requires_the_same_present_well_typed_recipe_digest(self):
        saved=copy.deepcopy(self.fixture.roles)
        for role in roles:
            for value in (None,'1'*64,True,{'image':'bad'}):
                with self.subTest(role=role,value=value):
                    self.fixture.roles=copy.deepcopy(saved);phase=self.phase_path(role);row=json.loads(saved[role]['files'][phase])
                    if value is None:row.pop('factory_recipe_sha256')
                    else:row['factory_recipe_sha256']=value
                    self.fixture.roles[role]['files'][phase]=b.canonical(row)+b'\n';self.export_role(role)
                    with self.assertRaises(ValueError):self.prepare()
                    self.fixture.roles=copy.deepcopy(saved);self.export_role(role)
        self.prepare()
    def test_bundle_receipt_digest_is_reconstructed_not_trusted(self):
        path,_,_=self.bundle();original=json.loads((path/'resources.json').read_bytes())
        for value in (None,'1'*64,True,{'image':'bad'}):
            carrier=copy.deepcopy(original);row=json.loads(base64.b64decode(carrier['files'][a.RECEIPT]))
            if value is None:row.pop('factory_recipe_sha256')
            else:row['factory_recipe_sha256']=value
            carrier['files'][a.RECEIPT]=base64.b64encode(b.canonical(row)+b'\n').decode();(path/'resources.json').write_bytes(b.canonical(carrier))
            with self.assertRaises(ValueError):self.verify(path)
        (path/'resources.json').write_bytes(b.canonical(original));self.verify(path)
    def test_invalid_recipe_context_is_rejected_before_tool_io_or_publication(self):
        for change in (lambda r:r.update(team_id='BBBBBBBBBB'),lambda r:r.update(schema=True),lambda r:r.update(extra=True),lambda r:r['inputs'].update(plan='1'*64)):
            self.recipe=copy.deepcopy(type(self).recipe);change(self.recipe)
            with mock.patch.object(w.factory_recipe,'measure_tools',side_effect=AssertionError('preflight')),self.assertRaises(ValueError):self.prepare()
        self.assertEqual(list(self.fixture.output.iterdir()),[])
    def test_tool_content_mismatch_is_not_autorepinned_by_either_entry(self):
        path,_,_=self.bundle();self.recipe['tools']['sdk']['sha256']='1'*64;before=copy.deepcopy(self.recipe)
        with self.assertRaises(ValueError):self.prepare()
        with self.assertRaises(ValueError):self.verify(path)
        self.assertEqual(self.recipe,before)
    def test_capture_and_role_substitution_refuses_with_positive_control(self):
        args=list(self.fixture.args());args[5],args[7]=args[7],args[5];args[6],args[8]=args[8],args[6]
        with self.assertRaises(ValueError):self.prepare(args=args)
        args=list(self.fixture.args());args[6]=copy.deepcopy(args[6]);args[6]['files']['agent.bin']['sha256']='1'*64
        with self.assertRaises(ValueError):self.prepare(args=args)
        self.prepare()
    def test_context_substitution_at_the_bundle_verifier_refuses(self):
        path,_,_=self.bundle()
        for index,key,value in ((1,'source_sha256','1'*64),(2,'team_id','BBBBBBBBBB'),(4,'reservation_id','22222222-2222-4222-8222-222222222222')):
            args=list(copy.deepcopy(fixtures.fixture.settings()));args[index][key]=value
            with self.assertRaises(ValueError):self.verify(path,args=args)
        self.verify(path)
    def test_verifier_rechecks_actual_tools_before_acceptance(self):
        path,_,_=self.bundle();measure=w.factory_recipe.measure_tools;calls=[]
        def changed():
            row=measure();calls.append(True)
            if len(calls)>1:row['sdk']['sha256']='1'*64
            return row
        with mock.patch.object(w.factory_recipe,'measure_tools',side_effect=changed),self.assertRaises(ValueError):self.verify(path)
        self.assertEqual(len(calls),2);self.verify(path)
    def test_assembler_owns_inputs_before_any_admission_can_mutate_the_caller(self):
        args=list(copy.deepcopy(self.fixture.args()));expected=copy.deepcopy(args[4]);original=w.factory_recipe.admit;calls=[]
        def admitted(*values,**options):
            result=original(*values,**options)
            if not calls:args[4]['reservation_id']='22222222-2222-4222-8222-222222222222';self.recipe['team_id']='BBBBBBBBBB'
            calls.append(True);return result
        with mock.patch.object(w.factory_recipe,'admit',side_effect=admitted):_,receipt=self.prepare(args=args)
        self.assertEqual(receipt['reservation_id'],expected['reservation_id']);self.assertEqual(receipt['factory_recipe_sha256'],self.checksum)
    def test_digest_join_refuses_missing_mixed_and_nontext_commitments(self):
        join=a.recipe_digest if kind=='review'else a.files.recipe_digest
        self.assertIsNone(join([{},{}]));self.assertEqual(join([{'factory_recipe_sha256':self.checksum}]*len(roles)),self.checksum)
        for summaries in ([],[True],[{}, {'factory_recipe_sha256':self.checksum}],[{'factory_recipe_sha256':'1'*64},{'factory_recipe_sha256':self.checksum}],[{'factory_recipe_sha256':{'image':'bad'}}]):
            with self.assertRaises(ValueError):join(summaries)
    def test_candidate_name_uses_owned_verified_context_after_caller_mutation(self):
        args=list(copy.deepcopy(self.fixture.args()));original=a.prepare
        def prepared(*values,**options):
            output,receipt=original(*values,**options);args[1]['release']='../foreign';args[1]['edition']='foreign'
            return output,receipt
        pins=fixtures.fixture.application_input_args()if kind=='application'else{}
        with mock.patch.object(a,'prepare',side_effect=prepared):path,receipt=a.assemble(*args,str(self.fixture.output),stage_nonce='a'*32,recipe=self.recipe,**pins)
        prefix='review-bundle-'if kind=='review'else'containing-application-'
        self.assertEqual(Path(path).name,prefix+receipt['edition']+'-'+receipt['release']+'-'+'a'*32)
        self.assertTrue((Path(path)/a.RECEIPT).is_file())


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(BundleRecipe);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('BUNDLE_RECIPE_RESULTS:'+json.dumps({'bundle':kind,'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'small_ro_tool_fixtures':True,'synthetic_phase_receipts':True}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
