"""Isolated recipe/content and real worker/verifier fixtures; no real release."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):raise SystemExit('isolated Linux OS sandbox required')
import copy,importlib.util,json,os,stat,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
fixture=module('recipe_fixture',HERE/'test-build-macos-native.py');w=fixture.worker;r=w.factory_recipe;b=w.resources
transport=module('recipe_transport',HERE/'verify-macos-native.py')

class FactoryRecipe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tools=r.measure_tools()  # Explicit unapproved UNIT FIXTURE expectations.
        cls.root,cls.native,cls.freeze,cls.plan,cls.reserve=fixture.settings()
        captured,cls.profile,_=w.source_context(cls.root,cls.native,cls.freeze)
        cls.recipe=r.describe(cls.native,cls.freeze,cls.plan,cls.reserve,cls.profile,cls.tools)
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);cls.built=False
    @classmethod
    def ensure_built(cls):
        if cls.built:return
        base=Path(cls.saved.name);stage_root=base/'stage';stage_root.mkdir(mode=0o700);output=base/'output';output.mkdir(mode=0o700)
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(stage_root),cls.freeze,cls.plan,cls.reserve)
        cls.candidate,cls.receipt=w.build(cls.root,cls.native,cls.freeze,cls.plan,cls.reserve,stage,str(output),fixture.TARGET,recipe=cls.recipe)
        cls.binary_path='Agent/'+fixture.TARGET+'/'+fixture.CFG['binary']
        with b.root_directory(cls.candidate)as root:
            paths,_=w.inventory(root);cls.binary=b.read_file(root,cls.binary_path,w.ARTIFACT_LIMIT)
            cls.files={name:b.read_file(root,name,2*1024*1024)for name in paths-{cls.binary_path}}
        cls.built=True
    @classmethod
    def tearDownClass(cls):cls.saved.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
        self.carrier=self.base/'transport';self.carrier.mkdir(mode=0o700)
        for name in transport.FILES:(self.carrier/name).touch(mode=0o600)
        self.carrier_ready=False
    def ensure_carrier(self):
        if not self.carrier_ready:
            self.ensure_built();w.export_bytes(str(self.carrier),self.binary,self.files);self.carrier_ready=True
    def record(self,path=None,names=transport.FILES):
        if path is None:self.ensure_carrier()
        path=self.carrier if path is None else path
        rows={name:{'bytes':len(raw),'sha256':b.sha(raw)}for name in names for raw in [(path/name).read_bytes()]}
        return {'kind':'post-sandbox-byte-capture','files':rows,'bytes':sum(row['bytes']for row in rows.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def admit(self,value=None):return r.admit(self.recipe if value is None else value,self.native,self.freeze,self.plan,self.reserve,self.profile)
    def verify(self,recipe=True):
        self.ensure_carrier()
        return transport.verify_capture(self.root,self.native,self.freeze,self.plan,self.reserve,str(self.carrier),fixture.TARGET,self.record(),recipe=self.recipe if recipe else None)
    def trees(self,name):return Path(os.environ['NATIVE_RECIPE_TREE_FIXTURES'])/name
    def args(self,script,**options):
        args=[sys.executable,'-I','-B',str(HERE/script),'--source',self.root,'--target',fixture.TARGET]
        for name,value in [('native-freeze',self.native),('resource-freeze',self.freeze),('plan',self.plan),('reservation',self.reserve),('factory-recipe',self.recipe)]:
            path=self.base/(name+'.json');path.write_bytes(json.dumps(value,ensure_ascii=False).encode());path.chmod(0o600);args+=['--'+name,str(path)]
        for name,value in options.items():args+=['--'+name.replace('_','-'),str(value)]
        return args
    def test_closed_global_recipe_has_no_role_architecture_nonce_or_pin_cycle(self):
        self.assertEqual(self.recipe['roles'],list(w.ROLES));self.assertEqual(self.recipe['targets'],r.TARGETS)
        self.assertEqual(self.recipe['safari_pin_dependency'],'inputs/safari-extension/all')
        self.assertFalse(any(k in self.recipe for k in ('nonce','target','role','pins','operation','verified','signing_authorized')))
        self.assertEqual(self.recipe['source_sha256'],self.native['source_sha256'])
        self.assertNotEqual(self.recipe['source_sha256'],self.recipe['inputs']['native_freeze'])
    def test_actual_readonly_tool_contents_are_measured_and_result_owns_bytes(self):
        admitted=self.admit();self.assertEqual(admitted.digest(),b.sha(b.canonical(self.recipe)))
        row=json.loads(admitted.bytes());row['tools'].clear();self.assertEqual(json.loads(admitted.bytes()),self.recipe)
        with self.assertRaises(TypeError):r.VerifiedFactoryRecipe({'verified':True})
        with self.assertRaises(TypeError):admitted._raw=b'forged'
        with self.assertRaises(TypeError):type('Forged',(r.VerifiedFactoryRecipe,),{})
    def test_context_shapes_images_unknown_fields_and_boolean_aliases_refuse_before_measurement(self):
        cases=[[],{'image':'bad'},dict(self.recipe,schema=True),dict(self.recipe,extra='bad'),dict(self.recipe,compiler_image='image'),dict(self.recipe,targets=['aarch64-apple-darwin']),dict(self.recipe,roles=['agent'])]
        for value in cases:
            with self.subTest(value=value),mock.patch.object(r,'measure_tools',side_effect=AssertionError('must refuse before tool IO')),self.assertRaises(ValueError):self.admit(value)
    def test_source_freeze_document_hash_cannot_substitute_for_source_identity(self):
        row=copy.deepcopy(self.recipe);row['source_sha256']=row['inputs']['native_freeze']
        with mock.patch.object(r,'measure_tools',side_effect=AssertionError('preflight')),self.assertRaises(ValueError):self.admit(row)
    def test_every_frozen_context_and_implementation_commitment_is_required(self):
        for group in ('inputs','implementations'):
            for name in self.recipe[group]:
                row=copy.deepcopy(self.recipe);row[group][name]='1'*64
                with self.subTest(group=group,name=name),mock.patch.object(r,'measure_tools',side_effect=AssertionError('preflight')),self.assertRaises(ValueError):self.admit(row)
        for name in ('team_id','edition','release','safari_pin_dependency'):
            row=copy.deepcopy(self.recipe);row[name]='foreign'
            with mock.patch.object(r,'measure_tools',side_effect=AssertionError('preflight')),self.assertRaises(ValueError):self.admit(row)
    def test_tool_record_schema_bounds_and_images_refuse_without_opening_tools(self):
        cases=[]
        for change in (lambda x:x.clear(),lambda x:x.update(extra={}),lambda x:x.update(sdk={'image':'bad'}),lambda x:x['sdk'].update(files=True),lambda x:x['sdk'].update(entries=0),lambda x:x['sdk'].update(bytes=r.MAX_BYTES+1),lambda x:x['sdk'].update(sha256='0'*64)):
            row=copy.deepcopy(self.recipe);change(row['tools']);cases.append(row)
        for row in cases:
            with mock.patch.object(r,'measure_tools',side_effect=AssertionError('preflight')),self.assertRaises(ValueError):self.admit(row)
    def test_actual_tool_content_mismatch_does_not_silently_regenerate_expectations(self):
        row=copy.deepcopy(self.recipe);row['tools']['sdk']['sha256']='1'*64;before=copy.deepcopy(row)
        with self.assertRaises(ValueError):self.admit(row)
        self.assertEqual(row,before)
    def test_tree_digest_commits_files_directories_modes_and_confined_links(self):
        good=r.measure_tree(str(self.trees('good')));again=r.measure_tree(str(self.trees('good')));self.assertEqual(good,again)
        for name in ('different-bytes','different-mode','extra-empty-directory','different-link'):
            self.assertNotEqual(good['sha256'],r.measure_tree(str(self.trees(name)))['sha256'])
        self.assertEqual(good['files'],2);self.assertEqual(good['entries'],5)
    def test_tree_reader_refuses_mutable_root_links_specials_and_escape_aliases(self):
        mutable=self.base/'mutable';mutable.mkdir();(mutable/'data').write_bytes(b'x')
        with self.assertRaises((ValueError,OSError)):r.measure_tree(str(mutable))
        for name in ('symlink-root','special','absolute-link','escape-link','alias-dotdot-escape','cycle'):
            with self.subTest(name=name),self.assertRaises((ValueError,OSError)):r.measure_tree(str(self.trees(name)))
    def test_tree_limits_are_enforced_before_success(self):
        for values in ({'entry_limit':1},{'byte_limit':1},{'file_limit':1},{'entry_limit':True},{'seconds':True}):
            with self.subTest(values=values),self.assertRaises(ValueError):r.measure_tree(str(self.trees('good')),**values)
        with self.assertRaises(ValueError):r.measure_tree(str(self.trees('deep')))
    def test_actual_close_error_consumes_all_open_tree_descriptors(self):
        original_open,original_close=r.os.open,r.os.close;opened=[];raised=[False]
        def opening(*a,**k):fd=original_open(*a,**k);opened.append(fd);return fd
        def closing(fd):
            original_close(fd)
            if not raised[0]:raised[0]=True;raise OSError('after actual tree close')
        with mock.patch.object(r.os,'open',side_effect=opening),mock.patch.object(r.os,'close',side_effect=closing),self.assertRaises(OSError):r.measure_tree(str(self.trees('good')))
        self.assertTrue(raised[0])
        for fd in opened:
            with self.assertRaises(OSError):os.fstat(fd)
    def test_tree_budget_includes_final_hash_and_closes(self):
        original=r.sha;late=[False]
        def hashing(raw):value=original(raw);late[0]=True;return value
        with mock.patch.object(r,'sha',side_effect=hashing),mock.patch.object(r.time,'monotonic',side_effect=lambda:121 if late[0]else 0),self.assertRaises(ValueError):r.measure_tree(str(self.trees('good')))
        self.assertTrue(late[0]);r.measure_tree(str(self.trees('good')))
    def test_recipe_receipt_digest_propagates_for_every_role_without_pin_cycle(self):
        checksum=b.sha(b.canonical(self.recipe));resource={'resources_sha256':self.reserve['resources_sha256']}
        for role in w.ROLES:
            pins={'binding_sha256':'1'*64,'pins_sha256':'2'*64}if role=='safari-extension'else None
            row=w.phase_receipt(self.native,resource,self.reserve,fixture.TARGET,{},role,pins,checksum)
            self.assertEqual(row['factory_recipe_sha256'],checksum);self.assertFalse(row['signed']);self.assertFalse(row['installable'])
    def test_bad_recipe_stops_actual_builder_before_command_or_candidate_creation(self):
        stages=self.base/'stages';stages.mkdir(mode=0o700);output=self.base/'output';output.mkdir(mode=0o700)
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(stages),self.freeze,self.plan,self.reserve);row=copy.deepcopy(self.recipe);row['team_id']='BBBBBBBBBB'
        with mock.patch.object(w,'command',side_effect=AssertionError('must not compile')),self.assertRaises(ValueError):w.build(self.root,self.native,self.freeze,self.plan,self.reserve,stage,str(output),fixture.TARGET,recipe=row)
        self.assertEqual(list(output.iterdir()),[])
    def test_actual_recipe_build_binds_phase_and_does_not_gain_authority(self):
        self.ensure_built()
        checksum=b.sha(b.canonical(self.recipe));self.assertEqual(self.receipt['factory_recipe_sha256'],checksum)
        self.assertEqual(json.loads(self.files['UNSIGNED_AGENT_PHASE.json'])['factory_recipe_sha256'],checksum)
        for key in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified'):self.assertIs(self.receipt[key],False)
    def test_independent_verifier_requires_the_same_recipe_and_complete_receipt(self):
        with self.assertRaises(ValueError):self.verify(recipe=False)
        accepted=self.verify();self.assertEqual(accepted.summary()['factory_recipe_sha256'],b.sha(b.canonical(self.recipe)))
        manifest=json.loads(accepted.manifest_bytes());self.assertEqual(manifest['inputs']['factory_recipe'],accepted.summary()['factory_recipe_sha256'])
        self.assertFalse(accepted.summary()['signing_authorized']);self.assertFalse(accepted.summary()['source_provenance_verified'])
    def test_accepted_export_reimport_remeasures_recipe_tools(self):
        accepted=self.verify();output=self.base/'accepted';output.mkdir(mode=0o700)
        with b.root_directory(str(output))as root:accepted.export(root)
        record=self.record(output,transport.EXPORT_FILES)
        again=transport.verify_export_capture(self.root,self.native,self.freeze,self.plan,self.reserve,str(output),fixture.TARGET,record,recipe=self.recipe)
        self.assertEqual(again.manifest_bytes(),accepted.manifest_bytes());self.assertEqual(again.files(),accepted.files())
        with self.assertRaises(ValueError):transport.verify_export_capture(self.root,self.native,self.freeze,self.plan,self.reserve,str(output),fixture.TARGET,record)
    def test_cli_recipe_build_and_verify_use_actual_closed_inputs(self):
        stages=self.base/'cli-stages';stages.mkdir(mode=0o700);output=self.base/'cli-output';output.mkdir(mode=0o700)
        stage,_=b.assemble(fixture.RESOURCE_ROOT,str(stages),self.freeze,self.plan,self.reserve)
        args=self.args('build-macos-native.py',resource_stage=stage,output_parent=output,stage_nonce='a'*32)
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=300);self.assertEqual(result.returncode,0,(result.stdout,result.stderr));row=json.loads(result.stdout);self.assertEqual(row['factory_recipe_sha256'],b.sha(b.canonical(self.recipe)))
        with b.root_directory(row['path'])as root:
            names,_=w.inventory(root);binary_path='Agent/'+fixture.TARGET+'/'+fixture.CFG['binary'];binary=b.read_file(root,binary_path,w.ARTIFACT_LIMIT);files={name:b.read_file(root,name,2*1024*1024)for name in names-{binary_path}}
        w.export_bytes(str(self.carrier),binary,files);self.carrier_ready=True
        capture=self.base/'capture.json';capture.write_bytes(b.canonical(self.record()));capture.chmod(0o600)
        args=self.args('verify-macos-native.py',transport_root=self.carrier,capture_record=capture)
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=300);self.assertEqual(result.returncode,0,(result.stdout,result.stderr));self.assertEqual(json.loads(result.stdout)['factory_recipe_sha256'],row['factory_recipe_sha256'])

    def test_readonly_root_with_writable_child_mount_is_refused(self):
        root=Path(os.environ['NATIVE_RECIPE_MIXED_DIRECTORY']);part=root/'part'
        self.assertTrue(os.statvfs(root).f_flag&os.ST_RDONLY);self.assertFalse(os.statvfs(part).f_flag&os.ST_RDONLY)
        (part/'mutable').write_bytes(b'fixture')
        with self.assertRaises(ValueError):r.measure_tree(str(root))
        self.assertEqual((part/'mutable').read_bytes(),b'fixture')
    def test_readonly_root_with_writable_file_bind_is_refused(self):
        root=Path(os.environ['NATIVE_RECIPE_MIXED_LEAF']);leaf=root/'data';before=leaf.stat()
        self.assertTrue(os.statvfs(root).f_flag&os.ST_RDONLY)
        fd=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:self.assertFalse(os.fstatvfs(fd).f_flag&os.ST_RDONLY)
        finally:os.close(fd)
        with self.assertRaises(ValueError):r.measure_tree(str(root))
        after=leaf.stat();self.assertEqual(b.metadata(before),b.metadata(after))

if __name__=='__main__':
    tests=list(unittest.defaultTestLoader.loadTestsFromTestCase(FactoryRecipe));group=os.environ.get('NATIVE_RECIPE_TEST_GROUP','all')
    grouped={'transport':{'test_actual_recipe_build_binds_phase_and_does_not_gain_authority','test_independent_verifier_requires_the_same_recipe_and_complete_receipt','test_accepted_export_reimport_remeasures_recipe_tools'},'cli':{'test_cli_recipe_build_and_verify_use_actual_closed_inputs'}}
    if group=='contract':tests=[t for t in tests if t.id().split('.')[-1]not in grouped['transport']|grouped['cli']]
    elif group!='all':
        if group not in grouped:raise SystemExit('unknown recipe test group')
        tests=[t for t in tests if t.id().split('.')[-1]in grouped[group]]
    suite=unittest.TestSuite(tests);names=sorted(test.id().split('.')[-1]for test in suite);result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('FACTORY_RECIPE_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}));raise SystemExit(0 if result.wasSuccessful()else 1)
