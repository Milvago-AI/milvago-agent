"""Bounded unsigned bundle assembly fixtures, not a signed release."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import copy,importlib.util,json,os,plistlib,shutil,stat,tempfile,unittest
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
def module(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
fixture=module('assembly_fixture','test-build-macos-native.py')
assembly=module('assembly','assemble-macos-review.py');worker=assembly.worker;b=assembly.resources


class ReviewAssembly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);cls.roles={}
        root,native,freeze,plan,reserve=fixture.settings()
        captured,profile,_=worker.source_context(root,native,freeze)
        for role in ['review','code-verifier']:
            base=Path(cls.saved.name)/role;base.mkdir(mode=0o700)
            stage_root=base/'resources';stage_root.mkdir(mode=0o700)
            out=base/'output';out.mkdir(mode=0o700)
            stage,_=b.assemble(fixture.RESOURCE_ROOT,str(stage_root),freeze,plan,reserve)
            candidate,_=worker.build(root,native,freeze,plan,reserve,stage,str(out),fixture.TARGET,role=role)
            selected=worker.select_role_profile(captured,profile,native,role)
            binary,_,_=worker.role_paths(selected,fixture.TARGET,role)
            with b.root_directory(candidate)as fd:files,_=worker.inventory(fd)
            cls.roles[role]={'binary':(Path(candidate)/binary).read_bytes(),'files':{p:(Path(candidate)/p).read_bytes()for p in files if p!=binary}}
    @classmethod
    def tearDownClass(cls):cls.saved.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);self.output=self.base/'out';self.output.mkdir(mode=0o700)
        self.carriers={};self.captures={}
        for role in ['review','code-verifier']:
            root=self.base/role;root.mkdir(mode=0o700)
            for name in assembly.transport.FILES:(root/name).touch(mode=0o600)
            worker.export_bytes(str(root),self.roles[role]['binary'],self.roles[role]['files'],role)
            self.carriers[role]=root;self.captures[role]=self.record(role)
    def record(self,role):
        files={name:{'bytes':(self.carriers.get(role,self.base/role)/name).stat().st_size,'sha256':b.sha((self.carriers.get(role,self.base/role)/name).read_bytes())}for name in assembly.transport.FILES}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(v['bytes']for v in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def args(self):return (*fixture.settings(),str(self.carriers['review']),self.captures['review'],str(self.carriers['code-verifier']),self.captures['code-verifier'],fixture.TARGET)
    def build(self,**kwargs):return assembly.assemble(*self.args(),str(self.output),**kwargs)
    def test_assembly_places_both_exact_binaries_together_and_closes_the_tree(self):
        path,receipt=self.build();app=Path(path)/assembly.APP
        self.assertEqual((app/'MacOS/milvago-macos-review').read_bytes(),self.roles['review']['binary'])
        self.assertEqual((app/'MacOS/milvago-code-verifier').read_bytes(),self.roles['code-verifier']['binary'])
        self.assertEqual(plistlib.loads((app/'Info.plist').read_bytes())['CFBundleVersion'],'9.99.1')
        self.assertEqual(receipt['kind'],'unsigned-review-bundle-assembly');self.assertEqual(receipt['reservation_id'],fixture.settings()[-1]['reservation_id'])
        with b.root_directory(path)as fd:files,_=worker.inventory(fd)
        self.assertEqual(files,set(receipt['files'])|{assembly.RECEIPT});self.assertEqual(len(files),6)
        self.assertFalse((app/'_CodeSignature').exists())
        for p in Path(path).rglob('*'):self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o700 if p.is_dir()else 0o600)
    def test_role_entitlements_remain_separate_and_receipt_grants_no_authority(self):
        path,receipt=self.build()
        self.assertEqual(plistlib.loads((Path(path)/'Signing/review.entitlements').read_bytes()),{})
        self.assertEqual(plistlib.loads((Path(path)/'Signing/code-verifier.entitlements').read_bytes()),{'com.apple.security.app-sandbox':True})
        for key in ['signed','installable','source_provenance_verified','source_to_signed_artifact_verified','global_release_availability_verified','signing_authorized']:self.assertIs(receipt[key],False)
    def test_swapped_roles_or_capture_records_refuse_before_publication(self):
        args=list(self.args());args[5],args[7]=args[7],args[5];args[6],args[8]=args[8],args[6]
        with self.assertRaises((ValueError,OSError)):assembly.assemble(*args,str(self.output))
        args=list(self.args());args[6],args[8]=args[8],args[6]
        with self.assertRaises(ValueError):assembly.assemble(*args,str(self.output))
        self.assertEqual(list(self.output.iterdir()),[])
    def test_forged_capture_or_reservation_and_wrong_target_refuse_before_publication(self):
        for index in [4,6,8,9]:
            args=list(self.args())
            if index==4:args[index]['release']='9.99.2'
            elif index==9:args[index]='x86_64-unknown-linux-gnu'
            else:
                args[index]=copy.deepcopy(args[index]);args[index]['files']['agent.bin']['sha256']='a'*64
            with self.assertRaises(ValueError):assembly.assemble(*args,str(self.output))
        self.assertEqual(list(self.output.iterdir()),[])
    def test_extra_helper_carrier_file_is_not_copied_into_the_bundle(self):
        carrier=self.carriers['code-verifier']/'resources.json';value=json.loads(carrier.read_bytes());value['files']['unexpected']='eA=='
        carrier.write_bytes(b.canonical(value));self.captures['code-verifier']=self.record('code-verifier')
        with self.assertRaises(ValueError):self.build()
        self.assertEqual(list(self.output.iterdir()),[])
    def test_prepared_bytes_survive_transport_removal_and_do_not_alias_captures(self):
        output,receipt=assembly.prepare(*self.args());original=copy.deepcopy(receipt['transports'])
        self.captures['review']['bytes']=1
        for path in self.carriers.values():shutil.rmtree(path)
        self.assertEqual(receipt['transports'],original)
        self.assertEqual(output[assembly.APP+'MacOS/milvago-code-verifier'],self.roles['code-verifier']['binary'])
    def test_existing_candidate_is_never_overwritten_or_claimed_as_owned(self):
        nonce='a'*32;native=fixture.settings()[1];path=self.output/('review-bundle-'+native['edition']+'-9.99.1-'+nonce);path.mkdir(mode=0o700);(path/'keep').write_bytes(b'keep');state={}
        with self.assertRaises(FileExistsError):self.build(stage_nonce=nonce,state=state)
        self.assertNotIn('candidate_path',state);self.assertEqual((path/'keep').read_bytes(),b'keep')
    def test_output_symlink_and_permissive_directory_are_refused(self):
        self.output.chmod(0o755)
        with self.assertRaises(ValueError):self.build()
        self.output.chmod(0o700);link=self.base/'link';link.symlink_to(self.output,target_is_directory=True)
        with self.assertRaises(OSError):assembly.assemble(*self.args(),str(link))
        self.assertEqual(list(self.output.iterdir()),[])
    def test_partial_write_retains_an_incomplete_stage_for_reconciliation(self):
        state={}
        with mock.patch.object(assembly.os,'write',return_value=0),self.assertRaises(ValueError):self.build(state=state)
        self.assertIn('candidate_path',state);self.assertFalse((Path(state['candidate_path'])/assembly.RECEIPT).exists())
    def test_unexpected_entry_or_permissions_before_publication_are_detected(self):
        original=assembly._check
        for change in ['entry','mode']:
            state={};once=[False]
            def checking(root,expected):
                if not once[0]:
                    once[0]=True
                    if change=='entry':fd=os.open('extra',os.O_CREAT|os.O_WRONLY,0o600,dir_fd=root);os.close(fd)
                    else:os.chmod('Milvago Review.app',0o755,dir_fd=root)
                return original(root,expected)
            with mock.patch.object(assembly,'_check',side_effect=checking),self.assertRaises(ValueError):self.build(state=state)
            self.assertFalse((Path(state['candidate_path'])/assembly.RECEIPT).exists())
    def test_intermediate_close_error_does_not_close_a_reused_descriptor(self):
        original=os.close;state={};sentinel=[];closed=[];injected_at=[]
        def closing(fd):
            selected=False
            if state.get('candidate_path') and not sentinel:
                try:selected=os.readlink('/proc/self/fd/'+str(fd))==state['candidate_path']+'/Milvago Review.app'
                except OSError:pass
            original(fd);closed.append(fd)
            if selected:
                injected_at.append(len(closed)-1)
                replacement=os.open('/dev/null',os.O_RDONLY|os.O_CLOEXEC);sentinel.append(replacement)
                self.assertEqual(replacement,fd)
                raise OSError('synthetic close after descriptor release')
        try:
            with mock.patch.object(assembly.os,'close',side_effect=closing),self.assertRaises(OSError):self.build(state=state)
            self.assertEqual(len(sentinel),1);os.fstat(sentinel[0]);self.assertEqual(closed[injected_at[0]:].count(sentinel[0]),1)
            self.assertFalse((Path(state['candidate_path'])/assembly.RECEIPT).exists())
        finally:
            for fd in sentinel:original(fd)
    def test_late_close_error_does_not_return_a_successful_stage(self):
        original=os.close;state={};raised=[False]
        def closing(fd):
            selected=False
            if state.get('candidate_path') and (Path(state['candidate_path'])/assembly.RECEIPT).exists():
                try:selected=os.readlink('/proc/self/fd/'+str(fd))==state['candidate_path']
                except OSError:pass
            original(fd)
            if selected and not raised[0]:raised[0]=True;raise OSError('synthetic close error')
        with mock.patch.object(assembly.os,'close',side_effect=closing),self.assertRaises(OSError):self.build(state=state)
        self.assertTrue(raised[0]);self.assertIn('candidate_path',state)
    def test_common_path_helpers_preserve_ownership_after_intermediate_close_errors(self):
        original=os.close
        for which in ['root','read','write','cargo']:
            with self.subTest(helper=which):
                base=self.base/which;base.mkdir(mode=0o700);(base/'child').mkdir(mode=0o700);(base/'child/grandchild').mkdir(mode=0o700)
                (base/'child/grandchild/blob').write_bytes(b'x'*64)
                root=os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);sentinel=[];closed=[];injected_at=[]
                def closing(fd):
                    selected=False
                    if not sentinel:
                        try:selected=os.readlink('/proc/self/fd/'+str(fd))==str(base/'child')
                        except OSError:pass
                    original(fd);closed.append(fd)
                    if selected:
                        injected_at.append(len(closed)-1)
                        replacement=os.open('/dev/null',os.O_RDONLY|os.O_CLOEXEC);sentinel.append(replacement)
                        self.assertEqual(replacement,fd);raise OSError('synthetic close after descriptor release')
                try:
                    with mock.patch.object(os,'close',side_effect=closing),self.assertRaises(OSError):
                        if which=='root':
                            with b.root_directory(str(base/'child/grandchild')):self.fail('close error ignored')
                        elif which=='read':b.read_file(root,'child/grandchild/blob')
                        elif which=='write':b._write(root,'child/grandchild/new',b'x')
                        else:worker.cargo_bytes(root,'child/grandchild/blob')
                    self.assertEqual(len(sentinel),1);os.fstat(sentinel[0]);self.assertEqual(closed[injected_at[0]:].count(sentinel[0]),1)
                finally:
                    original(root)
                    for fd in sentinel:original(fd)
    def test_cli_assembles_six_files_and_reports_only_unsigned_status(self):
        root,native,freeze,plan,reserve=fixture.settings();args=[sys.executable,'-I','-B',str(HERE/'assemble-macos-review.py'),'--source',root,'--target',fixture.TARGET,'--review-root',str(self.carriers['review']),'--verifier-root',str(self.carriers['code-verifier']),'--output-parent',str(self.output)]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('review-capture',self.captures['review']),('verifier-capture',self.captures['code-verifier'])]:
            path=self.base/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        if os.environ.get('ASSEMBLY_EXPORT_ROOT'):args+=['--export-root',os.environ['ASSEMBLY_EXPORT_ROOT']]
        result=fixture.subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stdout);row=json.loads(result.stdout)
        self.assertEqual(row['status'],'unsigned_review_bundle_assembled');self.assertFalse(row['signed']);self.assertFalse(row['installable']);self.assertFalse(row['signing_authorized'])
        with b.root_directory(row['path'])as fd:files,_=worker.inventory(fd)
        self.assertEqual(len(files),6)
        if os.environ.get('ASSEMBLY_EXPORT_ROOT'):
            with b.root_directory(os.environ['ASSEMBLY_EXPORT_ROOT'])as fd:
                payload={name:b.read_file(fd,name,worker.ARTIFACT_LIMIT)for name in assembly.transport.FILES}
            self.assertEqual(json.loads(payload['resources.json'])['kind'],assembly.TRANSPORT_KIND)
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)}for name,raw in payload.items()},'candidate_files':6,'source_provenance_verified':False}))
    def test_common_readers_close_directories_after_leaf_close_errors(self):
        original_close,original_open=os.close,os.open
        for which in ['read','cargo']:
            with self.subTest(helper=which):
                base=self.base/('leaf-'+which);base.mkdir(mode=0o700);(base/'child').mkdir(mode=0o700)
                (base/'child/grandchild').mkdir(mode=0o700);(base/'child/grandchild/blob').write_bytes(b'x'*64)
                root=original_open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);directories=[];raised=[]
                def opening(path,flags,*args,**kwargs):
                    fd=original_open(path,flags,*args,**kwargs)
                    if path=='grandchild' and flags&os.O_DIRECTORY:directories.append(fd)
                    return fd
                def closing(fd):
                    try:selected=os.readlink('/proc/self/fd/'+str(fd))==str(base/'child/grandchild/blob')
                    except OSError:selected=False
                    original_close(fd)
                    if selected:raised.append(fd);raise OSError('synthetic leaf close error')
                try:
                    with mock.patch.object(os,'open',side_effect=opening),mock.patch.object(os,'close',side_effect=closing),self.assertRaises(OSError):
                        if which=='read':b.read_file(root,'child/grandchild/blob')
                        else:worker.cargo_bytes(root,'child/grandchild/blob')
                    self.assertEqual(len(raised),1);self.assertEqual(len(directories),1)
                    with self.assertRaises(OSError)as failure:os.fstat(directories[0])
                    self.assertEqual(failure.exception.errno,9)
                finally:
                    original_close(root)
                    for fd in directories:
                        try:original_close(fd)
                        except OSError:pass


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ReviewAssembly);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('REVIEW_ASSEMBLY_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
