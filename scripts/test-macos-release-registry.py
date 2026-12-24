"""Run only in an offline, bounded filesystem sandbox with synthetic claims."""
import sys
if not sys.flags.isolated:raise SystemExit('Use isolated Python')
import copy,ctypes,errno,hashlib,importlib.util,json,os,stat,tempfile,threading,types,unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('release_registry',Path(__file__).with_name('macos-release-registry.py'))
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

class Registry(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['RELEASE_REGISTRY_WORK']);self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);self.path=self.base/'ledger';self.path.mkdir(mode=0o700)
        self.root=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);self.addCleanup(os.close,self.root)
        self.value={'schema':1,'kind':'local-macos-release-claim','edition':'community','release':'9.99.1','coordinator_nonce':'a'*32,'team_id':'AAAAAAAAAA',
            'source_sha256':'1'*64,'resource_reservation_sha256':'2'*64,'resource_freeze_sha256':'3'*64,'recipe_sha256':'4'*64}
    def claim(self):return r.claim(self.root,self.value)
    def sha(self,text):return hashlib.sha256(text.encode()).hexdigest()
    def result(self,phase,role,target):
        intent=r.start(self.root,self.value,phase,role,target)
        return r.finish(self.root,self.value,intent,self.sha(phase+role+target),123)
    def unsigned(self,role,target=r.TARGETS[0]):return self.result('unsigned',role,target)
    def signed(self,role,target=r.TARGETS[0]):
        self.unsigned(role,target);return self.result('signed',role,target)
    def test_claim_is_private_exact_and_local_only(self):
        self.assertEqual(self.claim(),self.value)
        leaf=self.path/'community-9.99.1--claim.json'
        self.assertEqual(leaf.read_bytes(),r.canonical(self.value)+b'\n')
        self.assertEqual(leaf.stat().st_nlink,1);self.assertEqual(stat.S_IMODE(leaf.stat().st_mode),0o600)
        self.assertNotIn('signing_authorized',self.value);self.assertNotIn('global_availability_verified',self.value)
    def test_mutable_directory_entry_link_count_is_not_a_root_replacement(self):
        original=os.fstat;observed=[]
        def counting(fd):
            info=original(fd)
            if fd==self.root:
                fields=list(info);fields[3]=2+len(list(self.path.iterdir()));info=os.stat_result(fields);observed.append(info.st_nlink)
            return info
        with mock.patch.object(r.os,'fstat',side_effect=counting):
            self.assertEqual(self.claim(),self.value)
            intention=r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
            self.assertEqual(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])['intention'],intention)
        self.assertGreater(max(observed),min(observed));self.assertIsNone(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])['result'])
    def test_unlinked_private_directory_descriptor_is_refused(self):
        self.path.rmdir();self.assertEqual(os.fstat(self.root).st_nlink,0)
        with self.assertRaises(r.Refused):r._private(self.root)
    def test_repeating_claim_keeps_nonce_and_rejects_new_owner_or_inputs(self):
        self.claim();self.assertEqual(self.claim(),self.value)
        for key,value in [('coordinator_nonce','b'*32),('source_sha256','5'*64),('team_id','BBBBBBBBBB'),('recipe_sha256','6'*64)]:
            changed={**self.value,key:value}
            with self.assertRaises(r.Conflict):r.claim(self.root,changed)
        self.assertEqual(len(list(self.path.iterdir())),1)
    def test_malformed_claims_and_images_never_create_a_record(self):
        cases=[('schema',True),('kind','remote-authority'),('edition',[]),('release','1.02.3'),('release','../9.99.1'),('release','65536.1.0'),
            ('coordinator_nonce','0'*32),('coordinator_nonce','a'*31),('team_id',''),('team_id','TEAM-ID!12'),('source_sha256',{'image':'fixture'}),('source_sha256','0'*64)]
        for key,value in cases:
            with self.subTest(key=key,value=value),self.assertRaises(r.Refused):r.claim(self.root,{**self.value,key:value})
        for value in [None,[],{**self.value,'global_availability_verified':True}]:
            with self.assertRaises(r.Refused):r.claim(self.root,value)
        self.assertEqual(list(self.path.iterdir()),[])
    def test_intention_only_never_authorizes_a_second_execution(self):
        self.claim();intent=r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        self.assertEqual(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0]),{'intention':intent,'result':None})
        with self.assertRaises(r.Conflict):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        result=r.finish(self.root,self.value,intent,'5'*64,100)
        self.assertEqual(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])['result'],result)
        with self.assertRaises(r.Conflict):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
    def test_results_are_idempotent_but_changed_objects_are_refused(self):
        self.claim();intent=r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0]);result=r.finish(self.root,self.value,intent,'5'*64,100)
        self.assertEqual(r.finish(self.root,self.value,intent,'5'*64,100),result)
        for sha,size in [('6'*64,100),('5'*64,101)]:
            with self.assertRaises(r.Conflict):r.finish(self.root,self.value,intent,sha,size)
        self.assertEqual(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])['result'],result)
    def test_signed_roles_require_their_matching_unsigned_result(self):
        self.claim()
        with self.assertRaises(r.Refused):r.start(self.root,self.value,'signed','agent',r.TARGETS[0])
        unsigned=self.unsigned('agent');signed=self.result('signed','agent',r.TARGETS[0])
        self.assertEqual(signed['object_kind'],'verified-signed-role-observation')
        intent=r.observe(self.root,self.value,'signed','agent',r.TARGETS[0])['intention']
        self.assertEqual(intent['parents'],{'unsigned/agent/'+r.TARGETS[0]:r.fingerprint(unsigned)})
        with self.assertRaises(r.Refused):r.start(self.root,self.value,'signed','agent',r.TARGETS[1])
    def test_complete_dependency_order_binds_pins_provider_and_containing_app(self):
        self.claim()
        with self.assertRaises(r.Refused):r.start(self.root,self.value,'inputs','safari-extension','all')
        for target in r.TARGETS:self.signed('agent',target)
        pins=self.result('inputs','safari-extension','all');self.assertEqual(pins['object_kind'],'safari-agent-pin-input')
        target=r.TARGETS[0]
        self.signed('safari-extension',target);self.signed('network-provider',target)
        self.result('inputs','containing-app',target)
        self.unsigned('containing-app',target);app=self.result('signed','containing-app',target)
        self.assertEqual(app['slot'],'signed/containing-app/'+target)
        with self.assertRaises(r.Refused):self.result('signed','review',target)
        self.signed('code-verifier',target);self.signed('review',target)
    def test_application_input_requires_only_same_target_signed_agent_and_has_distinct_kind(self):
        self.claim();target,other=r.TARGETS
        self.signed('agent',other)
        with self.assertRaises(r.Refused):r.start(self.root,self.value,'inputs','containing-app',target)
        self.signed('agent',target);pin=self.result('inputs','containing-app',target)
        row=r.observe(self.root,self.value,'inputs','containing-app',target)
        agent=r.observe(self.root,self.value,'signed','agent',target)['result']
        self.assertEqual(row['intention']['parents'],{'signed/agent/'+target:r.fingerprint(agent)})
        self.assertEqual(pin['object_kind'],'containing-app-agent-pin-input')
        app=r.start(self.root,self.value,'unsigned','containing-app',target)
        self.assertEqual(app['parents'],{'inputs/containing-app/'+target:r.fingerprint(pin)})
        with self.assertRaises(r.Refused):r.start(self.root,self.value,'unsigned','containing-app',other)
        with self.assertRaises(r.Refused):r.start(self.root,self.value,'inputs','containing-app','all')
        leaf=self.path/r._leaf(self.value,pin['slot'],'result');before=leaf.read_bytes()
        altered={**pin,'object_kind':'safari-agent-pin-input'};leaf.write_bytes(r.canonical(altered)+b'\n')
        with self.assertRaises(r.Refused):r.observe(self.root,self.value,'inputs','containing-app',target)
        leaf.write_bytes(before);self.assertEqual(r.observe(self.root,self.value,'inputs','containing-app',target)['result'],pin)
    def test_application_input_can_be_produced_before_other_agent_or_child_signing(self):
        self.claim();target=r.TARGETS[0];self.signed('agent',target)
        pin=self.result('inputs','containing-app',target)
        app=r.start(self.root,self.value,'unsigned','containing-app',target)
        self.assertEqual(set(app['parents']),{pin['slot']})
        with self.assertRaises(r.Refused):r.start(self.root,self.value,'inputs','safari-extension','all')
    def test_application_operation_binds_original_same_target_input_and_refuses_legacy_context(self):
        self.claim();target=r.TARGETS[0];self.signed('agent',target);pin=self.result('inputs','containing-app',target)
        intent=r.start(self.root,self.value,'unsigned','containing-app',target);context=self.operation_inputs()
        for value in [None,'9'*64,{'image':'fixture'}]:
            context['application_input']=value
            with self.assertRaises(r.Refused):self.begin_operation(intent,context)
        context['application_input']=pin['artifact_sha256'];legacy=copy.deepcopy(context);legacy.pop('application_input')
        with self.assertRaises(r.Refused):self.begin_operation(intent,legacy)
        self.begin_operation(intent,context);leaf=self.path/r._leaf(self.value,pin['slot'],'result');before=leaf.read_bytes()
        leaf.write_bytes(r.canonical({**pin,'artifact_sha256':'9'*64})+b'\n')
        with self.assertRaises(r.Refused):r.observe_unsigned_operation(self.root,self.value,intent)
        leaf.write_bytes(before);self.assertTrue(r.observe_unsigned_operation(self.root,self.value,intent)['plans_complete'])
    def test_changed_parent_observation_breaks_its_pending_descendant(self):
        self.claim();parent=self.unsigned('agent');intent=r.start(self.root,self.value,'signed','agent',r.TARGETS[0])
        name=r._leaf(self.value,parent['slot'],'result');altered={**parent,'artifact_sha256':'9'*64}
        (self.path/name).write_bytes(r.canonical(altered)+b'\n')
        with self.assertRaises(r.Refused):r.finish(self.root,self.value,intent,'7'*64,100)
        self.assertFalse((self.path/r._leaf(self.value,intent['slot'],'result')).exists())
    def runtime_inputs(self, target=None):
        target = r.TARGETS[0] if target is None else target
        for architecture in r.TARGETS:self.signed('agent',architecture)
        self.result('inputs','safari-extension','all')
        self.signed('code-verifier',target);self.signed('review',target);self.signed('network-provider',target)
    def test_runtime_request_retains_both_agents_exact_pins_and_selected_helpers(self):
        self.claim();target=r.TARGETS[0]
        def refused():
            with self.assertRaises(r.Refused):r.start(self.root,self.value,'request','runtime-release',target)
            self.assertFalse((self.path/r._leaf(self.value,'request/runtime-release/'+target,'intention')).exists())
        refused();self.signed('agent',r.TARGETS[0]);refused();self.signed('agent',r.TARGETS[1]);refused()
        self.result('inputs','safari-extension','all');refused();self.signed('code-verifier',target);refused();self.signed('review',target);refused();self.signed('network-provider',target)
        intent=r.start(self.root,self.value,'request','runtime-release',target)
        expected={'signed/agent/'+arch for arch in r.TARGETS}|{'signed/'+role+'/'+target for role in ('code-verifier','review','network-provider')}|{'inputs/safari-extension/all'}
        self.assertEqual(set(intent['parents']),expected)
        for slot in expected:
            self.assertEqual(intent['parents'][slot],r.fingerprint(r.observe(self.root,self.value,*slot.split('/'))['result']))
    def test_runtime_request_cannot_substitute_targets_executable_roles_or_package_source(self):
        self.claim();self.runtime_inputs()
        for phase,role,target in [('request','runtime-release','all'),('request','agent',r.TARGETS[0]),('request','package-source',r.TARGETS[0]),('signed','runtime-release',r.TARGETS[0]),('unsigned','runtime-release',r.TARGETS[0]),('request','runtime-release',r.TARGETS[1])]:
            with self.assertRaises(r.Refused):r.start(self.root,self.value,phase,role,target)
        self.assertIsNone(r.observe(self.root,self.value,'request','runtime-release',r.TARGETS[0])['intention'])
    def test_runtime_request_result_has_its_own_closed_kind_and_bound(self):
        self.claim();self.runtime_inputs();intent=r.start(self.root,self.value,'request','runtime-release',r.TARGETS[0])
        for size in [False,0,16385,1024*1024]:
            with self.assertRaises(r.Refused):r.finish(self.root,self.value,intent,'7'*64,size)
        value=r.finish(self.root,self.value,intent,'7'*64,16384);self.assertEqual(value['object_kind'],'runtime-release-signing-request')
        self.assertNotIn('signing_authorized',value);self.assertNotIn('source_provenance_verified',value)
        self.assertEqual(r.finish(self.root,self.value,intent,'7'*64,16384),value)
    def test_runtime_request_changed_dependent_capture_prevents_finish_until_exact_reconciliation(self):
        self.claim();self.runtime_inputs();intent=r.start(self.root,self.value,'request','runtime-release',r.TARGETS[0]);slot='signed/agent/'+r.TARGETS[1]
        record=r.observe(self.root,self.value,*slot.split('/'))['result'];leaf=self.path/r._leaf(self.value,slot,'result');original=leaf.read_bytes()
        leaf.write_bytes(r.canonical({**record,'artifact_sha256':'9'*64})+b'\n')
        with self.assertRaises(r.Refused):r.finish(self.root,self.value,intent,'7'*64,100)
        self.assertFalse((self.path/r._leaf(self.value,intent['slot'],'result')).exists())
        leaf.write_bytes(original);value=r.finish(self.root,self.value,intent,'7'*64,100);self.assertEqual(value['artifact_sha256'],'7'*64)
    def test_runtime_request_pending_intention_never_permits_automatic_rerun(self):
        self.claim();self.runtime_inputs();intent=r.start(self.root,self.value,'request','runtime-release',r.TARGETS[0]);observed=r.observe(self.root,self.value,'request','runtime-release',r.TARGETS[0]);self.assertEqual(observed,{'intention':intent,'result':None})
        with self.assertRaises(r.Conflict):r.start(self.root,self.value,'request','runtime-release',r.TARGETS[0])
        result=r.finish(self.root,self.value,intent,'7'*64,100)
        for digest,size in [('8'*64,100),('7'*64,101)]:
            with self.assertRaises(r.Conflict):r.finish(self.root,self.value,intent,digest,size)
        self.assertEqual(r.observe(self.root,self.value,'request','runtime-release',r.TARGETS[0])['result'],result)
    def test_unknown_slots_architectures_and_cross_edition_claims_are_refused(self):
        self.claim()
        for phase,role,target in [('signed','unknown',r.TARGETS[0]),('unsigned','agent','all'),('inputs','agent','all'),('inputs','safari-extension',r.TARGETS[0]),('unsigned','../agent',r.TARGETS[0])]:
            with self.assertRaises(r.Refused):r.start(self.root,self.value,phase,role,target)
        other={**self.value,'edition':'commercial'}
        with self.assertRaises((r.Refused,FileNotFoundError)):r.start(self.root,other,'unsigned','agent',r.TARGETS[0])
        r.claim(self.root,other);self.assertIsNone(r.observe(self.root,other,'unsigned','agent',r.TARGETS[0])['intention'])
    def test_object_hash_size_and_full_manifest_kind_are_checked(self):
        self.claim();intent=r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        for digest,size in [('0'*64,10),('f'*63,10),({'image':'data'},10),('f'*64,True),('f'*64,0),('f'*64,1024*1024+1)]:
            with self.assertRaises(r.Refused):r.finish(self.root,self.value,intent,digest,size)
        result=r.finish(self.root,self.value,intent,'5'*64,10);self.assertEqual(result['object_kind'],'closed-unsigned-phase-manifest')
    def test_forged_or_changed_intention_cannot_be_finished(self):
        self.claim();intent=r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        for changed in [{**intent,'claim_sha256':'9'*64},{**intent,'slot':'unsigned/review/'+r.TARGETS[0]},{**intent,'parents':{'unexpected':'a'*64}},{**intent,'extra':True}]:
            with self.assertRaises((r.Refused,FileNotFoundError)):r.finish(self.root,self.value,changed,'5'*64,100)
        self.assertIsNone(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])['result'])
    def test_unknown_truncated_and_noncanonical_records_are_not_repaired(self):
        self.claim();leaf=self.path/'community-9.99.1--claim.json'
        for raw in [b'{',json.dumps(self.value,indent=2).encode(),r.canonical({**self.value,'unexpected':True})+b'\n',b'{"schema":1,"schema":1}',b' '*16385,b'\xff']:
            leaf.write_bytes(raw)
            with self.assertRaises((r.Refused,r.WriteUncertain)):self.claim()
            self.assertEqual(leaf.read_bytes(),raw)
    def test_links_fifos_and_nonprivate_files_are_refused_without_following(self):
        outside=self.base/'outside';outside.write_text('kept');leaf=self.path/'community-9.99.1--claim.json'
        leaf.symlink_to(outside)
        with self.assertRaises((r.Refused,r.WriteUncertain,OSError)):self.claim()
        leaf.unlink();os.link(outside,leaf)
        with self.assertRaises((r.Refused,r.WriteUncertain)):self.claim()
        leaf.unlink();os.mkfifo(leaf)
        with self.assertRaises((r.Refused,r.WriteUncertain)):self.claim()
        leaf.unlink();self.claim();leaf.chmod(0o644)
        with self.assertRaises((r.Refused,r.WriteUncertain)):self.claim()
        self.assertEqual(outside.read_text(),'kept')
    def test_private_root_and_noninheritable_descriptor_are_required(self):
        self.path.chmod(0o755)
        with self.assertRaises(r.Refused):self.claim()
        self.path.chmod(0o700);os.set_inheritable(self.root,True)
        try:
            with self.assertRaises(r.Refused):self.claim()
        finally:os.set_inheritable(self.root,False)
        with mock.patch.object(r,'_acl_safe',return_value=False),self.assertRaises(r.Refused):self.claim()
    def test_retained_directory_is_used_after_its_name_is_replaced(self):
        original=self.base/'original';self.path.rename(original);self.path.mkdir(mode=0o700)
        self.claim();self.assertEqual(list(self.path.iterdir()),[])
        self.assertTrue((original/'community-9.99.1--claim.json').is_file())
    def test_concurrent_claims_cannot_acquire_the_same_version_twice(self):
        outcomes=[];barrier=threading.Barrier(2)
        def run(nonce):
            barrier.wait()
            try:outcomes.append(('ok',r.claim(self.root,{**self.value,'coordinator_nonce':nonce})))
            except (r.Refused,OSError):outcomes.append(('refused',None))
        threads=[threading.Thread(target=run,args=(letter*32,))for letter in ('a','b')]
        for thread in threads:thread.start()
        for thread in threads:thread.join(5);self.assertFalse(thread.is_alive())
        self.assertEqual(len(outcomes),2);self.assertLessEqual(sum(row[0]=='ok'for row in outcomes),1)
        self.assertEqual(len(list(self.path.iterdir())),1)
        stored=json.loads(next(self.path.iterdir()).read_bytes());self.assertIn(stored['coordinator_nonce'],('a'*32,'b'*32))
    def test_short_write_is_uncertain_and_never_replaced(self):
        self.claim();original=os.write;count=[0]
        def partial(fd,data):
            count[0]+=1
            return original(fd,data[:7])if count[0]==1 else 0
        with mock.patch.object(r.os,'write',side_effect=partial),self.assertRaises(r.WriteUncertain):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        with self.assertRaises(r.Conflict):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        with self.assertRaises(r.Refused):r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])
    def test_fsync_failure_blocks_external_action_even_if_intention_exists(self):
        self.claim()
        original=os.fsync
        def fail_intention(fd):
            leaf=self.path/r._leaf(self.value,'unsigned/agent/'+r.TARGETS[0],'intention')
            if leaf.exists() and os.fstat(fd).st_ino==leaf.stat().st_ino:raise OSError('intention sync failed')
            original(fd)
        with mock.patch.object(r.os,'fsync',side_effect=fail_intention),self.assertRaises(r.WriteUncertain):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        with self.assertRaises(r.Conflict):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        self.assertIsNone(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])['result'])
    def test_failed_claim_sync_can_be_observed_and_resynchronized(self):
        with mock.patch.object(r.os,'fsync',side_effect=OSError('synthetic sync failure')),self.assertRaises(r.WriteUncertain):self.claim()
        self.assertEqual(self.claim(),self.value)
    def test_close_error_never_retries_a_reused_descriptor(self):
        sentinel=self.base/'sentinel';sentinel.write_bytes(b'untouched')
        real_open,real_close=os.open,os.close;selected=set();reused=[];failed=[False];closes=[]
        def opening(path,flags,*args,**kwargs):
            fd=real_open(path,flags,*args,**kwargs)
            if flags&os.O_CREAT:selected.add(fd)
            return fd
        def closing(fd):
            closes.append(fd);real_close(fd)
            if fd in selected and not failed[0]:
                failed[0]=True;reused.append(real_open(sentinel,os.O_RDONLY|os.O_CLOEXEC));raise OSError('closed then failed')
        try:
            with mock.patch.object(r.os,'open',side_effect=opening),mock.patch.object(r.os,'close',side_effect=closing),self.assertRaises(r.WriteUncertain):self.claim()
            self.assertTrue(failed[0]);self.assertEqual(len(reused),1);os.fstat(reused[0]);self.assertEqual(closes.count(reused[0]),1)
        finally:
            for fd in reused:real_close(fd)
        self.assertEqual(self.claim(),self.value)
    def test_open_error_after_create_keeps_unknown_record_for_reconciliation(self):
        original_open,original_close=os.open,os.close
        def opening(path,flags,*args,**kwargs):
            fd=original_open(path,flags,*args,**kwargs)
            if flags&os.O_CREAT:original_close(fd);raise OSError('open committed then interrupted')
            return fd
        with mock.patch.object(r.os,'open',side_effect=opening),self.assertRaises(r.WriteUncertain):self.claim()
        self.assertEqual(len(list(self.path.iterdir())),1)
        with self.assertRaises((r.Refused,r.WriteUncertain)):self.claim()
    def test_read_mutation_is_rejected_before_any_new_operation(self):
        self.claim();original=os.read;done=[False];leaf=self.path/'community-9.99.1--claim.json'
        def changing(fd,count):
            raw=original(fd,count)
            if raw and not done[0]:done[0]=True;leaf.write_bytes(r.canonical({**self.value,'team_id':'BBBBBBBBBB'})+b'\n')
            return raw
        with mock.patch.object(r.os,'read',side_effect=changing),self.assertRaises(r.Refused):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        self.assertEqual(len(list(self.path.iterdir())),1)
    def test_unsynchronized_parent_cannot_authorize_a_child(self):
        self.claim();intent=r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        leaf=self.path/r._leaf(self.value,intent['slot'],'result');original=os.fsync
        def fail_result(fd):
            if leaf.exists() and os.fstat(fd).st_ino==leaf.stat().st_ino:raise OSError('result sync failed')
            original(fd)
        with mock.patch.object(r.os,'fsync',side_effect=fail_result),self.assertRaises(r.WriteUncertain):r.finish(self.root,self.value,intent,'5'*64,100)
        inode=leaf.stat().st_ino
        def unsynchronized(fd):
            if os.fstat(fd).st_ino==inode:raise OSError('parent still cannot synchronize')
            original(fd)
        with mock.patch.object(r.os,'fsync',side_effect=unsynchronized),self.assertRaises((r.Refused,OSError)):r.start(self.root,self.value,'signed','agent',r.TARGETS[0])
        self.assertFalse((self.path/r._leaf(self.value,'signed/agent/'+r.TARGETS[0],'intention')).exists())
        self.assertEqual(r.start(self.root,self.value,'signed','agent',r.TARGETS[0])['slot'],'signed/agent/'+r.TARGETS[0])
    def test_filename_slot_mismatch_is_rejected_before_dependency_recursion(self):
        self.claim();intent=r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
        leaf=self.path/r._leaf(self.value,intent['slot'],'intention')
        leaf.write_bytes(r.canonical({**intent,'slot':'signed/agent/'+r.TARGETS[0]})+b'\n')
        with self.assertRaises(r.Refused):r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])
    def test_mutation_during_final_directory_sync_is_not_success(self):
        original=os.fsync;changed=[False];leaf=self.path/'community-9.99.1--claim.json'
        def mutate(fd):
            original(fd)
            if fd==self.root and not changed[0]:
                changed[0]=True;leaf.write_bytes(b'changed')
        with mock.patch.object(r.os,'fsync',side_effect=mutate),self.assertRaises(r.WriteUncertain):self.claim()
        self.assertTrue(changed[0]);self.assertEqual(leaf.read_bytes(),b'changed')
    def test_darwin_full_sync_follows_directory_sync_and_failure_refuses(self):
        events=[];original=os.fsync
        def sync(fd):events.append(('sync',fd));original(fd)
        def full(fd,command):
            self.assertEqual(command,51);self.assertEqual(events[-1],('sync',self.root));events.append(('full',fd));return 0
        with mock.patch.object(r.sys,'platform','darwin'),mock.patch.object(r,'_acl_safe',return_value=True),mock.patch.object(r.os,'fsync',side_effect=sync),mock.patch.object(r.fcntl,'fcntl',side_effect=full):self.claim()
        self.assertTrue(any(event[0]=='full'for event in events))
        with mock.patch.object(r.sys,'platform','darwin'),mock.patch.object(r,'_acl_safe',return_value=True),mock.patch.object(r.fcntl,'fcntl',side_effect=OSError('unsupported full sync')),self.assertRaises((r.Refused,OSError)):self.claim()
    def test_darwin_acl_absence_denies_allows_and_errors(self):
        class Function:
            def __init__(self,fn):self.fn=fn
            def __call__(self,*args):return self.fn(*args)
        def library(tags=(),error=errno.EINVAL,valid=True,free=True,absent=False):
            entries=iter(tags)
            def get_fd(*_):
                if absent:ctypes.set_errno(errno.ENOENT);return None
                return 1
            def entry(_acl,_which,pointer):
                try:self.tag=next(entries);pointer._obj.value=1;return 0
                except StopIteration:ctypes.set_errno(error);return -1
            def tag(_entry,pointer):pointer._obj.value=self.tag;return 0
            return types.SimpleNamespace(acl_get_fd_np=Function(get_fd),acl_valid=Function(lambda _:0 if valid else -1),acl_get_entry=Function(entry),acl_get_tag_type=Function(tag),acl_free=Function(lambda _:0 if free else -1))
        for lib,want in [(library(),True),(library([2,2]),True),(library([1]),False),(library(error=errno.EPERM),False),(library(valid=False),False),(library(free=False),False),(library(absent=True),True),(library([2]*170),False)]:
            with mock.patch.object(r.sys,'platform','darwin'),mock.patch.object(r.ctypes,'CDLL',return_value=lib):self.assertIs(r._acl_safe(7),want)

    def operation_inputs(self):
        return {'native_freeze':'5'*64,'resource_freeze':self.value['resource_freeze_sha256'],
                'reservation':self.value['resource_reservation_sha256'],'plan':'6'*64,
                'factory_recipe':self.value['recipe_sha256'],'safari_input':None,'application_input':None}
    def operation_launches(self):
        return {stage:{'schema':1,'kind':'factory-sandbox-launch-declaration','request':{'Image':'fixture@sha256:'+'7'*64,'Cmd':['/usr/bin/env','-i','/inputs/'+stage+'.sh'],'HostConfig':{'NetworkMode':'none','ReadonlyRootfs':True}}}for stage in r.OPERATION_STAGES}
    def operation_intention(self):
        self.claim();return r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
    def begin_operation(self,intention=None,context=None,launches=None,nonce='b'*32):
        return r.begin_unsigned_operation(self.root,self.value,self.operation_intention()if intention is None else intention,nonce,
            self.operation_inputs()if context is None else context,self.operation_launches()if launches is None else launches)
    def test_operation_durably_commits_three_launches_without_creating_a_result(self):
        intent=self.operation_intention();op=self.begin_operation(intent);observed=r.observe_unsigned_operation(self.root,self.value,intent)
        self.assertEqual(observed['operation'],op);self.assertTrue(observed['plans_complete']);self.assertEqual(set(observed['plans']),set(r.OPERATION_STAGES))
        for stage,plan in observed['plans'].items():self.assertEqual(op['plans'][stage],r.fingerprint(plan));self.assertEqual(plan['launch'],self.operation_launches()[stage])
        self.assertEqual(len(list(self.path.iterdir())),6);self.assertIsNone(r.observe(self.root,self.value,'unsigned','agent',r.TARGETS[0])['result'])
        self.assertFalse(any(key in op for key in ('launch_allowed','verified','signing_authorized','container_id')))
        for leaf in self.path.iterdir():self.assertEqual(stat.S_IMODE(leaf.stat().st_mode),0o600);self.assertEqual(leaf.stat().st_nlink,1);self.assertTrue(leaf.read_bytes().endswith(b'\n'))
    def test_missing_operation_observation_never_reopens_the_unsigned_intention(self):
        intent=self.operation_intention();self.assertEqual(r.observe_unsigned_operation(self.root,self.value,intent),{'operation':None,'plans':{},'plans_complete':False})
        with self.assertRaises(r.Conflict):r.start(self.root,self.value,'unsigned','agent',r.TARGETS[0])
    def test_second_begin_refuses_identical_or_changed_nonce_context_and_plans(self):
        intent=self.operation_intention();self.begin_operation(intent);before={p.name:p.read_bytes()for p in self.path.iterdir()}
        for nonce,context,launches in [('b'*32,self.operation_inputs(),self.operation_launches()),('c'*32,self.operation_inputs(),self.operation_launches())]:
            with self.assertRaises(r.Conflict):self.begin_operation(intent,context,launches,nonce)
        context=self.operation_inputs();context['native_freeze']='8'*64
        with self.assertRaises(r.Conflict):self.begin_operation(intent,context)
        launches=self.operation_launches();launches['build']['request']['Cmd']=['foreign']
        with self.assertRaises(r.Conflict):self.begin_operation(intent,launches=launches)
        self.assertEqual(before,{p.name:p.read_bytes()for p in self.path.iterdir()})
    def test_operation_context_requires_closed_hashes_and_matching_claim(self):
        intent=self.operation_intention();before=set(p.name for p in self.path.iterdir())
        for key,value in [('native_freeze',{'image':'bad'}),('plan',True),('factory_recipe','8'*64),('reservation','8'*64),('resource_freeze','8'*64),('safari_input','8'*64),('application_input','8'*64),('extra',False)]:
            context=self.operation_inputs();context[key]=value
            with self.subTest(key=key),self.assertRaises(r.Refused):self.begin_operation(intent,context)
        context=self.operation_inputs();context.pop('native_freeze')
        with self.assertRaises(r.Refused):self.begin_operation(intent,context)
        self.assertEqual(before,set(p.name for p in self.path.iterdir()));self.begin_operation(intent)
    def test_malformed_launches_types_nonces_and_deep_or_cyclic_json_never_write(self):
        intent=self.operation_intention();before=set(p.name for p in self.path.iterdir());cases=[]
        for change in (lambda x:x.pop('verify'),lambda x:x.update(extra={}),lambda x:x['build'].update(schema=True),lambda x:x['build'].update(verified=True),lambda x:x['build'].update(request=[]),lambda x:x['build']['request'].update(value=1.2),lambda x:x['build']['request'].update(value=('tuple',)),lambda x:x['build']['request'].update(value=b'image'),lambda x:x['build']['request'].update(value='bad\x00data')):
            row=self.operation_launches();change(row);cases.append(row)
        row=self.operation_launches();row['build']['request']['cycle']=row;cases.append(row)
        row=self.operation_launches();deep=[];row['build']['request']['deep']=deep
        for _ in range(34):child=[];deep.append(child);deep=child
        cases.append(row)
        for launches in cases:
            with self.assertRaises(r.Refused):self.begin_operation(intent,launches=launches)
        for nonce in (True,'0'*32,'b'*31,'../foreign'):
            with self.assertRaises(r.Refused):self.begin_operation(intent,nonce=nonce)
        self.assertEqual(before,set(p.name for p in self.path.iterdir()))
    def test_operation_owns_context_and_launches_before_the_first_store(self):
        intent=self.operation_intention();context=self.operation_inputs();launches=self.operation_launches();expected=copy.deepcopy(launches);original=r._store;once=[]
        def storing(*args,**kwargs):
            result=original(*args,**kwargs)
            if not once:once.append(True);context['native_freeze']='8'*64;launches['verify']['request']['Cmd']=['foreign']
            return result
        with mock.patch.object(r,'_store',side_effect=storing):op=self.begin_operation(intent,context,launches)
        self.assertEqual(op['inputs']['native_freeze'],'5'*64);op['inputs']['plan']='9'*64
        observed=r.observe_unsigned_operation(self.root,self.value,intent)
        self.assertEqual(observed['operation']['inputs']['plan'],'6'*64)
        for stage in r.OPERATION_STAGES:self.assertEqual(observed['plans'][stage]['launch'],expected[stage])
    def test_lost_ack_at_each_store_keeps_exact_partial_records_and_refuses_restart(self):
        for fail_after in range(1,5):
            path=self.base/('ack-'+str(fail_after));path.mkdir(mode=0o700);root=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);self.addCleanup(os.close,root)
            r.claim(root,self.value);intent=r.start(root,self.value,'unsigned','agent',r.TARGETS[0]);original=r._store;calls=[]
            def storing(*args,**kwargs):
                result=original(*args,**kwargs);calls.append(True)
                if len(calls)==fail_after:raise r.WriteUncertain('synthetic ACK lost after actual synchronized store')
                return result
            with mock.patch.object(r,'_store',side_effect=storing),self.assertRaises(r.WriteUncertain):r.begin_unsigned_operation(root,self.value,intent,'b'*32,self.operation_inputs(),self.operation_launches())
            observed=r.observe_unsigned_operation(root,self.value,intent);self.assertIsNotNone(observed['operation']);self.assertEqual(sum(v is not None for v in observed['plans'].values()),fail_after-1);self.assertIs(observed['plans_complete'],fail_after==4)
            before={p.name:p.read_bytes()for p in path.iterdir()}
            with self.assertRaises(r.Conflict):r.begin_unsigned_operation(root,self.value,intent,'c'*32,self.operation_inputs(),self.operation_launches())
            self.assertEqual(before,{p.name:p.read_bytes()for p in path.iterdir()});self.assertIsNone(r.observe(root,self.value,'unsigned','agent',r.TARGETS[0])['result'])
    def test_missing_plan_is_observable_and_never_automatically_recreated(self):
        intent=self.operation_intention();self.begin_operation(intent);leaf=self.path/r._leaf(self.value,intent['slot'],'operation-verify');leaf.unlink()
        observed=r.observe_unsigned_operation(self.root,self.value,intent);self.assertIsNone(observed['plans']['verify']);self.assertFalse(observed['plans_complete'])
        with self.assertRaises(r.Conflict):self.begin_operation(intent)
        self.assertFalse(leaf.exists())
    def test_plan_substitution_or_extra_fields_refuse_even_with_valid_canonical_json(self):
        intent=self.operation_intention();self.begin_operation(intent);leaf=self.path/r._leaf(self.value,intent['slot'],'operation-build');original=leaf.read_bytes()
        for key,value in [('operation_nonce','c'*32),('stage','verify'),('schema',True),('extra',True)]:
            row=json.loads(original);row[key]=value;leaf.write_bytes(r.canonical(row)+b'\n')
            with self.assertRaises(r.Refused):r.observe_unsigned_operation(self.root,self.value,intent)
        leaf.write_bytes(original);self.assertTrue(r.observe_unsigned_operation(self.root,self.value,intent)['plans_complete'])
    def test_operation_claim_or_intention_substitution_refuses(self):
        intent=self.operation_intention();self.begin_operation(intent)
        changed={**intent,'slot':'unsigned/agent/'+r.TARGETS[1]}
        with self.assertRaises((r.Refused,FileNotFoundError)):r.observe_unsigned_operation(self.root,self.value,changed)
        changed={**self.value,'coordinator_nonce':'c'*32}
        with self.assertRaises(r.Refused):r.observe_unsigned_operation(self.root,changed,intent)
        leaf=self.path/r._leaf(self.value,intent['slot'],'operation');raw=leaf.read_bytes();row=json.loads(raw);row['intention_sha256']='8'*64;leaf.write_bytes(r.canonical(row)+b'\n')
        with self.assertRaises(r.Refused):r.observe_unsigned_operation(self.root,self.value,intent)
        leaf.write_bytes(raw);self.assertTrue(r.observe_unsigned_operation(self.root,self.value,intent)['plans_complete'])
    def test_per_plan_bounds_are_checked_before_write_but_three_plans_have_separate_budgets(self):
        intent=self.operation_intention();before=set(p.name for p in self.path.iterdir());launches=self.operation_launches();launches['build']['request']['data']='x'*r.LIMIT
        with self.assertRaises(r.Refused):self.begin_operation(intent,launches=launches)
        self.assertEqual(before,set(p.name for p in self.path.iterdir()))
        launches=self.operation_launches()
        for stage in r.OPERATION_STAGES:launches[stage]['request']['data']='x'*6000
        self.assertGreater(len(r.canonical(launches)),r.LIMIT);self.begin_operation(intent,launches=launches);self.assertTrue(r.observe_unsigned_operation(self.root,self.value,intent)['plans_complete'])
    def test_safari_operation_requires_the_exact_current_pin_parent_and_no_completed_slot(self):
        self.claim();self.runtime_inputs();intent=r.start(self.root,self.value,'unsigned','safari-extension',r.TARGETS[0]);context=self.operation_inputs()
        with self.assertRaises(r.Refused):self.begin_operation(intent,context)
        pins=r.observe(self.root,self.value,'inputs','safari-extension','all')['result'];context['safari_input']=pins['artifact_sha256'];self.begin_operation(intent,context)
        leaf=self.path/r._leaf(self.value,'inputs/safari-extension/all','result');raw=leaf.read_bytes();row=json.loads(raw);row['artifact_sha256']='9'*64;leaf.write_bytes(r.canonical(row)+b'\n')
        with self.assertRaises(r.Refused):r.observe_unsigned_operation(self.root,self.value,intent)
        leaf.write_bytes(raw);self.assertTrue(r.observe_unsigned_operation(self.root,self.value,intent)['plans_complete'])
        self.result('inputs','containing-app',r.TARGETS[0])
        finished=r.start(self.root,self.value,'unsigned','containing-app',r.TARGETS[0]);r.finish(self.root,self.value,finished,'8'*64,123)
        with self.assertRaises(r.Refused):self.begin_operation(finished)
    def test_commercial_operation_cannot_adopt_a_community_plan(self):
        intent=self.operation_intention();self.begin_operation(intent);commercial={**self.value,'edition':'commercial'};r.claim(self.root,commercial)
        other=r.start(self.root,commercial,'unsigned','agent',r.TARGETS[0]);r.begin_unsigned_operation(self.root,commercial,other,'c'*32,self.operation_inputs(),self.operation_launches())
        source=self.path/r._leaf(self.value,intent['slot'],'operation-build');destination=self.path/r._leaf(commercial,other['slot'],'operation-build');original=destination.read_bytes()
        destination.write_bytes(source.read_bytes())
        with self.assertRaises(r.Refused):r.observe_unsigned_operation(self.root,commercial,other)
        destination.write_bytes(original);self.assertTrue(r.observe_unsigned_operation(self.root,commercial,other)['plans_complete']);self.assertTrue(r.observe_unsigned_operation(self.root,self.value,intent)['plans_complete'])
    def test_operation_json_rejects_aggregate_bytes_before_serializing_the_whole_input(self):
        large=['x'*8192]*20;original=r.canonical;whole=[]
        def encoding(value):
            if value is large:whole.append(True)
            return original(value)
        with mock.patch.object(r,'canonical',side_effect=encoding),self.assertRaises(r.Refused):r._operation_json(large)
        self.assertEqual(whole,[])
        self.assertEqual(r._operation_json({'text':'é\n'*100}),{'text':'é\n'*100})
    def test_operation_rechecks_intention_after_all_plan_writes_before_return(self):
        intent=self.operation_intention();leaf=self.path/r._leaf(self.value,intent['slot'],'intention');raw=leaf.read_bytes();original=r._store;calls=[]
        def storing(*args,**kwargs):
            result=original(*args,**kwargs);calls.append(True)
            if len(calls)==4:
                changed=json.loads(raw);changed['claim_sha256']='9'*64;leaf.write_bytes(r.canonical(changed)+b'\n')
            return result
        with mock.patch.object(r,'_store',side_effect=storing),self.assertRaises(r.Refused):self.begin_operation(intent)
        leaf.write_bytes(raw);self.assertTrue(r.observe_unsigned_operation(self.root,self.value,intent)['plans_complete'])
        with self.assertRaises(r.Conflict):self.begin_operation(intent)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Registry);names=[test._testMethodName for test in suite]
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('MACOS_RELEASE_REGISTRY_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
