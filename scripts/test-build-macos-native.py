import sys
if not sys.flags.isolated: raise SystemExit('Use Python isolated mode (-I)')
import copy
import base64
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import unittest
from unittest import mock

HERE = Path(__file__).parent
def module(path):
    spec = importlib.util.spec_from_file_location('worker_' + str(path), path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value
worker = module(HERE / 'build-macos-native.py')
b = worker.resources
CFG = json.loads(Path(os.environ['NATIVE_FIXTURE_CONFIG']).read_text())
TARGET = os.environ['NATIVE_FIXTURE_TARGET']
ROOT = CFG['root']
RESOURCE_ROOT = str(HERE.parent)
base = json.loads((Path(RESOURCE_ROOT) / 'extension/manifest.json').read_text())
planned = subprocess.run(['node', str(HERE / 'plan-safari-resources.mjs')], input=json.dumps({'base': base, 'options': {'version':'9.99.1','minimumSafariVersion':'26.0'}}).encode(), capture_output=True, timeout=10)
if planned.returncode:raise RuntimeError('resource planner failed: '+planned.stderr[-12000:].decode('utf8',errors='replace'))
PLAN = json.loads(planned.stdout)


def settings(case='valid'):
    record = CFG['cases'][case]
    native = copy.deepcopy(record['freeze'])
    manifest = (json.dumps(PLAN['manifest'], ensure_ascii=False, indent=2) + '\n').encode()
    freeze = {'schema':1,'edition':native['edition'],'release':'9.99.1','minimum_safari_version':'26.0','team_id':'AAAAAAAAAA',
        'source_freeze_sha256':native['source_sha256'],'manifest_sha256':b.sha(manifest),'files':record['resource_files']}
    reserve = {'schema':1,'edition':native['edition'],'release':'9.99.1','source_freeze_sha256':native['source_sha256'],
        'resources_sha256':b.sha(b'milvago-safari-resources-v1\0' + b.canonical(freeze)), 'reservation_id':'11111111-1111-4111-8111-111111111111'}
    return record['root'], native, freeze, copy.deepcopy(PLAN), reserve


def application_input_args():
    if os.environ.get('NATIVE_PREPARED_CONTEXT'):
        spec=importlib.util.spec_from_file_location('application_original_context',HERE/'macos-qualification-context.py')
        context=importlib.util.module_from_spec(spec);spec.loader.exec_module(context)
        # Load the original stopped bytes here. Build/verification consumers and
        # context-admission regressions separately admit source and tool recipes.
        _,native,_,_,_=settings();prepared=context.captured(os.environ['NATIVE_PREPARED_CONTEXT'],worker.config(os.environ['NATIVE_PREPARED_CONTEXT_RECORD']))
        b.require(prepared['role']=='containing-app'and prepared['target']==TARGET and b.same(prepared['native_freeze'],native))
        value=prepared['application_input']
        return {'application_input':value,'application_input_sha256':b.sha(b.canonical(value))}
    # Synthetic measurements only. Construct the frame independently of the
    # production encoder so these fixtures do not silently repin to its output.
    _,native,freeze,_,reserve=settings();frame=bytearray(128);frame[:8]=b'MLVRPIN1'
    frame[8:12]=(1).to_bytes(4,'big');frame[12:16]=(0 if native['edition']=='community'else 1).to_bytes(4,'big')
    frame[16:20]=(0x100000c if TARGET=='aarch64-apple-darwin'else 0x1000007).to_bytes(4,'big')
    frame[24:34]=freeze['team_id'].encode('ascii');frame[36:36+len(native['release'])]=native['release'].encode('ascii')
    frame[60:92]=bytes.fromhex(native['source_sha256']);pin='07'*20 if TARGET=='aarch64-apple-darwin'else'0b'*20;frame[92:112]=bytes.fromhex(pin)
    value={'status':'measured_application_agent_pin_input','schema':1,'kind':'containing-app-agent-pin-input','edition':native['edition'],
        'team_id':freeze['team_id'],'release':native['release'],'source_sha256':native['source_sha256'],'target':TARGET,
        'native_freeze_sha256':b.sha(b.canonical(native)),'reservation_sha256':b.sha(b.canonical(reserve)),'claim_sha256':'66'*32,
        'agent':{'bytes':16384,'sha256':'22'*32,'cdhash':pin},'unsigned_agent':{'bytes':8192,'sha256':'33'*32},'section':{'bytes':128,'hex':bytes(frame).hex()}}
    value.update({key:False for key in ('source_provenance_verified','signer_operation_observed','signing_authorized','reservation_authenticated','claim_authenticated','installable','native_agent_runtime_qualified')})
    return {'application_input':value,'application_input_sha256':b.sha(b.canonical(value))}


class NativeBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK'])
        cls.resource = Path(cls.saved.name) / 'resource'; cls.resource.mkdir(mode=0o700)
        cls.output = Path(cls.saved.name) / 'output'; cls.output.mkdir(mode=0o700)
        root, native, freeze, plan, reserve = settings()
        stage, _ = b.assemble(RESOURCE_ROOT, str(cls.resource), freeze, plan, reserve)
        original = worker.command
        def removing(args, *values, **kwargs):
            if args[0].endswith('/cargo'): shutil.rmtree(stage)
            return original(args, *values, **kwargs)
        with mock.patch.object(worker, 'command', side_effect=removing):
            cls.candidate, cls.receipt = worker.build(root, native, freeze, plan, reserve, stage, str(cls.output), TARGET)
        cls.agent = next((Path(cls.candidate) / 'Agent').rglob(CFG['binary']))
        cls.binary = cls.agent.read_bytes()

    @classmethod
    def tearDownClass(cls): cls.saved.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']); self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / 'output'; self.output.mkdir(mode=0o700)
        self.resource = Path(self.temp.name) / 'resource'; self.resource.mkdir(mode=0o700)

    def stage(self, case='valid'):
        root, native, freeze, plan, reserve = settings(case)
        resource_root = Path(root) / CFG['prefix']
        stage, _ = b.assemble(str(resource_root), str(self.resource), freeze, plan, reserve)
        return root, native, freeze, plan, reserve, stage

    def cli(self, case='valid'):
        root, native, freeze, plan, reserve, stage = self.stage(case)
        paths = {}
        for name, value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve)]:
            # Preserve the actual planner's manifest key order: its frozen digest
            # covers the declared pretty-printed bytes, not sorted JSON semantics.
            path = Path(self.temp.name) / (name+'.json'); path.write_text(json.dumps(value,ensure_ascii=False)); path.chmod(0o600); paths[name]=str(path)
        args = [sys.executable,'-I','-B',str(Path(root)/CFG['prefix']/'scripts/build-macos-native.py'),'--source',root,'--resource-stage',stage,'--output-parent',str(self.output),'--target',TARGET]
        work=Path(self.temp.name)/'compile-work';work.mkdir(mode=0o700)
        args.extend(['--work-parent',str(work),'--stage-nonce',os.environ.get('NATIVE_STAGE_NONCE','e'*32)])
        if case=='valid' and os.environ.get('NATIVE_EXPORT_ROOT'):args.extend(['--export-root',os.environ['NATIVE_EXPORT_ROOT']])
        for name,path in paths.items(): args.extend(['--'+name,path])
        return subprocess.run(args, env={'PATH':'/usr/bin:/bin'}, capture_output=True, timeout=120)

    def test_actual_build_uses_captured_resource_bytes_and_independent_artifact(self):
        root, native, freeze, plan, reserve = settings()
        expected, _ = b.prepare_resources(RESOURCE_ROOT, freeze, plan, reserve)
        for path, raw in expected.items(): self.assertEqual((Path(self.candidate)/'Resources'/path).read_bytes(),raw)
        self.assertEqual(self.agent.stat().st_nlink,1)
        self.assertEqual(stat.S_IMODE(self.agent.stat().st_mode),0o755)
        self.assertEqual(self.receipt['source_sha256'],native['source_sha256'])
        self.assertEqual(self.receipt['agent']['kind'],'unsigned-agent-macho')
        for field in ('signed','installable','source_to_signed_artifact_verified','global_release_availability_verified'): self.assertIs(self.receipt[field],False)
        self.assertTrue(self.receipt['needs_trusted_parent_capture_after_sandbox_exit'])
        groups = plistlib.loads((Path(self.candidate)/'Signing/agent.entitlements').read_bytes())
        self.assertEqual(groups,{'com.apple.security.application-groups':sorted(['AAAAAAAAAA.ai.milvago.'+native['edition'], 'AAAAAAAAAA.ai.milvago.'+native['edition']+'.browser'])})

    def test_cli_builds_unsigned_candidate_without_signing_authority(self):
        result = self.cli(); self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
        row = json.loads(result.stdout); self.assertEqual(row['status'],'unsigned_agent_phase_built')
        self.assertFalse(row['installable']); self.assertFalse(row['signed']); self.assertFalse(row['source_to_signed_artifact_verified'])
        self.assertTrue((Path(row['path'])/'UNSIGNED_AGENT_PHASE.json').is_file())
        if os.environ.get('NATIVE_EXPORT_ROOT'):
            # A fixture transport only: the parent copies these opaque bytes
            # after sandbox removal; it never interprets this resource carrier.
            with b.root_directory(os.environ['NATIVE_EXPORT_ROOT']) as output:
                carriers={name:b.read_file(output,name,worker.ARTIFACT_LIMIT)for name in ('agent.bin','resources.json')}
            with b.root_directory(row['path']) as candidate:
                agent_path='Agent/'+TARGET+'/'+CFG['binary'];files,_=worker.inventory(candidate)
                self.assertEqual(carriers['agent.bin'],b.read_file(candidate,agent_path,worker.ARTIFACT_LIMIT))
                resources=json.loads(carriers['resources.json']);self.assertEqual(resources['kind'],'unsigned-agent-resource-carrier')
                self.assertEqual(set(resources['files']),files-{agent_path})
                for path,raw in resources['files'].items():self.assertEqual(base64.b64decode(raw,validate=True),b.read_file(candidate,path,2*1024*1024))
            print('FIXTURE_CARRIERS:'+json.dumps({'files':{name:{'bytes':len(raw),'sha256':b.sha(raw)} for name,raw in carriers.items()},'candidate_files':len(files),'source_provenance_verified':False}))

    def export_output(self):
        output=self.output/'transport';output.mkdir(mode=0o700)
        for name in ('agent.bin','resources.json'):(output/name).touch(mode=0o600)
        return output

    def test_byte_export_preserves_captured_bytes_without_signing_authority(self):
        output=self.export_output();files={'Resources/fixture':b'captured'}
        result=worker.export_bytes(str(output),b'unsigned',files)
        self.assertEqual((output/'agent.bin').read_bytes(),b'unsigned')
        self.assertEqual(base64.b64decode(json.loads((output/'resources.json').read_bytes())['files']['Resources/fixture']),b'captured')
        self.assertFalse(result['signed']);self.assertFalse(result['installable']);self.assertFalse(result['source_provenance_verified'])

    def test_byte_export_refuses_types_aliases_and_unsafe_precreated_leaves(self):
        output=self.export_output()
        for binary,files in [({'image':'bad'},{'a':b'x'}),(b'a',{'../outside':b'x'}),(b'a',{'a':{'image':'bad'}}),(b'a',{'A':b'x','a':b'x'})]:
            with self.assertRaises((b.Refused,TypeError,ValueError)):worker.export_bytes(str(output),binary,files)
        resources=output/'resources.json';resources.unlink();resources.symlink_to(output/'agent.bin')
        with self.assertRaises((b.Refused,OSError)):worker.export_bytes(str(output),b'a',{'a':b'b'})
        self.assertEqual((output/'agent.bin').read_bytes(),b'');resources.unlink();os.link(output/'agent.bin',resources)
        with self.assertRaises(b.Refused):worker.export_bytes(str(output),b'a',{'a':b'b'})
        resources.unlink();os.mkfifo(resources)
        with self.assertRaises((b.Refused,OSError)):worker.export_bytes(str(output),b'a',{'a':b'b'})
        self.assertEqual((output/'agent.bin').read_bytes(),b'')

    def test_byte_export_partial_write_and_late_close_require_reconciliation(self):
        output=self.export_output()
        with mock.patch.object(worker.os,'write',return_value=0),self.assertRaises(worker.ExportIncomplete):worker.export_bytes(str(output),b'a',{'a':b'b'})
        original_open,original_close=os.open,os.close;selected=set();raised=[False]
        def opening(path,*args,**kwargs):
            fd=original_open(path,*args,**kwargs)
            if path in ('agent.bin','resources.json'):selected.add(fd)
            return fd
        def closing(fd):
            original_close(fd)
            if fd in selected and not raised[0]:raised[0]=True;raise OSError('synthetic after actual close')
        with mock.patch.object(worker.os,'open',side_effect=opening),mock.patch.object(worker.os,'close',side_effect=closing),self.assertRaises(worker.ExportIncomplete):worker.export_bytes(str(output),b'a',{'a':b'b'})
        self.assertTrue(raised[0])
        for fd in selected:
            with self.assertRaises(OSError):os.fstat(fd)

    def test_source_snapshot_rejects_extra_dirs_files_links_and_specials(self):
        for case in ('extra-file','empty-dir','symlink','hardlink','fifo'):
            record = CFG['cases'][case]
            with self.subTest(case=case), self.assertRaises((b.Refused,OSError)):
                worker.capture_source(record['root'],record['freeze'])

    def test_freeze_rejects_types_traversal_aliases_and_false_digests(self):
        _, native, _, _, _ = settings()
        cases=[]
        for mutation in [lambda n:n.update(schema=True),lambda n:n.update(files={'image':{}}),lambda n:n.update(source_sha256='0'*64),lambda n:n['files'].update({'../outside':'a'*64}),lambda n:n['files'].update({'café':'a'*64,'cafe\u0301':'b'*64})]:
            row=copy.deepcopy(native); mutation(row); cases.append(row)
        for row in cases:
            with self.assertRaises((b.Refused,OSError,ValueError,TypeError)): worker.capture_source(ROOT,row)
        self.assertEqual(list(self.output.iterdir()),[])

    def test_source_owned_profiles_and_context_mismatch_refuse_before_compiler(self):
        for case in ('bad-manifest','bad-feature','bad-binary','bad-edition'):
            root,native,freeze,plan,reserve,stage=self.stage(case)
            unit=module(Path(root)/CFG['prefix']/'scripts/build-macos-native.py')
            with mock.patch.object(unit,'command',side_effect=AssertionError('compiler must not start')) as command:
                with self.assertRaises((b.Refused,unit.resources.Refused,OSError,ValueError,KeyError)):
                    unit.build(root,native,freeze,plan,reserve,stage,str(self.output),TARGET)
                command.assert_not_called()
        root,native,freeze,plan,reserve,stage=self.stage(); freeze['source_freeze_sha256']='f'*64
        with self.assertRaises(b.Refused): worker.build(root,native,freeze,plan,reserve,stage,str(self.output),TARGET)
        self.assertEqual(list(self.output.iterdir()),[])

    def test_partial_cli_build_failure_returns_known_path_without_completion(self):
        result=self.cli('unknown-feature'); self.assertEqual(result.returncode,3,(result.stdout,result.stderr))
        row=json.loads(result.stdout); self.assertEqual(row['status'],'needs_validation')
        self.assertTrue(Path(row['path']).is_dir()); self.assertFalse((Path(row['path'])/'UNSIGNED_AGENT_PHASE.json').exists())
        self.assertFalse(row['signed']); self.assertFalse(row['installable'])

    def test_cargo_alias_copy_refuses_redirected_special_and_oversize_files(self):
        root=b.root_directory(str(self.output))
        with root as fd:
            file=self.output/'normal'; raw=b'x'*64; file.write_bytes(raw); os.link(file,self.output/'alias')
            self.assertEqual(worker.cargo_bytes(fd,'normal'),raw)
            (self.output/'link').symlink_to(file)
            os.mkfifo(self.output/'fifo')
            with (self.output/'large').open('wb') as out: out.truncate(worker.ARTIFACT_LIMIT+1)
            (self.output/'dir-link').symlink_to(self.output,target_is_directory=True)
            for path in ('link','fifo','large','dir-link/normal','../normal'):
                with self.assertRaises((b.Refused,OSError)): worker.cargo_bytes(fd,path)

    def test_process_group_drains_after_leader_exit_and_bounds_output(self):
        env={'PATH':'/usr/bin:/bin','HOME':str(self.output),'TMPDIR':str(self.output)}
        for close in (False,True):
            # Close only child descriptors; the parent must report its owned PID.
            code='import os,time\np=os.fork()\nif p==0:\n '+('os.close(1); os.close(2); ' if close else '')+'time.sleep(20)\nelse:\n os.write(1,str(p).encode()); os._exit(0)\n'
            pid=int(worker.command([sys.executable,'-I','-B','-c',code],env,2))
            path=Path('/proc')/str(pid)/'stat'
            deadline=time.monotonic()+0.5
            while True:
                try:state=path.read_text().split()[2]
                except (FileNotFoundError,ProcessLookupError):state=None
                if state in (None,'Z') or time.monotonic()>=deadline:break
                time.sleep(0.005)
            self.assertIn(state,(None,'Z'))
        with self.assertRaises(b.Refused): worker.command([sys.executable,'-I','-B','-c','import os; os.write(1,b"x"*300000)'],env,2)
        with self.assertRaises(b.Refused): worker.command([sys.executable,'-I','-B','-c','import time; time.sleep(20)'],env,0.05)

    def test_unsigned_macho_rejects_loader_metadata_segment_and_entry_mutations(self):
        original=self.binary; commands=[]; cursor=32
        for _ in range(struct.unpack_from('<I',original,16)[0]):
            command,length=struct.unpack_from('<2I',original,cursor); commands.append((command,cursor,length)); cursor+=length
        mutations=[]
        row=bytearray(original); struct.pack_into('<I',row,4,0); mutations.append(row)
        uuid=next(offset for command,offset,_ in commands if command==0x1b)
        for command in (0x20,0x27,0x1d,0x8000001c):
            row=bytearray(original); struct.pack_into('<I',row,uuid,command); mutations.append(row)
        linker=next(offset for command,offset,_ in commands if command==0xe)
        row=bytearray(original); start=linker+struct.unpack_from('<I',row,linker+8)[0]; row[start:start+4]=b'/tmp'; mutations.append(row)
        text=next(offset for command,offset,_ in commands if command==0x19 and original[offset+8:offset+24].rstrip(b'\0')==b'__TEXT')
        entries=struct.unpack_from('<I',original,text+64)[0]
        info=next(text+72+80*i for i in range(entries) if original[text+72+80*i:text+88+80*i].rstrip(b'\0')==b'__info_plist')
        entry=next(offset for command,offset,_ in commands if command==0x80000028)
        row=bytearray(original); struct.pack_into('<Q',row,entry+8,struct.unpack_from('<I',row,info+48)[0]); mutations.append(row)
        row=bytearray(original); row[text+8:text+24]=b'__OTHER'+b'\0'*9; mutations.append(row)
        row=bytearray(original); struct.pack_into('<Q',row,text+48,1); mutations.append(row)
        expected=self.receipt['agent']['metadata']
        for row in mutations:
            with self.assertRaises((b.Refused,ValueError,struct.error)): worker.artifact.inspect_agent(bytes(row),TARGET,expected,b)
        wrong=copy.deepcopy(expected); wrong['CFBundleVersion']='9.99.2'
        with self.assertRaises(b.Refused): worker.artifact.inspect_agent(original,TARGET,wrong,b)

    def test_candidate_empty_directory_is_rejected_after_real_compilation(self):
        values=self.stage(); original=worker.command; state={}
        def adding(args,environment,*rest,**kwargs):
            output=original(args,environment,*rest,**kwargs)
            if args[0].endswith('/cargo'):
                (Path(environment['HOME']).parent/'Candidate/foreign-empty').mkdir(mode=0o700)
            return output
        with mock.patch.object(worker,'command',side_effect=adding),self.assertRaises(b.Refused):
            worker.build(*values,str(self.output),TARGET,state)
        self.assertIn('candidate_path',state)
        self.assertFalse((Path(state['candidate_path'])/'UNSIGNED_AGENT_PHASE.json').exists())


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(NativeBuilder)
    names=sorted(test.id().split('.')[-1] for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('NATIVE_BUILD_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
