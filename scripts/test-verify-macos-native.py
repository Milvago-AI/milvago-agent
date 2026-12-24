import sys
if not sys.flags.isolated: raise SystemExit('Use isolated Python in the OS sandbox')
import base64,copy,importlib.util,json,os,shutil,stat,struct,subprocess,tempfile,unittest,contextlib,io
from pathlib import Path
from unittest import mock
HERE=Path(__file__).parent
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
fixture=module('transport_fixture',HERE/'test-build-macos-native.py')
verifier=module('transport_verifier',HERE/'verify-macos-native.py')
b=verifier.resources

class TransportVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.NativeBuilder.setUpClass()
        cls.candidate=fixture.NativeBuilder.candidate;cls.binary=fixture.NativeBuilder.binary
        agent='Agent/'+fixture.TARGET+'/'+fixture.CFG['binary']
        with b.root_directory(cls.candidate) as root:
            paths,_=fixture.worker.inventory(root)
            cls.resources={path:b.read_file(root,path,2*1024*1024)for path in paths-{agent}}
    @classmethod
    def tearDownClass(cls):fixture.NativeBuilder.tearDownClass()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'transport';self.root.mkdir(mode=0o700)
        for name in verifier.FILES:(self.root/name).touch(mode=0o600)
        fixture.worker.export_bytes(str(self.root),self.binary,self.resources)
        self.carrier=json.loads((self.root/'resources.json').read_bytes());self.record=self.capture_record()
    def capture_record(self):
        files={name:{'bytes':len(raw),'sha256':b.sha(raw)}for name in verifier.FILES for raw in [(self.root/name).read_bytes()]}
        # A unit fixture only. The parent supplies an actual post-stop record in
        # the separate two-sandbox integration chain, never from this helper.
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(value['bytes']for value in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def write_carrier(self,value,raw=None,refresh=True):
        (self.root/'resources.json').write_bytes(b.canonical(value)if raw is None else raw)
        if refresh:self.record=self.capture_record()
    def verify(self,**kwargs):
        root,native,freeze,plan,reserve=fixture.settings()
        return verifier.verify(root,kwargs.get('native',native),kwargs.get('freeze',freeze),kwargs.get('plan',plan),kwargs.get('reserve',reserve),str(self.root),kwargs.get('target',fixture.TARGET),kwargs.get('record',self.record))
    def accepted(self):
        root,native,freeze,plan,reserve=fixture.settings()
        return verifier.verify_capture(root,native,freeze,plan,reserve,str(self.root),fixture.TARGET,self.record)
    def export_root(self,name='accepted',precreated=False):
        path=Path(self.temp.name)/name;path.mkdir(mode=0o700)
        if precreated:
            for leaf in verifier.EXPORT_FILES:(path/leaf).touch(mode=0o600)
        return path
    def export(self,accepted,path,precreated=False):
        with b.root_directory(str(path))as root:return accepted.export(root,precreated)
    def export_record(self,path):
        files={name:{'bytes':len(raw),'sha256':b.sha(raw)}for name in verifier.EXPORT_FILES for raw in [(path/name).read_bytes()]}
        return {'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(row['bytes']for row in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
    def reverify_export(self,path,**kwargs):
        root,native,freeze,plan,reserve=fixture.settings()
        return verifier.verify_export_capture(root,kwargs.get('native',native),kwargs.get('freeze',freeze),kwargs.get('plan',plan),kwargs.get('reserve',reserve),str(path),kwargs.get('target',fixture.TARGET),kwargs.get('record',self.export_record(path)),kwargs.get('role','agent'))
    def test_returns_only_captured_bytes_and_no_signing_authority(self):
        result,summary=self.verify();agent='Agent/'+fixture.TARGET+'/'+fixture.CFG['binary']
        self.assertEqual(result,{**self.resources,agent:self.binary})
        for key in ('signed','source_provenance_verified','source_to_signed_artifact_verified','installable','global_release_availability_verified','signing_authorized'):self.assertIs(summary[key],False)
    def test_capture_record_types_hashes_sizes_and_worker_authority_are_refused(self):
        rows=[]
        for change in (lambda r:r.update(bytes=True),lambda r:r.update(signed=True),lambda r:r.update(files={'image':{}}),lambda r:r['files']['agent.bin'].update(bytes=True),lambda r:r['files']['agent.bin'].update(sha256='0'*64),lambda r:r.update(extra='worker'),lambda r:r.update(bytes=r['bytes']+1)):
            row=copy.deepcopy(self.record);change(row);rows.append(row)
        for row in rows:
            with self.subTest(record=row),self.assertRaises((ValueError,OSError)):self.verify(record=row)
        (self.root/'agent.bin').write_bytes(self.binary+b'x')
        with self.assertRaises(ValueError):self.verify()
    def test_schema_images_unknown_fields_duplicates_and_noncanonical_json_refused(self):
        rows=[[],{'image':'bad'},{**self.carrier,'schema':True},{**self.carrier,'kind':'signed'},{**self.carrier,'extra':True},{**self.carrier,'files':{'image':{}}}]
        for row in rows:
            self.write_carrier(row)
            with self.subTest(value=row),self.assertRaises((ValueError,OSError)):self.verify()
        for raw in (b'{"schema":1,"schema":1}',b.canonical(self.carrier)+b'\n',b'{"schema":NaN}'):
            self.write_carrier(None,raw)
            with self.assertRaises((ValueError,OSError)):self.verify()
    def test_missing_extra_traversal_case_and_image_resource_keys_refused(self):
        key=next(iter(self.carrier['files']))
        for change in (lambda f:f.pop(key),lambda f:f.update({'../outside':'eA=='}),lambda f:f.update({key.upper():f[key]}),lambda f:f.update({key:{'image':'bad'}})):
            row=copy.deepcopy(self.carrier);change(row['files']);self.write_carrier(row)
            with self.assertRaises(ValueError):self.verify()
    def test_base64_corrupt_padding_alias_and_decoded_bounds_refused(self):
        key=next(key for key,value in self.carrier['files'].items()if value.endswith('='))
        alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
        original=self.carrier['files'][key];index=len(original.rstrip('='))-1
        alias=original[:index]+alphabet[alphabet.index(original[index])+1]+original[index+1:]
        self.assertEqual(base64.b64decode(alias),base64.b64decode(original))
        for bad in ('%%%','eA',alias,base64.b64encode(b'x'*(2*1024*1024+1)).decode()):
            row=copy.deepcopy(self.carrier);row['files'][key]=bad;self.write_carrier(row)
            with self.assertRaises(ValueError):self.verify()
    def test_resources_receipts_and_signing_inputs_are_recomputed(self):
        key=next(path for path in self.carrier['files']if path.startswith('Resources/'))
        for path,raw in ((key,b'changed'),('Signing/agent.entitlements',b.plistlib.dumps({'com.apple.security.get-task-allow':True}))):
            row=copy.deepcopy(self.carrier);row['files'][path]=base64.b64encode(raw).decode();self.write_carrier(row)
            with self.assertRaises(ValueError):self.verify()
        receipt=json.loads(self.resources['UNSIGNED_AGENT_PHASE.json'])
        for key,value in (('signed',True),('installable',True),('reservation_id','22222222-2222-4222-8222-222222222222'),('source_sha256','0'*64),('needs_trusted_parent_capture_after_sandbox_exit',False)):
            changed=copy.deepcopy(receipt);changed[key]=value;row=copy.deepcopy(self.carrier)
            row['files']['UNSIGNED_AGENT_PHASE.json']=base64.b64encode(b.canonical(changed)+b'\n').decode();self.write_carrier(row)
            with self.assertRaises(ValueError):self.verify()
    def test_wrong_native_context_architecture_and_source_reference_refused(self):
        wrong='x86_64-apple-darwin'if fixture.TARGET.startswith('aarch64')else'aarch64-apple-darwin'
        with self.assertRaises(ValueError):self.verify(target=wrong)
        _,native,freeze,_,reserve=fixture.settings();native['source_sha256']='0'*64
        with self.assertRaises(ValueError):self.verify(native=native)
        freeze['team_id']='BBBBBBBBBB'
        with self.assertRaises(ValueError):self.verify(freeze=freeze)
        for offset in (4,16):
            raw=bytearray(self.binary);struct.pack_into('<I',raw,offset,0);(self.root/'agent.bin').write_bytes(raw);self.record=self.capture_record()
            with self.assertRaises(ValueError):self.verify()
        _,native,_,_,_=fixture.settings();raw=bytearray(self.binary);index=raw.index(native['source_sha256'].encode())
        raw[index]=ord('1')if raw[index]!=ord('1')else ord('2');(self.root/'agent.bin').write_bytes(raw);self.record=self.capture_record()
        with self.assertRaises(ValueError):self.verify()
    def test_transport_directory_modes_links_aliases_and_specials_refused(self):
        for name in ('extra','empty-dir'):
            path=self.root/name
            if name=='empty-dir':path.mkdir()
            else:path.write_bytes(b'x')
            with self.assertRaises(ValueError):self.verify()
            if name=='empty-dir':path.rmdir()
            else:path.unlink()
        agent=self.root/'agent.bin';raw=agent.read_bytes()
        agent.chmod(0o644)
        with self.assertRaises(ValueError):self.verify()
        agent.chmod(0o600);os.link(agent,Path(self.temp.name)/'alias')
        with self.assertRaises(ValueError):self.verify()
        (Path(self.temp.name)/'alias').unlink();agent.unlink();agent.symlink_to('resources.json')
        with self.assertRaises((ValueError,OSError)):self.verify()
        agent.unlink();os.mkfifo(agent)
        with self.assertRaises((ValueError,OSError)):self.verify()
        agent.unlink();agent.write_bytes(raw);agent.chmod(0o600)
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):self.verify()
    def test_acl_and_changed_named_file_are_refused(self):
        with mock.patch.object(verifier.resources,'acl_safe',return_value=False),self.assertRaises(ValueError):self.verify()
        original=os.read;done=[False]
        def replacing(fd,size):
            raw=original(fd,size)
            if raw and not done[0]:
                done[0]=True;path=self.root/'agent.bin';path.unlink();path.write_bytes(self.binary);path.chmod(0o600)
            return raw
        with mock.patch.object(verifier.os,'read',side_effect=replacing),self.assertRaises(ValueError):verifier.capture_transport(str(self.root))
    def test_empty_oversize_and_close_failure_never_return_verified_bytes(self):
        path=self.root/'agent.bin';path.write_bytes(b'')
        with self.assertRaises(ValueError):verifier.capture_transport(str(self.root))
        with path.open('wb')as output:output.truncate(verifier.worker.ARTIFACT_LIMIT+1)
        with self.assertRaises(ValueError):verifier.capture_transport(str(self.root))
        path.write_bytes(self.binary)
        original_open,original_close=os.open,os.close;selected=set();raised=[False]
        def opening(name,*args,**kwargs):
            fd=original_open(name,*args,**kwargs)
            if name in verifier.FILES:selected.add(fd)
            return fd
        def closing(fd):
            original_close(fd)
            if fd in selected and not raised[0]:raised[0]=True;raise OSError('synthetic after actual close')
        with mock.patch.object(verifier.os,'open',side_effect=opening),mock.patch.object(verifier.os,'close',side_effect=closing),self.assertRaises(OSError):verifier.capture_transport(str(self.root))
        self.assertTrue(raised[0])
        for fd in selected:
            with self.assertRaises(OSError):os.fstat(fd)
    def test_success_returns_bytes_after_transport_path_is_removed(self):
        original=verifier.capture_transport
        def removing(path):
            values=original(path);shutil.rmtree(path);return values
        with mock.patch.object(verifier,'capture_transport',side_effect=removing):values,_=self.verify()
        self.assertFalse(self.root.exists());self.assertIn(self.binary,values.values())
    def test_cli_uses_frozen_inputs_and_never_authorizes_signing(self):
        root,native,freeze,plan,reserve=fixture.settings();args=[sys.executable,'-I','-B',str(HERE/'verify-macos-native.py'),'--source',root,'--transport-root',str(self.root),'--target',fixture.TARGET]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('capture-record',self.record)]:
            path=Path(self.temp.name)/(name+'.json');path.write_text(json.dumps(value,ensure_ascii=False));path.chmod(0o600);args+=['--'+name,str(path)]
        result=subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr);row=json.loads(result.stdout)
        self.assertEqual(row['status'],'unsigned_transport_consistent');self.assertFalse(row['signing_authorized'])
        (self.root/'resources.json').write_bytes(b'{"image":"bad"}')
        result=subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=30)
        self.assertEqual(result.returncode,2,result.stderr);self.assertFalse(json.loads(result.stdout)['signing_authorized'])
    def test_accepted_capture_has_no_json_constructor_or_mutable_public_state(self):
        accepted=self.accepted();self.assertIs(type(accepted),verifier.VerifiedUnsignedRoleCapture)
        self.assertIsInstance(accepted.files(),tuple);self.assertTrue(all(type(path)is str and type(raw)is bytes for path,raw in accepted.files()))
        with self.assertRaises(TypeError):verifier.VerifiedUnsignedRoleCapture({'verified':True})
        with self.assertRaises(TypeError):accepted._files=()
        with self.assertRaises(TypeError):type('Forged',(verifier.VerifiedUnsignedRoleCapture,),{})
        row=accepted.summary();row['signed']=True;self.assertFalse(accepted.summary()['signed'])
    def test_accepted_export_preserves_all_bytes_and_complete_manifest(self):
        accepted=self.accepted();output=self.export_root();result=self.export(accepted,output)
        self.assertEqual(set(path.name for path in output.iterdir()),set(verifier.EXPORT_FILES))
        for name in verifier.FILES:self.assertEqual((output/name).read_bytes(),(self.root/name).read_bytes())
        self.assertEqual((output/'accepted.manifest.json').read_bytes(),accepted.manifest_bytes())
        for path in output.iterdir():self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600);self.assertEqual(path.stat().st_nlink,1)
        manifest=json.loads(accepted.manifest_bytes());self.assertEqual(manifest['phase']['files'],accepted.summary()['files'])
        self.assertEqual(manifest['inputs']['capture_record'],b.sha(b.canonical(self.record)))
        for key in ('signed','source_provenance_verified','installable','signing_authorized'):self.assertIs(result[key],False)
        self.assertEqual(result['files'],self.export_record(output)['files'])
    def test_accepted_export_precreated_leaves_are_empty_and_never_reused(self):
        accepted=self.accepted();output=self.export_root(precreated=True);self.export(accepted,output,True)
        before={p.name:p.read_bytes()for p in output.iterdir()}
        for precreated in (False,True):
            with self.assertRaises(ValueError):self.export(accepted,output,precreated)
            self.assertEqual({p.name:p.read_bytes()for p in output.iterdir()},before)
    def test_accepted_capture_retains_bytes_after_original_transport_is_removed(self):
        accepted=self.accepted();before=accepted.manifest_bytes();shutil.rmtree(self.root);output=self.export_root()
        self.export(accepted,output);again=self.reverify_export(output)
        self.assertEqual(before,again.manifest_bytes());self.assertEqual(dict(accepted.files()),dict(again.files()))
    def test_accepted_capture_owns_config_snapshots(self):
        root,native,freeze,plan,reserve=fixture.settings();record=copy.deepcopy(self.record)
        snapshot=verifier._snapshot(plan,65536);self.assertEqual(list(snapshot['manifest']),list(plan['manifest']))
        self.assertEqual(json.dumps(snapshot['manifest'],ensure_ascii=False,indent=2),json.dumps(plan['manifest'],ensure_ascii=False,indent=2))
        accepted=verifier.verify_capture(root,native,freeze,plan,reserve,str(self.root),fixture.TARGET,record);before=accepted.manifest_bytes()
        native['release']='other';freeze['team_id']='BBBBBBBBBB';plan.clear();reserve.clear();record['files'].clear()
        self.assertEqual(accepted.manifest_bytes(),before);output=self.export_root();self.export(accepted,output);self.assertEqual(self.reverify_export(output).manifest_bytes(),before)
    def test_accepted_export_reverification_checks_data_instead_of_trusting_its_tag(self):
        accepted=self.accepted();output=self.export_root();self.export(accepted,output)
        original=(output/'accepted.manifest.json').read_bytes()
        for value in ({'verified':True},json.loads(original)|{'signing_authorized':True},json.loads(original)|{'extra':'image'}):
            (output/'accepted.manifest.json').write_bytes(b.canonical(value))
            with self.assertRaises(ValueError):self.reverify_export(output)
        (output/'accepted.manifest.json').write_bytes(original);self.reverify_export(output)
        carrier=json.loads((output/'resources.json').read_bytes());path=next(path for path in carrier['files']if path.startswith('Resources/'))
        original_carrier=(output/'resources.json').read_bytes()
        carrier['files'][path]=base64.b64encode(b'changed resource').decode();(output/'resources.json').write_bytes(b.canonical(carrier))
        manifest=json.loads(original);manifest['phase']['files'][path]={'bytes':16,'sha256':b.sha(b'changed resource')}
        files={name:{'bytes':len(raw),'sha256':b.sha(raw)}for name in verifier.FILES for raw in [(output/name).read_bytes()]}
        transfer={'kind':'post-sandbox-byte-capture','files':files,'bytes':sum(value['bytes']for value in files.values()),'signed':False,'source_provenance_verified':False,'installable':False}
        manifest['inputs']['capture_record']=b.sha(b.canonical(transfer));(output/'accepted.manifest.json').write_bytes(b.canonical(manifest))
        with self.assertRaises(ValueError):self.reverify_export(output)
        (output/'resources.json').write_bytes(original_carrier);(output/'accepted.manifest.json').write_bytes(original);self.reverify_export(output)
    def test_accepted_export_all_three_transfer_hashes_are_required(self):
        accepted=self.accepted();output=self.export_root();self.export(accepted,output);record=self.export_record(output)
        for name in verifier.EXPORT_FILES:
            original=(output/name).read_bytes();(output/name).write_bytes(original+b'x')
            with self.assertRaises(ValueError):self.reverify_export(output,record=record)
            (output/name).write_bytes(original);self.reverify_export(output,record=record)
    def test_accepted_export_source_role_target_and_resource_context_cannot_be_substituted(self):
        accepted=self.accepted();output=self.export_root();self.export(accepted,output)
        for role in ('code-verifier','review','network-provider'):
            with self.assertRaises(ValueError):self.reverify_export(output,role=role)
        target='x86_64-apple-darwin'if fixture.TARGET=='aarch64-apple-darwin'else'aarch64-apple-darwin'
        with self.assertRaises(ValueError):self.reverify_export(output,target=target)
        _,native,freeze,plan,reserve=fixture.settings();native['source_sha256']='f'*64
        with self.assertRaises(ValueError):self.reverify_export(output,native=native)
        freeze['team_id']='BBBBBBBBBB'
        with self.assertRaises(ValueError):self.reverify_export(output,freeze=freeze)
        reserve['reservation_id']='22222222-2222-4222-8222-222222222222'
        with self.assertRaises(ValueError):self.reverify_export(output,reserve=reserve)
        self.reverify_export(output)
    def test_accepted_export_inventory_links_modes_and_empty_manifest_refuse(self):
        accepted=self.accepted()
        for which in range(5):
            output=self.export_root('bad-'+str(which));self.export(accepted,output);leaf=output/'accepted.manifest.json'
            if which==0:(output/'foreign').write_bytes(b'x')
            elif which==1:leaf.rename(output/'old');leaf.symlink_to('old')
            elif which==2:os.link(leaf,Path(self.temp.name)/'alias')
            elif which==3:leaf.chmod(0o644)
            else:leaf.write_bytes(b'')
            with self.assertRaises((ValueError,OSError)):self.reverify_export(output)
    def test_accepted_export_precreated_links_and_foreign_files_are_preserved(self):
        accepted=self.accepted()
        for which in range(3):
            output=self.export_root('precreated-'+str(which),True);leaf=output/'agent.bin'
            if which==0:leaf.write_bytes(b'foreign')
            elif which==1:leaf.rename(Path(self.temp.name)/'sentinel');leaf.symlink_to('../sentinel')
            else:os.link(leaf,Path(self.temp.name)/'hardlink')
            with self.assertRaises((ValueError,OSError)):self.export(accepted,output,True)
            if which==0:self.assertEqual(leaf.read_bytes(),b'foreign')
            self.assertEqual((output/'resources.json').read_bytes(),b'')
    def test_accepted_export_write_failure_never_repairs_partial_files(self):
        accepted=self.accepted();output=self.export_root();original=verifier.os.write;calls=[0]
        def writing(fd,data):
            calls[0]+=1
            if calls[0]==2:raise OSError('synthetic write refusal')
            return original(fd,data)
        with b.root_directory(str(output))as root:
            with mock.patch.object(verifier.os,'write',side_effect=writing),self.assertRaises(verifier.AcceptedExportIncomplete):accepted.export(root)
            os.fstat(root)
        before={p.name:p.read_bytes()for p in output.iterdir()}
        with self.assertRaises(ValueError):self.export(accepted,output)
        self.assertEqual({p.name:p.read_bytes()for p in output.iterdir()},before)
    def test_accepted_export_close_failure_consumes_every_owned_fd_and_keeps_caller_fd(self):
        accepted=self.accepted();output=self.export_root();opened=set();closed=[];original_open=verifier.os.open;original_dup=verifier.os.dup;original_close=verifier.os.close;failed=[False]
        def opening(*args,**kwargs):
            fd=original_open(*args,**kwargs);opened.add(fd);return fd
        def duplicate(fd):
            result=original_dup(fd);opened.add(result);return result
        def closing(fd):
            original_close(fd)
            if fd in opened:
                closed.append(fd)
                if not failed[0]:failed[0]=True;raise OSError('synthetic after actual close')
        with b.root_directory(str(output))as root:
            with mock.patch.object(verifier.os,'open',side_effect=opening),mock.patch.object(verifier.os,'dup',side_effect=duplicate),mock.patch.object(verifier.os,'close',side_effect=closing),self.assertRaises(verifier.AcceptedExportIncomplete):accepted.export(root)
            self.assertEqual(len(opened),4);self.assertCountEqual(opened,closed);os.fstat(root)
            for fd in opened:
                with self.assertRaises(OSError):os.fstat(fd)
    def test_accepted_export_named_replacement_is_detected_with_original_fd_held(self):
        accepted=self.accepted();output=self.export_root();original=verifier.os.write;changed=[False]
        def writing(fd,data):
            count=original(fd,data)
            if not changed[0]:
                changed[0]=True;leaf=output/'agent.bin';leaf.rename(Path(self.temp.name)/'old-agent');leaf.write_bytes(b'foreign');leaf.chmod(0o600)
            return count
        with b.root_directory(str(output))as root:
            with mock.patch.object(verifier.os,'write',side_effect=writing),self.assertRaises(verifier.AcceptedExportIncomplete):accepted.export(root)
        self.assertTrue(changed[0]);self.assertEqual((output/'agent.bin').read_bytes(),b'foreign')
    def test_accepted_export_budget_is_checked_after_closes_and_record_hashes(self):
        accepted=self.accepted();output=self.export_root();original=verifier.resources.sha;late=[False]
        def hashing(raw):late[0]=True;return original(raw)
        with b.root_directory(str(output))as root:
            with mock.patch.object(verifier.time,'monotonic',side_effect=lambda:31 if late[0] else 0),mock.patch.object(verifier.resources,'sha',side_effect=hashing),self.assertRaises(verifier.AcceptedExportIncomplete):accepted.export(root)
            os.fstat(root)
        self.assertTrue(late[0]);self.assertEqual(set(p.name for p in output.iterdir()),set(verifier.EXPORT_FILES));self.reverify_export(output)
    def test_accepted_export_can_be_reexported_without_original_worker_inputs(self):
        first=self.accepted();output=self.export_root();self.export(first,output);second=self.reverify_export(output);shutil.rmtree(output);shutil.rmtree(self.root)
        again=self.export_root('again');self.export(second,again);third=self.reverify_export(again)
        self.assertEqual(first.files(),third.files());self.assertEqual(first.manifest_bytes(),third.manifest_bytes())
    def test_cli_exports_then_reverifies_without_promoting_signing_authority(self):
        root,native,freeze,plan,reserve=fixture.settings();output=self.export_root();args=[sys.executable,'-I','-B',str(HERE/'verify-macos-native.py'),'--source',root,'--transport-root',str(self.root),'--target',fixture.TARGET,'--export-root',str(output)]
        paths={}
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('capture-record',self.record)]:
            path=Path(self.temp.name)/(name+'.json');path.write_bytes(json.dumps(value,ensure_ascii=False).encode('utf8'));path.chmod(0o600);paths[name]=path;args+=['--'+name,str(path)]
        result=subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=30);self.assertEqual(result.returncode,0,result.stdout);row=json.loads(result.stdout);self.assertEqual(row['status'],'unsigned_transport_exported');self.assertFalse(row['signing_authorized'])
        imported=args.copy();imported[imported.index('--transport-root')+1]=str(output);i=imported.index('--export-root');del imported[i:i+2];imported+=['--input-format','accepted-export'];paths['capture-record'].write_bytes(b.canonical(self.export_record(output)))
        result=subprocess.run(imported,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=30);self.assertEqual(result.returncode,0,result.stdout);row=json.loads(result.stdout);self.assertTrue(row['accepted_export_reverified']);self.assertFalse(row['source_provenance_verified']);self.assertFalse(row['signing_authorized'])
    def cli_export_arguments(self,output):
        root,native,freeze,plan,reserve=fixture.settings();args=['verify-macos-native.py','--source',root,'--transport-root',str(self.root),'--target',fixture.TARGET,'--export-root',str(output)]
        for name,value in [('native-freeze',native),('resource-freeze',freeze),('plan',plan),('reservation',reserve),('capture-record',self.record)]:
            path=Path(self.temp.name)/(name+'.json');path.write_bytes(json.dumps(value,ensure_ascii=False).encode('utf8'));path.chmod(0o600);args+=['--'+name,str(path)]
        return args
    def test_cli_external_close_failure_reports_reconciliation_after_actual_export(self):
        output=self.export_root();args=self.cli_export_arguments(output);original=b.root_directory;closed=[False];stream=io.StringIO()
        @contextlib.contextmanager
        def directory(path,*values,**kwargs):
            with original(path,*values,**kwargs)as root:yield root
            if str(path)==str(output):closed[0]=True;raise OSError('synthetic after external root close')
        with mock.patch.object(sys,'argv',args),mock.patch.object(b,'root_directory',side_effect=directory),contextlib.redirect_stdout(stream),self.assertRaises(SystemExit)as exited:verifier.main()
        self.assertEqual(exited.exception.code,2);self.assertTrue(closed[0]);row=json.loads(stream.getvalue());self.assertEqual(row['status'],'refused');self.assertTrue(row['export_requires_reconciliation']);self.assertEqual(set(p.name for p in output.iterdir()),set(verifier.EXPORT_FILES));self.reverify_export(output)
    def test_cli_external_close_duration_and_lost_ack_never_report_safe_retry(self):
        for case in ('duration','serialization','ack'):
            output=self.export_root('late-'+case);args=self.cli_export_arguments(output);original=b.root_directory;dumps=json.dumps;printing=print;late=[False];stream=io.StringIO()
            @contextlib.contextmanager
            def directory(path,*values,**kwargs):
                with original(path,*values,**kwargs)as root:yield root
                if str(path)==str(output):late[0]=True
            def encode(value,*values,**kwargs):
                if case=='serialization'and type(value)is dict and value.get('status')=='unsigned_transport_exported':raise ValueError('synthetic lost serialization')
                return dumps(value,*values,**kwargs)
            def response(value,*values,**kwargs):
                if case=='ack'and json.loads(value).get('status')=='unsigned_transport_exported':raise OSError('synthetic lost acknowledgment')
                return printing(value,*values,**kwargs)
            with mock.patch.object(sys,'argv',args),mock.patch.object(b,'root_directory',side_effect=directory),mock.patch.object(verifier.time,'monotonic',side_effect=lambda:31 if case=='duration'and late[0] else 0),mock.patch.object(verifier.json,'dumps',side_effect=encode),mock.patch('builtins.print',side_effect=response),contextlib.redirect_stdout(stream),self.assertRaises(SystemExit)as exited:verifier.main()
            self.assertEqual(exited.exception.code,2);row=json.loads(stream.getvalue());self.assertEqual(row['status'],'refused');self.assertTrue(row['export_requires_reconciliation']);self.reverify_export(output)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(TransportVerifier);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('TRANSPORT_VERIFY_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
