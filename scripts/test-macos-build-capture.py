import sys
if not sys.flags.isolated:raise SystemExit('Use Python isolated mode (-I)')
import importlib.util,os,stat,tempfile,types,unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('capture',Path(__file__).with_name('macos-build-capture.py'));capture=importlib.util.module_from_spec(spec);spec.loader.exec_module(capture)

class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']);self.addCleanup(self.temp.cleanup)
        self.source=Path(self.temp.name)/'source';self.source.mkdir(mode=0o700)
        self.target=Path(self.temp.name)/'retained';self.target.mkdir(mode=0o700)
        self.src=os.open(self.source,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        self.dst=os.open(self.target,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        self.addCleanup(os.close,self.src);self.addCleanup(os.close,self.dst)
    def run_capture(self,entries=None,gate=lambda:None,**kwargs):
        return capture.capture(self.src,self.dst,{'file':('copy',1024)}if entries is None else entries,gate,**kwargs)
    def test_capture_preserves_only_bytes_in_independent_nonexecutable_files(self):
        (self.source/'file').write_bytes(b'fixture');(self.source/'file').chmod(0o755)
        result=self.run_capture();self.assertEqual((self.target/'copy').read_bytes(),b'fixture')
        self.assertEqual((self.target/'copy').stat().st_nlink,1);self.assertEqual(stat.S_IMODE((self.target/'copy').stat().st_mode),0o600)
        (self.source/'file').write_bytes(b'changed');self.assertEqual((self.target/'copy').read_bytes(),b'fixture')
        self.assertFalse(result['signed']);self.assertFalse(result['installable']);self.assertFalse(result['source_provenance_verified'])
    def test_no_worker_boolean_or_live_gate_can_authorize_capture(self):
        (self.source/'file').write_bytes(b'fixture')
        for gate in (True,lambda:True,lambda:False):
            with self.assertRaises(capture.Refused):self.run_capture(gate=gate)
        def live():raise RuntimeError('owned sandbox still exists')
        with self.assertRaises(RuntimeError):self.run_capture(gate=live)
        self.assertEqual(list(self.target.iterdir()),[])
    def test_paths_links_hardlinks_and_specials_are_refused(self):
        (self.source/'file').write_bytes(b'fixture');os.link(self.source/'file',self.source/'alias')
        with self.assertRaises(capture.Refused):self.run_capture()
        (self.source/'alias').unlink();(self.source/'link').symlink_to('file');os.mkfifo(self.source/'fifo')
        (self.source/'dir-link').symlink_to(self.source,target_is_directory=True)
        for path in ('link','fifo','dir-link/file','../file','/file',''):
            with self.assertRaises((capture.Refused,OSError)):self.run_capture({path:('copy',1024)})
        self.assertEqual(list(self.target.iterdir()),[])
    def test_bounds_owners_modes_acls_and_images_are_refused(self):
        (self.source/'file').write_bytes(b'fixture')
        for entries in ({'file':('copy',2)},{'file':('copy',True)},{'file':('copy',{'image':'fixture'})},{'file':['copy',1024]}):
            with self.assertRaises(capture.Refused):self.run_capture(entries)
        with self.assertRaises(capture.Refused):self.run_capture(total_limit=2)
        with self.assertRaises(capture.Refused):self.run_capture(source_uid=os.geteuid()+1)
        (self.source/'file').chmod(0o666)
        with self.assertRaises(capture.Refused):self.run_capture()
        (self.source/'file').chmod(0o644)
        with mock.patch.object(capture,'acl_safe',return_value=False),self.assertRaises(capture.Refused):self.run_capture()
        self.assertEqual(list(self.target.iterdir()),[])
    def test_mutated_source_and_named_replacement_refuse_before_destination(self):
        (self.source/'file').write_bytes(b'fixture');original=os.read;done=[False]
        def changing(fd,size):
            raw=original(fd,size)
            if raw and not done[0]:done[0]=True;(self.source/'file').unlink();(self.source/'file').write_bytes(b'fixture')
            return raw
        with mock.patch.object(capture.os,'read',side_effect=changing),self.assertRaises(capture.Refused):self.run_capture()
        self.assertEqual(list(self.target.iterdir()),[])
    def test_existing_destination_and_late_write_failure_are_not_success(self):
        (self.source/'file').write_bytes(b'fixture');(self.target/'copy').write_bytes(b'keep')
        with self.assertRaises(capture.CaptureIncomplete):self.run_capture()
        self.assertEqual((self.target/'copy').read_bytes(),b'keep');(self.target/'copy').unlink()
        with mock.patch.object(capture.os,'write',return_value=0),self.assertRaises(capture.CaptureIncomplete):self.run_capture()
    def test_postwrite_gate_failure_and_actual_close_error_are_incomplete(self):
        (self.source/'file').write_bytes(b'fixture');calls=[0]
        def gate():
            calls[0]+=1
            if calls[0]==4:raise RuntimeError('termination ownership lost')
        with self.assertRaises(capture.CaptureIncomplete):self.run_capture(gate=gate)
        self.assertEqual((self.target/'copy').read_bytes(),b'fixture');(self.target/'copy').unlink()
        original_open,original_close,original_dup=os.open,os.close,os.dup
        for phase in ('output','source'):
            selected=set();raised=[False];directories=[];closed=[]
            def opening(path,flags,*args,**kwargs):
                fd=original_open(path,flags,*args,**kwargs)
                if phase=='output'and flags&os.O_CREAT or phase=='source'and path=='file':selected.add(fd)
                return fd
            def duplicate(fd):
                result=original_dup(fd);directories.append(result);return result
            def closing(fd):
                original_close(fd);closed.append(fd)
                if fd in selected and not raised[0]:raised[0]=True;raise OSError('synthetic after actual close')
            with mock.patch.object(capture.os,'open',side_effect=opening),mock.patch.object(capture.os,'close',side_effect=closing),mock.patch.object(capture.os,'dup',side_effect=duplicate),self.assertRaises(capture.CaptureIncomplete):self.run_capture()
            self.assertTrue(raised[0]);self.assertEqual(len(directories),2)
            self.assertTrue(all(closed.count(fd)==1 for fd in directories))
            self.assertTrue(all(closed.count(fd)==1 for fd in selected))
            (self.target/'copy').unlink()

if __name__=='__main__':
    import json
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(CaptureTests);names=sorted(test.id().split('.')[-1]for test in suite)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('BUILD_CAPTURE_RESULTS:'+json.dumps({'names':names,'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful()else 1)
