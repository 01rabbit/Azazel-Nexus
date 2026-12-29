from pathlib import Path
import runpy, os, stat, subprocess, sys, tempfile, unittest
from unittest.mock import patch
image=runpy.run_path(str(Path(__file__).resolve().parents[3]/'packaging/os_guard_image.py'))
g=image['main'].__globals__
class Atomic(unittest.TestCase):
 def setUp(self):
    tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
    self.root=Path(tmp.name).resolve();self.first=self.root/next(iter(g['files']()))
 def stage(self):
    with patch.object(sys,'argv',['stage',str(self.root)]):g['main']()
 def test_interrupt_before_or_after(self):
    publish=g['publish']
    for after in (False,True):
        def interrupt(a,b):
            if after:publish(a,b)
            raise InterruptedError
        with patch.dict(g,publish=interrupt),self.assertRaises(InterruptedError): self.stage()
        self.assertEqual(after,self.first.exists())
        self.assertFalse((self.root/g['LINK']).is_symlink())
    self.stage();ino=self.first.stat().st_ino;self.stage();self.assertEqual(ino,self.first.stat().st_ino)
    for f,s in g['files']().items(): self.assertEqual((self.root/f).read_bytes(),(g['HERE']/s).read_bytes())
 def test_preserve_collision(self):
    def collision(a,b):
        b.write_bytes(b'foreign');image['publish'](a,b)
    with patch.dict(g,publish=collision),self.assertRaises(FileExistsError):self.stage()
    with self.assertRaisesRegex(SystemExit,'installed drift'):self.stage()
    self.assertEqual(self.first.read_bytes(),b'foreign')
 def test_file_sync_failure(self):
    sync=os.fsync
    def fail(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):raise OSError
        sync(fd)
    with patch.object(os,'fsync',side_effect=fail),self.assertRaises(OSError):self.stage()
    self.assertFalse(self.first.exists());self.stage()
 def test_inactive(self):
    with patch.object(subprocess,'check_output',side_effect=subprocess.CalledProcessError(3,'systemctl')),self.assertRaisesRegex(SystemExit,'cannot confirm active hold'):g['verify_live']()
if __name__=='__main__':unittest.main()
