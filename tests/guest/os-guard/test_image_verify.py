"""Exercise the packaged image verifier and watcher; mock only OS inputs."""
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import Mock, patch

B = Path(__file__).resolve().parents[3] / 'packaging'
RULES = runpy.run_path(str(Path(__file__).with_name('test_startup.py')))['RULES']
roles = {'inside':'protected','outside':'wan'}

class Image(unittest.TestCase):
    def check_image(self, dump, pair=(roles,roles), inet=b'three'):
        image = runpy.run_path(str(B / 'os_guard_image.py'))
        load = runpy.run_path
        nft = Mock(return_value=dump)
        def observe(path):
            self.assertEqual(Path(path), B / 'review/os-guard/guard_watch.py')
            w = load(path)
            w['verify'].__globals__.update(ROOT=B/'review/os-guard', nft=nft)
            w.update(configured_roles=Mock(side_effect=pair), startup_topology=Mock(return_value=True))
            return w
        with patch.object(subprocess,'Popen',side_effect=AssertionError), patch.object(subprocess,'check_output',side_effect=[b'active',b'no',b'masked',b'0',b'three',inet]), patch.object(runpy,'run_path',side_effect=observe):
            image['verify_live']()
        nft.assert_called_once_with('-s','--numeric-priority','-n','list','ruleset',timeout=8)
    def test_control(self):self.check_image(RULES)
    def test_missing_each(self):
        blocks=[b'table '+x for x in RULES.split(b'table ')[1:]]
        self.assertEqual(len(blocks),4)
        for block in blocks:
            with self.subTest(table=block.splitlines()[0]),self.assertRaisesRegex(ValueError,'missing guard'):self.check_image(RULES.replace(block,b''))
    def test_changed(self):
        for bad in [RULES.replace(b'inside',b'outside'),RULES.replace(b'counter drop',b'counter accept',1),RULES+RULES,RULES[:-2]]:
            with self.assertRaises(ValueError):self.check_image(bad)
    def test_inventory(self):
        for pair in [({},{}),(roles,{})]:
            with self.assertRaises(SystemExit):self.check_image(RULES,pair=pair)
    def test_original_check(self):
        with self.assertRaisesRegex(SystemExit,'effective policy drift'):self.check_image(RULES,inet=b'changed')
if __name__=='__main__':unittest.main(verbosity=2)
