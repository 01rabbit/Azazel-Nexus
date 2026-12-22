from pathlib import Path
import subprocess
import sys
import unittest
import json

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capacity as c


def sample():
    raw = 240 * c.GIB
    def free(size):
        return dict(usable=size + c.GIB, reserve=c.GIB)
    return dict(source=1, primary=2, replica=3, scratch=4,
                raw_bytes=raw, payload_bytes=raw + c.GIB,
                return_bytes=c.PRE, restore_bytes=raw,
                space={"2":free(c.PRE+c.ADDED), "3":free(c.PRE+c.ADDED),
                       "4":free(c.PRE+raw)})


class Capacity(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(c.assess(sample()), "SPACE_ONLY")
        for alias in ("2", "3", "4"):
            plan = sample()
            plan["space"][alias]["usable"] -= 1
            self.assertEqual(c.assess(plan), "HOLD_PRE" if alias == "4" else "HOLD_POST")
            plan["space"][alias]["usable"] -= c.ADDED
            self.assertEqual(c.assess(plan), "HOLD_PRE")

    def test_shared_pool(self):
        plan = sample()
        plan["scratch"] = plan["replica"]
        scratch = plan["space"].pop("4")
        self.assertEqual(c.assess(plan), "HOLD_PRE")
        plan["space"]["3"]["usable"] += scratch["usable"] - scratch["reserve"]
        self.assertEqual(c.assess(plan), "SPACE_ONLY")

    def test_invalid(self):
        for key, bad in (("replica",2), ("source",3), ("source",2),
                         ("scratch",1), ("scratch",2), ("return_bytes",1),
                         ("payload_bytes",c.FULL), ("raw_bytes",True),
                         ("restore_bytes",1), ("raw_bytes",0), ("raw_bytes",1.1)):
            with self.assertRaises(ValueError):
                c.assess({**sample(), key: bad})
        for value in (0, True, -1, "10", None):
            plan = sample()
            plan["space"]["3"]["reserve"] = value
            with self.assertRaises(ValueError):
                c.assess(plan)

    def test_private_output(self):
        for data in (b'{"source":1,"source":2}', b'unknown', b'x'*65537,
                     json.dumps(sample()).encode()):
            p = subprocess.run([sys.executable, "-IB", c.__file__],
                               input=data, capture_output=True)
            self.assertEqual(p.stderr, b"")
            self.assertEqual(p.stdout, b"SPACE_ONLY\n" if p.returncode == 0 else b"HOLD_UNKNOWN\n")
            self.assertEqual(p.returncode == 0, data.startswith(b'{"source": 1,'))


if __name__ == "__main__":
    unittest.main()
