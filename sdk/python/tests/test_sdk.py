import unittest
from aegis_sdk.history import CausalHistory
from aegis_sdk.inspection import TaintLevel, Provenance, scan_secret

class SdkTests(unittest.TestCase):
    def test_taint_strips_privilege(self):
        self.assertFalse(Provenance("web", TaintLevel.T2, "web", True).instruction_privileged)
    def test_entropy_secret(self):
        self.assertTrue(scan_secret("A9f3K2m8Q1z7X6v4N5p0R8s2D4e6L1c9"))
    def test_forward_rollback(self):
        h=CausalHistory(); undone=[]
        root=h.append("root","",0,"u",{}, {}, lambda: undone.append("root"))
        h.append("child",root.node_hash,3,"m",{}, {}, lambda: undone.append("child"))
        self.assertEqual(h.rollback_tainted_subgraph(root.node_id), ["root", "child"])
        self.assertEqual(undone, ["child", "root"])

