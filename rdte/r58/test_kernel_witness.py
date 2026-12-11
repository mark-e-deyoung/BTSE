"""Synthetic negative controls for bounded generated fixture readback."""
import copy
import unittest
from pathlib import Path
import kernel_witness as k

STATUS = """Uid: 10001 10001 10001 10001
Gid: 10001 10001 10001 10001
Groups: 10001
NoNewPrivs: 1
CapEff: 0000000000000000
CapPrm: 0000000000000000
CapBnd: 0000000000000000
CapAmb: 0000000000000000
CapInh: 0000000000000000
Seccomp: 2
"""
MOUNTS = """31 20 0:42 / / ro,relatime - overlay overlay rw
32 31 0:43 / /state rw,relatime - ext4 /dev/fixture rw
"""
CID = "a"*64
STATE = Path("/tmp/btse-r50-generated.abcdef")
def fixture():
    return {"Id": CID, "Name":"/"+k.w.NAME,"Image":k.v.IMAGE,
            "Config":{"Image":"btse-r50:fixture","Env":["BTSE_R42_GENERATED_ONLY=1"]},
            "State":{"Running":True,"Pid":42},
            "HostConfig":{"NetworkMode":"none","Privileged":False},
            "Mounts":[{"Type":"bind","Source":str(STATE),"Destination":"/state"}]}

class KernelTests(unittest.TestCase):
    def test_status_exact_scope(self):
        self.assertTrue(k.project_status(STATUS)["capability_sets_empty"])
        self.assertTrue(k.project_status(STATUS.replace("Groups: 10001","Groups:"))["supplementary_groups_limited"])

    def test_status_drift_refused(self):
        for old,new in (("10001 10001 10001 10001","0 10001 10001 10001"),
                        ("Groups: 10001","Groups: 0 10001"),("NoNewPrivs: 1","NoNewPrivs: 0"),
                        ("CapEff: 0000000000000000","CapEff: 0000000000000001"),
                        ("CapPrm: 0000000000000000","CapPrm: 0000000000000001"),
                        ("CapBnd: 0000000000000000","CapBnd: 0000000000000001"),
                        ("CapInh: 0000000000000000","CapInh: 0000000000000001"),
                        ("CapAmb: 0000000000000000","CapAmb: 0000000000000001"),
                        ("Seccomp: 2","Seccomp: 0")):
            with self.subTest(field=old),self.assertRaises(ValueError):
                k.project_status(STATUS.replace(old,new))
        with self.assertRaises(ValueError):
            k.project_status(STATUS+"NoNewPrivs: 1\n")

    def test_mount_permissions(self):
        self.assertEqual(k.project_mounts(MOUNTS),
                         {"root_mount_read_only":True,"state_mount_writable":True})
        for raw in (MOUNTS.replace(" / ro,"," / rw,"),MOUNTS.replace(" /state rw,"," /state ro,"),
                    MOUNTS.splitlines()[0],MOUNTS+MOUNTS.splitlines()[1], "invalid"):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                k.project_mounts(raw)

    def test_cgroup_binding(self):
        for path in ("/system.slice/docker-"+CID+".scope","/docker/"+CID):
            self.assertEqual(k.cgroup_relative("0::"+path+"\n",CID),path[1:])
        for raw in ("0::/","0::/docker/"+"b"*64,"0::/docker/../"+CID,
                    "1:cpu:/docker/"+CID,"0::/docker/"+CID+"\n0::/other"):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                k.cgroup_relative(raw,CID)

    def test_resource_values(self):
        result=k.project_limits("134217728","64","1024","1")
        self.assertFalse(result["sample_is_peak"])
        for args in (("max","64","1024","1"),("134217728","max","1024","1"),
                     ("134217728","64","0","1"),("134217728","64","134217729","1"),
                     ("134217728","64","1024","65"),("134217728","64","1024","-1")):
            with self.subTest(args=args),self.assertRaises(ValueError):
                k.project_limits(*args)

    def test_start_time(self):
        self.assertEqual(k.start_time("42 (with spaces ) and paren) S "+" ".join(["0"]*18+["1234"])+" 0"),1234)
        for raw in ("bad","42 (x) S 0","42 (x) S "+" ".join(["0"]*18+["bad"])):
            with self.assertRaises(ValueError):
                k.start_time(raw)

    def test_fixture_identity(self):
        self.assertEqual(k.bind(fixture(),STATE),(CID,42))
        for key,value in (("Id","bad"),("Image","wrong"),("Name","/other")):
            row=dict(fixture(),**{key:value})
            with self.assertRaises(ValueError):
                k.bind(row,STATE)
        for section,key,value in (("Config","Env",[]),("Config","Image","other"),
                                  ("State","Running",False),("State","Pid",True),
                                  ("HostConfig","NetworkMode","host"),("HostConfig","Privileged",True)):
            row=copy.deepcopy(fixture());row[section][key]=value
            with self.subTest(section=section,key=key),self.assertRaises(ValueError):
                k.bind(row,STATE)
        row=fixture();row["Mounts"][0]["Source"]="/foreign"
        with self.assertRaises(ValueError):
            k.bind(row,STATE)

if __name__=="__main__":
    unittest.main()
