"""Source-shaped synthetic cases; no actual native evidence."""
import copy
import unittest

import consumer_contract as b
import readback as r

REF = "127.0.0.1:15431/btse-guest-fixture@sha256:" + "c"*64
T = dict(b.TRANSPORT, guest_ref=REF, manifest_digest=REF.split("@")[1])
CTX = {"session":"synthetic-session", "boot":"synthetic-boot", "pool":"synthetic-pool",
       "observation_id":"first", "sequence":1}
def envelope(ctx=CTX):
    return {"classification":r.SCOPE, "source_sha":b.SOURCE,
            "middleware_commit":b.MIDDLEWARE, "target_version":"TrueNAS-"+b.TARGET,
            "context":copy.deepcopy(ctx)}

def app_fixture():
    m = {"source":r.MOUNT,"destination":"/state","type":"bind","mode":"rw"}
    w = {"containers":1,"used_ports":[],"used_host_ips":[],"images":[REF],
         "networks":[],"volumes":[copy.deepcopy(m)],
         "container_details":[{"id":"a"*64,"service_name":b.APP,"state":"running",
                               "image":REF,"port_config":[],"volume_mounts":[m]}]}
    return dict(envelope(), app_config=b.prepare(T)["compose"],
                app_rows=[{"name":b.APP,"id":b.APP,"custom_app":True,
                           "state":"RUNNING","active_workloads":w}])

def storage_fixture(ctx=CTX):
    return dict(envelope(ctx), dataset_rows=[{"id":b.DATASET,"name":b.DATASET,"type":"FILESYSTEM",
             "mountpoint":r.MOUNT,"user_properties":{r.OWNER_PROPERTY:{"value":b.OWNER,"source":"LOCAL"}}}],
        root_stat={"realpath":r.MOUNT,"type":"DIRECTORY","mode":0o40700,
                   "is_mountpoint":True,"is_ctldir":False,"uid":10001,"gid":10001,
                   "acl":False,"dev":42,"mount_id":51,"inode":1,"btime":1760000000.125},
        root_statfs={"fstype":"zfs","source":b.DATASET,"dest":r.MOUNT,"fsid":"1234"})

class AppTests(unittest.TestCase):
    def test_running_distinguishes_reference_and_effect(self):
        x=r.app_readback(T, CTX, app_fixture())
        self.assertEqual(x["classification"],"APP_QUERY_RUNNING_CONFIG_MATCH_NOT_RUNTIME_PROOF")
        self.assertFalse(x["runtime_identity_proven"])
        self.assertFalse(x["native_apply_authorized"])
        self.assertFalse(x["collector_independence_proven"])

    def test_stopped_and_empty_are_not_cleanup(self):
        f=app_fixture()
        row=f["app_rows"][0]
        row["state"]="STOPPED"
        row["active_workloads"]={k:0 if k=="containers" else [] for k in r.WORKLOAD_FIELDS}
        x=r.app_readback(T,CTX,f)
        self.assertFalse(x["quiescence_proven"])
        self.assertFalse(x["cleanup_proven"])
        f["app_rows"]=[]
        f["app_config"]=None
        x=r.app_readback(T,CTX,f)
        self.assertEqual(x["classification"],"APP_QUERY_EMPTY_NOT_ABSENCE_PROOF")
        self.assertFalse(x["cleanup_proven"])
        del f["app_config"]
        with self.assertRaises(b.Refusal):
            r.app_readback(T, CTX, f)

    def test_r54_normalized_comparator_refuses_boolean_integer_and_malformed_rows(self):
        from test_consumer_contract import ContractTests
        fixture = ContractTests()
        fixture.setUp()
        self.assertEqual(b.check_normalized_observation(T, fixture.observed)["classification"],
                         "SYNTHETIC_OBSERVATION_CONTRACT_MATCH")
        for change in ("integer", "phase", "inventory"):
            x = copy.deepcopy(fixture.observed)
            if change == "integer":
                x["compose"]["services"][b.APP]["read_only"] = 1
            elif change == "phase":
                x["recovery_phases"][0] = None
            else:
                x["final_inventory"] = None
            with self.subTest(change=change), self.assertRaises(b.Refusal):
                b.check_normalized_observation(T, x)

    def test_exact_typed_config_and_query_agreement(self):
        for k,v in (("read_only",1),("network_mode","host"),("user","0:0"),
                    ("pull_policy","always"),("privileged",True)):
            f=app_fixture()
            f["app_config"]["services"][b.APP][k]=v
            with self.subTest(k=k), self.assertRaises(b.Refusal):
                r.app_readback(T,CTX,f)
        f=app_fixture()
        f["app_rows"][0]["config"]={}
        with self.assertRaises(b.Refusal):
            r.app_readback(T,CTX,f)

    def test_app_and_workload_refusals(self):
        for k,v in (("id","foreign"),("custom_app",1),("state","DEPLOYING"),("name","foreign")):
            f=app_fixture()
            f["app_rows"][0][k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.app_readback(T,CTX,f)
        for k,v in (("containers",True),("containers",2),("images",["other"]),
                    ("used_ports",[{}]),("used_host_ips",["127.0.0.1"]),("networks",[{}]),
                    ("container_details",[]),("volumes",[])):
            f=app_fixture()
            f["app_rows"][0]["active_workloads"][k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.app_readback(T,CTX,f)

    def test_container_fields_and_mount_refusals(self):
        for k,v in (("id","short"),("service_name","foreign"),("image","other"),
                    ("state","exited"),("port_config",[{}]),("volume_mounts",[])):
            f=app_fixture()
            f["app_rows"][0]["active_workloads"]["container_details"][0][k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.app_readback(T,CTX,f)
        for k,v in (("source","/foreign"),("destination","/other"),("type","volume"),("mode","ro")):
            f=app_fixture()
            w=f["app_rows"][0]["active_workloads"]
            w["container_details"][0]["volume_mounts"][0][k]=v
            w["volumes"][0][k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.app_readback(T,CTX,f)

    def test_bindings_and_missing_rows(self):
        for k,v in (("middleware_commit","other"),("target_version","25.04.2.6"),
                    ("classification","NATIVE"),("source_sha","other"),("app_rows",None),
                    ("context",dict(CTX,boot="different"))):
            f=app_fixture()
            f[k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.app_readback(T,CTX,f)

class StorageTests(unittest.TestCase):
    def test_mounted_identity_and_ordered_retention(self):
        after=dict(CTX,observation_id="second",sequence=2)
        a=r.storage_readback(CTX,storage_fixture())
        c=r.storage_readback(after,storage_fixture(after))
        self.assertEqual(a["dataset_identity"],c["dataset_identity"])
        self.assertFalse(a["cleanup_proven"])
        self.assertFalse(r.compare_retained(a,c)["retained_bytes_proven"])

    def test_dataset_ownership(self):
        for k,v in (("id","foreign"),("mountpoint","/foreign"),("type","VOLUME")):
            f=storage_fixture()
            f["dataset_rows"][0][k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.storage_readback(CTX,f)
        for prop in (None,{"value":b.OWNER,"source":"INHERITED"},{"value":"foreign","source":"LOCAL"}):
            f=storage_fixture()
            f["dataset_rows"][0]["user_properties"][r.OWNER_PROPERTY]=prop
            with self.subTest(prop=prop),self.assertRaises(b.Refusal):
                r.storage_readback(CTX,f)

    def test_stat_refusals(self):
        for k,v in (("realpath","/foreign"),("type","SYMLINK"),("mode",0o40777),
                    ("mode",0o120700),("uid",True),("uid",0),("gid",0),("acl",True),
                    ("is_mountpoint",False),("is_ctldir",True),("mount_id",0),
                    ("inode",0),("btime",0),("btime",float("nan"))):
            f=storage_fixture()
            f["root_stat"][k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.storage_readback(CTX,f)

    def test_statfs_refusals(self):
        for k,v in (("source","foreign"),("dest","/foreign"),("fstype","ext4"),("fsid","")):
            f=storage_fixture()
            f["root_statfs"][k]=v
            with self.subTest(k=k),self.assertRaises(b.Refusal):
                r.storage_readback(CTX,f)

    def test_mount_replacement_and_session_drift(self):
        a=r.storage_readback(CTX,storage_fixture())
        after=dict(CTX,observation_id="second",sequence=2)
        for part,key,v in (("root_stat","inode",2),("root_stat","mount_id",52),
                           ("root_stat","btime",1760000001.0),("root_statfs","fsid","other")):
            f=storage_fixture(after)
            f[part][key]=v
            with self.subTest(key=key),self.assertRaises(b.Refusal):
                r.compare_retained(a,r.storage_readback(after,f))
        for key in ("boot","session","pool"):
            changed=dict(after,**{key:"other"})
            with self.subTest(key=key),self.assertRaises(b.Refusal):
                r.compare_retained(a,r.storage_readback(changed,storage_fixture(changed)))

    def test_replay_and_missing_context(self):
        a=r.storage_readback(CTX,storage_fixture())
        with self.assertRaises(b.Refusal):
            r.compare_retained(a,a)
        f=storage_fixture()
        f["context"]["sequence"]=True
        with self.assertRaises(b.Refusal):
            r.storage_readback(CTX,f)
        f=storage_fixture()
        f["dataset_rows"]=[]
        with self.assertRaises(b.Refusal):
            r.storage_readback(CTX,f)

if __name__=="__main__":
    unittest.main()
