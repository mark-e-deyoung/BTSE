"""Exact-artifact projection controls; no image execution."""
import io
import sys
import tarfile
import unittest
from pathlib import Path
import project_transport as p
import verify_capsule as v

class ProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = Path(sys.argv.pop(1)).read_bytes()
        cls.views, cls.receipt, cls.parent = p.project(cls.raw)

    def test_exact_repeatability(self):
        again, receipt, _ = p.project(self.raw)
        self.assertEqual(again,self.views)
        self.assertEqual(receipt,self.receipt)
        self.assertEqual(v.sha(self.raw),v.ZIP_SHA)

    def test_closed_views(self):
        for kind, expected in p.VIEWS.items():
            with self.subTest(kind=kind):
                data = self.views[kind]
                self.assertEqual(v.sha(data),p.EXPECTED[kind])
                files=p.read_files(data,expected)
                p.validate_members(files,self.parent,kind)
                self.assertEqual(files,{k:self.parent[k] for k in expected})
        self.assertEqual(p.read_files(self.views["closed_docker"],p.DOCKER),
                         dict(p.read_files(self.views["strict_oci"],p.OCI),
                              **{"manifest.json":self.parent["manifest.json"]}))

    def test_changed_parent_refused(self):
        with self.assertRaises(ValueError):
            p.project(self.raw+b"x")

    def test_omissions_are_exact(self):
        self.assertEqual(set(self.receipt["views"]["closed_docker"]["omitted"]),
                         {"repositories",v.path_of(v.LEGACY)})
        self.assertEqual(set(self.receipt["views"]["strict_oci"]["omitted"]),
                         {"repositories","manifest.json",v.path_of(v.LEGACY)})
        for row in self.receipt["views"].values():
            for key,digest in row["omitted"].items():
                self.assertEqual(digest,v.sha(self.parent[key]))

    def test_missing_and_changed_members_refused(self):
        for kind, expected in p.VIEWS.items():
            original=p.read_files(self.views[kind],expected)
            for key in expected:
                with self.subTest(kind=kind,key=key,case="missing"),self.assertRaises(ValueError):
                    p.validate_members({k:v for k,v in original.items() if k!=key},self.parent,kind)
                with self.subTest(kind=kind,key=key,case="changed"),self.assertRaises(ValueError):
                    p.validate_members(dict(original,**{key:original[key]+b"x"}),self.parent,kind)

    def test_extra_members_refused(self):
        for kind, expected in p.VIEWS.items():
            original=p.read_files(self.views[kind],expected)
            for key in ("unexpected",v.path_of(v.LEGACY),"repositories"):
                with self.subTest(kind=kind,key=key),self.assertRaises(ValueError):
                    p.validate_members(dict(original,**{key:b"x"}),self.parent,kind)
        with self.assertRaises(ValueError):
            p.read_files(self.views["closed_docker"],p.OCI)

    def test_tar_type_duplicate_and_directory_guard(self):
        files=p.read_files(self.views["strict_oci"],p.OCI)
        for mutation in ("duplicate","symlink","missing_directory"):
            with self.subTest(mutation=mutation):
                out=io.BytesIO()
                with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tar:
                    for name in sorted(p.DIRS):
                        if mutation=="missing_directory" and name=="blobs":
                            continue
                        m=tarfile.TarInfo(name)
                        m.type=tarfile.DIRTYPE
                        tar.addfile(m)
                    for key,data in sorted(files.items()):
                        m=tarfile.TarInfo(key)
                        if mutation=="symlink" and key=="index.json":
                            m.type=tarfile.SYMTYPE
                            m.linkname="oci-layout"
                            tar.addfile(m)
                        else:
                            m.size=len(data)
                            tar.addfile(m,io.BytesIO(data))
                            if mutation=="duplicate" and key=="index.json":
                                tar.addfile(m,io.BytesIO(data))
                with self.assertRaises(ValueError):
                    p.read_files(out.getvalue(),p.OCI)

    def test_not_admitted(self):
        for key in ("image_executed","native_truenas_executed","registry_published",
                    "provider_admitted","production_ready"):
            self.assertIs(self.receipt[key],False)
        self.assertEqual(self.receipt["classification"],"PREPARED_NOT_ADMITTED")

if __name__=="__main__":
    # Keep path separate from unittest's own argument parser.
    archive=sys.argv[1]
    sys.argv=sys.argv[:1]
    class ExactTests(ProjectionTests):
        @classmethod
        def setUpClass(cls):
            cls.raw=Path(archive).read_bytes()
            cls.views,cls.receipt,cls.parent=p.project(cls.raw)
    unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ExactTests)).wasSuccessful() or sys.exit(1)
