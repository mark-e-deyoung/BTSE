"""Generated format and persistence trials; no external data, peers or production authority."""
import hashlib, io, json, math, os, random, sqlite3, struct, subprocess, sys, tempfile, unittest, wave, zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"selective"))
from test_selective import P,pieces_for,VerifiedStore

def emit(kind,**fields):
    print("R21_"+kind+" "+json.dumps(fields,sort_keys=True),flush=True)

class RangeReader(io.RawIOBase):
    """Fixture backend only; requests full verified pieces and accounts unique bytes."""
    def __init__(self,data,cap):
        self.data=data;self.cap=cap;self.pos=0;self.charged=0
        self.store=VerifiedStore(len(data),[hashlib.sha1(data[i:i+P]).digest()
                    for i in range(0,len(data),P)],range((len(data)+P-1)//P))
    def seekable(self):return True
    def readable(self):return True
    def tell(self):return self.pos
    def seek(self,offset,whence=0):
        pos=offset if whence==0 else self.pos+offset if whence==1 else len(self.data)+offset
        if pos<0:raise ValueError("negative position")
        self.pos=pos;return pos
    def read(self,n=-1):
        n=max(0,len(self.data)-self.pos) if n<0 else min(n,max(0,len(self.data)-self.pos))
        if not n:return b""
        selected,_=pieces_for([(0,self.pos,n)],[len(self.data)])
        missing=selected-set(self.store.data)
        cost=sum(min(P,len(self.data)-i*P) for i in missing)
        if self.charged+cost>self.cap:raise PermissionError("piece budget")
        for i in sorted(missing):self.store.admit(i,self.data[i*P:(i+1)*P])
        self.charged+=cost
        data=self.store.read(self.pos,n);self.pos+=n;return data

class Media(unittest.TestCase):
    def test_wave_spot_check(self):
        rate=8000
        pcm=b"".join(struct.pack("<h",int(10000*math.sin(2*math.pi*(220 if i<rate*30 else 440)*i/rate)))
                     for i in range(rate*60))
        stream=io.BytesIO()
        with wave.open(stream,"wb") as w:
            w.setnchannels(1);w.setsampwidth(2);w.setframerate(rate);w.writeframes(pcm)
        data=stream.getvalue();reader=RangeReader(data,4*P)
        with wave.open(reader,"rb") as w:
            self.assertEqual(w.getnframes(),480000)
            w.setpos(40*rate);out=w.readframes(rate)
            self.assertEqual(out,pcm[40*rate*2:41*rate*2])
            # Independently determine the dominant frequency of sampled PCM by crossings.
            samples=struct.unpack("<"+"h"*rate,out)
            crossings=sum(a<=0<b for a,b in zip(samples,samples[1:]))
            self.assertTrue(439<=crossings<=441)
            w.setpos(0)
            with self.assertRaises(PermissionError):w.readframes(rate*10)
        before=reader.charged
        reader.seek(44+40*rate*2);self.assertEqual(reader.read(rate*2),out)
        self.assertEqual(before,reader.charged)
        self.assertLess(reader.charged,len(data)//10)
        emit("WAVE",total=len(data),piece_bytes=reader.charged,range_bytes=len(out),
             duration_seconds=60,sample_seconds=1,offset_seconds=40,
             positive_crossings=crossings,repeat_new_bytes=0,scope="sample-only")
    def test_epub_cover(self):
        from PIL import Image
        im=Image.new("RGB",(96,64),(30,70,120))
        for x in range(32,64):
            for y in range(16,48):im.putpixel((x,y),(230,120,40))
        img=io.BytesIO();im.save(img,format="PNG");cover=img.getvalue()
        archive=io.BytesIO()
        with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_STORED) as z:
            z.writestr("mimetype","application/epub+zip")
            z.writestr("META-INF/container.xml","<container><rootfiles><rootfile full-path='book.opf'/></rootfiles></container>")
            z.writestr("book.opf","<package><manifest><item id='cover' href='cover.png' media-type='image/png' properties='cover-image'/></manifest></package>")
            z.writestr("cover.png",cover)
            z.writestr("large.bin",random.Random(2101).randbytes(2*1024*1024))
        data=archive.getvalue();reader=RangeReader(data,3*P)
        import xml.etree.ElementTree as ET
        with zipfile.ZipFile(reader) as z:
            self.assertEqual(z.read("mimetype"),b"application/epub+zip")
            root=ET.fromstring(z.read("META-INF/container.xml")).find(".//rootfile").get("full-path")
            item=ET.fromstring(z.read(root)).find(".//item")
            self.assertEqual(item.get("properties"),"cover-image")
            selected=z.read(item.get("href"))
            self.assertEqual(selected,cover)
            with Image.open(io.BytesIO(selected)) as loaded:
                loaded.load();self.assertEqual(loaded.size,(96,64))
                self.assertEqual(loaded.getpixel((40,20)),(230,120,40))
                loaded.thumbnail((48,32));self.assertEqual(loaded.size,(48,32))
                loaded.save("evidence/epub-cover-preview.png")
            with self.assertRaises(PermissionError):z.read("large.bin")
        self.assertLess(reader.charged,len(data)//10)
        emit("EPUB",total=len(data),piece_bytes=reader.charged,cover_bytes=len(cover),
             selected_cover="cover.png",dimensions=[96,64],thumbnail=[48,32],
             unsampled_member="NOT_ACQUIRED",scope="synthetic EPUB-like container; not full conformance")

# SQLite is a reference persistence trial, not a production queue or auth service.
def connect(path):
    db=sqlite3.connect(path,timeout=3)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.executescript("""
      CREATE TABLE IF NOT EXISTS authority(scope TEXT PRIMARY KEY,epoch INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS sample(
        scope TEXT NOT NULL, request_id TEXT NOT NULL, epoch INTEGER NOT NULL,
        target TEXT NOT NULL, manifest TEXT NOT NULL, file_index INTEGER NOT NULL,
        offset INTEGER NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL,
        payload BLOB NOT NULL, PRIMARY KEY(scope,request_id));
    """)
    return db
def put(db,scope,key,epoch,target,manifest,index,offset,data):
    digest=hashlib.sha256(data).hexdigest()
    spec=(epoch,target,manifest,index,offset,len(data),digest)
    with db:
        db.execute("BEGIN IMMEDIATE")
        current=db.execute("SELECT epoch FROM authority WHERE scope=?",(scope,)).fetchone()
        if current!=(epoch,):raise PermissionError("STALE_EPOCH")
        existing=db.execute("SELECT epoch,target,manifest,file_index,offset,size,digest FROM sample WHERE scope=? AND request_id=?",(scope,key)).fetchone()
        if existing:
            if existing!=spec:raise ValueError("IDEMPOTENCY_CONFLICT")
            return "REPLAY"
        db.execute("INSERT INTO sample VALUES(?,?,?,?,?,?,?,?,?,?)",(scope,key,*spec,data))
        return "CREATED"
def read(db,scope,key,epoch):
    row=db.execute("""SELECT s.size,s.digest,s.payload FROM sample s JOIN authority a
      ON a.scope=s.scope AND a.epoch=s.epoch WHERE s.scope=? AND s.request_id=? AND s.epoch=?""",
      (scope,key,epoch)).fetchone()
    if row is None:raise PermissionError("NOT_AUTHORIZED_OR_FOUND")
    size,digest,data=row
    if len(data)!=size or hashlib.sha256(data).hexdigest()!=digest:raise ValueError("CORRUPT")
    return data

class Cache(unittest.TestCase):
    def test_restart_revoke_crash(self):
        with tempfile.TemporaryDirectory() as d:
            path=str(Path(d)/"ledger.sqlite")
            db=connect(path);db.executemany("INSERT INTO authority VALUES(?,?)",[("a",1),("b",1)]);db.commit()
            data=b"generated verified sample"
            args=("a","request1",1,"target-fixture","manifest-fixture",1,100,data)
            self.assertEqual(put(db,*args),"CREATED")
            db.close();db=connect(path)
            self.assertEqual(read(db,"a","request1",1),data)
            self.assertEqual(put(db,*args),"REPLAY")
            with self.assertRaises(ValueError):put(db,*args[:-1],b"changed")
            with self.assertRaises(PermissionError):read(db,"b","request1",1)
            # Child commits nothing and is killed by immediate process exit after actual SQL mutation.
            child=subprocess.run([sys.executable,__file__,"crash",path],check=False)
            self.assertEqual(child.returncode,23)
            self.assertIsNone(db.execute("SELECT request_id FROM sample WHERE request_id='uncommitted'").fetchone())
            self.assertEqual(read(db,"a","request1",1),data)
            db.execute("UPDATE authority SET epoch=2 WHERE scope='a'");db.commit();db.close()
            db=connect(path)
            with self.assertRaises(PermissionError):read(db,"a","request1",1)
            with self.assertRaises(PermissionError):put(db,*args)
            self.assertEqual(put(db,"a","request2",2,"target-fixture","manifest-fixture",1,100,data),"CREATED")
            db.execute("UPDATE sample SET payload=? WHERE request_id='request2'",(b"tamper",));db.commit()
            with self.assertRaises(ValueError):read(db,"a","request2",2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sample").fetchone()[0],2)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
            db.close()
            emit("CACHE",restart=True,exact_replay=True,conflicting_replay_denied=True,
                 other_scope_denied=True,uncommitted_crash_rolled_back=True,
                 durable_epoch_revocation=True,corruption_rejected=True,retained_rows=2)
if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="crash":
        db=connect(sys.argv[2]);db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO sample VALUES(?,?,?,?,?,?,?,?,?,?)",
                   ("a","uncommitted",1,"t","m",0,0,1,"bad",b"x"))
        os._exit(23)
    unittest.main()
