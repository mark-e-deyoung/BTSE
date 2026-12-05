"""Generated-fixture selective acquisition screens; no external peers or private inputs."""
import hashlib
import io
import json
import random
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

P = 16384
SIZES = (12288, 40960, 81920)
NAMES = ("prefix.bin", "target.bin", "suffix.bin")

def fixture():
    rng = random.Random(1901)
    return [rng.randbytes(n) for n in SIZES]

def pieces_for(ranges, lengths, piece_size=P, cap=None):
    if piece_size <= 0 or any(n < 0 for n in lengths):
        raise ValueError("invalid layout")
    total = sum(lengths)
    result = set()
    for f, off, count in ranges:
        if not (0 <= f < len(lengths) and 0 <= off <= lengths[f] and
                0 <= count <= lengths[f] - off):
            raise ValueError("range out of bounds")
        if count:
            start = sum(lengths[:f]) + off
            result.update(range(start // piece_size, (start + count - 1) // piece_size + 1))
    cost = sum(min(piece_size, total - i * piece_size) for i in result)
    if cap is not None and (cap < 0 or cost > cap):
        raise ValueError("piece closure exceeds budget")
    return result, cost

def digest(data):
    return hashlib.sha256(data).hexdigest()

def emit(kind, **fields):
    print("R19_" + kind + " " + json.dumps(fields, sort_keys=True), flush=True)

class VerifiedStore:
    """Reference fixture store, not a network engine or durable authority."""
    def __init__(self, total, hashes, permitted):
        self.total = total
        self.hashes = hashes
        self.permitted = set(permitted)
        self.data = {}
    def admit(self, idx, data):
        if idx not in self.permitted or idx >= len(self.hashes) or idx < 0:
            raise PermissionError("outside admitted piece closure")
        if len(data) != min(P, self.total-idx*P) or hashlib.sha1(data).digest() != self.hashes[idx]:
            raise ValueError("unverified piece")
        self.data[idx] = bytes(data)
    def read(self, start, count):
        if start < 0 or count < 0 or start+count > self.total:
            raise ValueError("range out of bounds")
        if not count:
            return b""
        end = start+count
        out = []
        for i in range(start//P,(end-1)//P+1):
            if i not in self.data:
                raise LookupError("NOT_ACQUIRED")
            out.append(self.data[i][max(start-i*P,0):min(end-i*P,P)])
        return b"".join(out)

class Planner(unittest.TestCase):
    def test_closure_and_integrity(self):
        parts=fixture()
        raw=b"".join(parts)
        hashes=[hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)]
        cases=[
            ("whole-file",[(1,0,SIZES[1])],{0,1,2,3},65536),
            ("head",[(1,400,1000)],{0},16384),
            ("disjoint",[(1,500,700),(1,30000,800)],{0,2},32768),
            ("overlap",[(1,500,700),(1,600,700)],{0},16384),
            ("tail",[(2,SIZES[2]-16,16)],{8},4096),
            ("empty",[(1,0,0)],set(),0),
        ]
        for name,ranges,expected,cost in cases:
            got,wire=pieces_for(ranges,SIZES,cap=cost)
            self.assertEqual((got,wire),(expected,cost))
            store=VerifiedStore(len(raw),hashes,got)
            for i in got:
                store.admit(i,raw[i*P:(i+1)*P])
            for f,off,count in ranges:
                self.assertEqual(store.read(sum(SIZES[:f])+off,count),parts[f][off:off+count])
            if cost:
                with self.assertRaises(ValueError):
                    pieces_for(ranges,SIZES,cap=cost-1)
            emit("PLAN",case=name,pieces=sorted(got),closure_bytes=wire,
                 requested_bytes=sum(n for _,_,n in ranges),total=len(raw))
        for bad in [(-1,0,1),(3,0,1),(1,-1,1),(1,0,-1),(1,SIZES[1],1)]:
            with self.assertRaises(ValueError):
                pieces_for([bad],SIZES)
        store=VerifiedStore(len(raw),hashes,{0,2})
        damaged=bytearray(raw[:P]); damaged[0]^=1
        with self.assertRaises(ValueError): store.admit(0,damaged)
        with self.assertRaises(LookupError): store.read(12288,100)
        with self.assertRaises(PermissionError): store.admit(1,raw[P:2*P])
        with self.assertRaises(ValueError): store.admit(0,raw[:P-1])
        store.admit(0,raw[:P])
        with self.assertRaises(LookupError): store.read(P-10,20)
        self.assertEqual(store.read(12288,100),parts[1][:100])
        emit("INTEGRITY",corrupt_rejected=True,unselected_rejected=True,
             incomplete_rejected=True,missing_not_zero=True)

class Native(unittest.TestCase):
    def test_local_peer(self):
        import libtorrent as lt
        parts=fixture()
        raw=b"".join(parts)
        meta={b"info":{b"name":b"generated",b"piece length":P,
            b"pieces":b"".join(hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)),
            b"files":[{b"length":len(data),b"path":[name.encode()]} for name,data in zip(NAMES,parts)]}}
        ti=lt.torrent_info(lt.bencode(meta))
        self.assertEqual(ti.num_pieces(),9)
        def session():
            return lt.session({"listen_interfaces":"127.0.0.1:0","outgoing_interfaces":"127.0.0.1",
                "enable_dht":False,"enable_lsd":False,"enable_upnp":False,"enable_natpmp":False,
                "enable_incoming_utp":False,"enable_outgoing_utp":False})
        def wait(predicate, label, seconds=30):
            stop=time.monotonic()+seconds
            while time.monotonic()<stop:
                if predicate(): return
                time.sleep(.05)
            self.fail(label)
        def add(s, path, seed=False, selected=None):
            p=lt.add_torrent_params()
            p.ti=ti; p.save_path=str(path)
            p.flags &= ~lt.torrent_flags.auto_managed
            p.flags &= ~lt.torrent_flags.paused
            if seed:
                p.flags |= lt.torrent_flags.seed_mode
            else:
                p.piece_priorities=[7 if i in selected else 0 for i in range(ti.num_pieces())]
            return s.add_torrent(p)
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); seedpath=base/"seed"; (seedpath/"generated").mkdir(parents=True)
            for name,data in zip(NAMES,parts): (seedpath/"generated"/name).write_bytes(data)
            seed=session(); sh=add(seed,seedpath,seed=True)
            wait(lambda:sh.status().is_seeding and seed.listen_port()>0,"seed readiness")
            for name,ranges in [
                ("whole-file",[(1,0,SIZES[1])]),
                ("head",[(1,400,1000)]),
                ("disjoint",[(1,500,700),(1,30000,800)]),
            ]:
                selected,cost=pieces_for(ranges,SIZES)
                dest=base/name;dest.mkdir()
                s=session();h=add(s,dest,selected=selected)
                wait(lambda:list(h.get_piece_priorities())==[7 if i in selected else 0 for i in range(9)],
                     "initial priorities")
                begin=time.monotonic()
                h.connect_peer(("127.0.0.1",seed.listen_port()))
                wait(lambda:all(h.have_piece(i) for i in selected),"selected pieces incomplete")
                time.sleep(.4)
                have={i for i in range(9) if h.have_piece(i)}
                self.assertEqual(have,selected)
                self.assertFalse(h.status().is_seeding)
                # Engine's read_piece alert yields verified data, independently compare bytes.
                verified={}
                for idx in sorted(selected): h.read_piece(idx)
                end=time.monotonic()+10
                while len(verified)<len(selected) and time.monotonic()<end:
                    for a in s.pop_alerts():
                        if isinstance(a,lt.read_piece_alert):
                            self.assertEqual(a.error.value(),0)
                            verified[int(a.piece)]=bytes(a.buffer)
                    time.sleep(.05)
                self.assertEqual(set(verified),selected)
                store=VerifiedStore(len(raw),[hashlib.sha1(raw[i:i+P]).digest()
                    for i in range(0,len(raw),P)],selected)
                for idx,data in verified.items():
                    self.assertEqual(data,raw[idx*P:(idx+1)*P]);store.admit(idx,data)
                for f,off,count in ranges:
                    self.assertEqual(store.read(sum(SIZES[:f])+off,count),parts[f][off:off+count])
                payload=int(h.status().total_payload_download)
                self.assertGreaterEqual(payload,cost)
                emit("NATIVE",engine=lt.version,case=name,selected=sorted(selected),have=sorted(have),
                     payload_bytes=payload,verified_bytes=sum(map(len,verified.values())),
                     requested_bytes=sum(n for _,_,n in ranges),total=len(raw),
                     elapsed_ms=round((time.monotonic()-begin)*1000),complete=False)
                s.remove_torrent(h);del h,s
            seed.remove_torrent(sh)

class Format(unittest.TestCase):
    def test_adaptive_archive(self):
        # Actual ZIP central directory and selected member read, from verified piece cache.
        data=io.BytesIO()
        with zipfile.ZipFile(data,"w",compression=zipfile.ZIP_STORED) as z:
            z.writestr("manifest.txt",b"generated specimen; classification: research")
            z.writestr("large.bin",random.Random(1902).randbytes(1024*1024))
            z.writestr("tail.txt",b"generated closing marker")
        raw=data.getvalue()
        hashes=[hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)]
        class Bounded(io.RawIOBase):
            def __init__(self):
                self.pos=0;self.store=VerifiedStore(len(raw),hashes,range(len(hashes)))
                self.cap=3*P;self.cost=0
            def seekable(self):return True
            def readable(self):return True
            def tell(self):return self.pos
            def seek(self,offset,whence=0):
                self.pos=offset if whence==0 else self.pos+offset if whence==1 else len(raw)+offset
                if self.pos<0:raise ValueError("negative seek")
                return self.pos
            def read(self,n=-1):
                n=max(0,len(raw)-self.pos) if n<0 else min(n,max(0,len(raw)-self.pos))
                if not n:return b""
                selected,_=pieces_for([(0,self.pos,n)],[len(raw)])
                missing=selected-set(self.store.data)
                new=sum(min(P,len(raw)-i*P) for i in missing)
                if self.cost+new>self.cap:raise PermissionError("budget")
                for i in missing:self.store.admit(i,raw[i*P:(i+1)*P])
                self.cost+=new;out=self.store.read(self.pos,n);self.pos+=n
                return out
        reader=Bounded()
        with zipfile.ZipFile(reader) as z:
            self.assertEqual(z.namelist(),["manifest.txt","large.bin","tail.txt"])
            self.assertEqual(z.read("manifest.txt"),b"generated specimen; classification: research")
            with self.assertRaises(PermissionError):z.read("large.bin")
        self.assertLess(reader.cost,len(raw)//10)
        emit("FORMAT",format="zip-stored",listed_members=3,verified_member="manifest.txt",
             admitted_bytes=reader.cost,total=len(raw),budget=reader.cap,
             sampled_pieces=sorted(reader.store.data),large_member="NOT_ACQUIRED",
             semantic_scope="manifest-only")

if __name__=="__main__":
    unittest.main()
