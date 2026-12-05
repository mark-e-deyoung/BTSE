"""Native libtorrent verified range backend for exact R21 parser fixtures.
Generated content and loopback peers only. Not a production acquisition engine.
"""
import hashlib, json, os, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"r21"))
import test_formats_cache as r21
from test_selective import P,pieces_for,VerifiedStore
import libtorrent as lt

def wait(predicate,label,seconds=25):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if predicate():return
        time.sleep(.04)
    raise RuntimeError(label)
def session():
    return lt.session({"listen_interfaces":"127.0.0.1:0","outgoing_interfaces":"127.0.0.1",
        "enable_dht":False,"enable_lsd":False,"enable_upnp":False,"enable_natpmp":False,
        "enable_incoming_utp":False,"enable_outgoing_utp":False})
class NativeReader(r21.RangeReader):
    readers=[]
    def __init__(self,data,cap):
        super().__init__(data,cap)
        self.closed_native=False
        self.temp=tempfile.TemporaryDirectory()
        path=Path(self.temp.name)
        seedpath=path/"seed";seedpath.mkdir()
        (seedpath/"generated.bin").write_bytes(data)
        self.hashes=[hashlib.sha1(data[i:i+P]).digest() for i in range(0,len(data),P)]
        info={b"name":b"generated.bin",b"piece length":P,b"length":len(data),b"pieces":b"".join(self.hashes)}
        self.ti=lt.torrent_info(lt.bencode({b"info":info}))
        self.seed=session();p=lt.add_torrent_params();p.ti=self.ti;p.save_path=str(seedpath)
        p.flags&=~lt.torrent_flags.auto_managed;p.flags&=~lt.torrent_flags.paused
        p.flags|=lt.torrent_flags.seed_mode
        self.sh=self.seed.add_torrent(p)
        wait(lambda:self.sh.status().is_seeding and self.seed.listen_port()>0,"seed readiness")
        self.down=session();p=lt.add_torrent_params();p.ti=self.ti;p.save_path=str(path/"down")
        p.flags&=~lt.torrent_flags.auto_managed;p.flags&=~lt.torrent_flags.paused
        p.piece_priorities=[0]*self.ti.num_pieces()
        self.h=self.down.add_torrent(p)
        wait(lambda:list(self.h.get_piece_priorities())==[0]*self.ti.num_pieces(),"zero priorities")
        self.requested=set()
        self.transfers=0
        self.readers.append(self)
    def read(self,n=-1):
        n=max(0,len(self.data)-self.pos) if n<0 else min(n,max(0,len(self.data)-self.pos))
        if not n:return b""
        selected,_=pieces_for([(0,self.pos,n)],[len(self.data)])
        missing=selected-set(self.store.data)
        cost=sum(min(P,len(self.data)-i*P) for i in missing)
        if self.charged+cost>self.cap:raise PermissionError("piece budget")
        if missing:
            self.requested|=missing
            priorities=[7 if i in self.requested else 0 for i in range(self.ti.num_pieces())]
            self.h.prioritize_pieces(priorities)
            wait(lambda:list(self.h.get_piece_priorities())==priorities,"priority transition")
            self.h.connect_peer(("127.0.0.1",self.seed.listen_port()))
            wait(lambda:all(self.h.have_piece(i) for i in missing),"native range transfer")
            # Consume only read_piece alerts from the exact selected pieces.
            received={}
            for i in sorted(missing):self.h.read_piece(i)
            def read_alerts():
                for a in self.down.pop_alerts():
                    if isinstance(a,lt.read_piece_alert):
                        if a.error.value()!=0:raise RuntimeError("piece read error")
                        received[int(a.piece)]=bytes(a.buffer)
                return missing.issubset(received)
            wait(read_alerts,"native read_piece")
            for i in missing:
                b=received[i]
                if b!=self.data[i*P:(i+1)*P]:raise AssertionError("independent oracle mismatch")
                self.store.admit(i,b)
            self.transfers+=1
            self.charged+=cost
        data=self.store.read(self.pos,n);self.pos+=n
        return data
    def verify_finish(self):
        time.sleep(.25)
        have={i for i in range(self.ti.num_pieces()) if self.h.have_piece(i)}
        assert have==self.requested==set(self.store.data),(have,self.requested)
        assert not self.h.status().is_seeding
        payload=int(self.h.status().total_payload_download)
        assert payload==self.charged,(payload,self.charged)
        print("R22_NATIVE_MEDIA "+json.dumps({"engine":lt.version,"object_bytes":len(self.data),
           "payload_bytes":payload,"verified_piece_bytes":self.charged,"pieces":sorted(have),
           "acquisition_expansions":self.transfers,"complete":False},sort_keys=True),flush=True)
    def release(self):
        if self.closed_native:return
        self.closed_native=True
        self.down.remove_torrent(self.h);self.seed.remove_torrent(self.sh)
        del self.h,self.sh,self.down,self.seed
        self.temp.cleanup()

class NativeMedia(r21.Media):
    def setUp(self):
        self.start=len(NativeReader.readers)
        self.original=r21.RangeReader
        r21.RangeReader=NativeReader
    def tearDown(self):
        r21.RangeReader=self.original
        for reader in NativeReader.readers[self.start:]:
            try:reader.verify_finish()
            finally:reader.release()

if __name__=="__main__":unittest.main(defaultTest="NativeMedia")
