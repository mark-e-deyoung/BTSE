"""R23 generated-only descriptor-first multi-file torrent trial."""
import hashlib,io,json,random,sys,tempfile,time,unittest,wave
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"r22"))
from test_native_media import session,wait,lt,P,pieces_for,VerifiedStore

def fixture(layout):
    audio=io.BytesIO()
    with wave.open(audio,"wb") as w:
        w.setnchannels(1);w.setsampwidth(2);w.setframerate(8000)
        w.writeframes(b"\x00\x00"*4000)
    nfo=b"Title: Generated nature study\nSample rate: 16000\nSource: Synthetic fixture\n"
    files={"study.nfo":nfo,"Sample/clip.wav":audio.getvalue(),"main.bin":random.Random(23).randbytes(2*1024*1024)}
    names=["study.nfo","Sample/clip.wav","main.bin"] if layout=="adjacent" else ["study.nfo","main.bin","Sample/clip.wav"]
    return names,[files[n] for n in names]

class DescriptorTrial(unittest.TestCase):
    def run_layout(self,layout):
        names,parts=fixture(layout)
        lengths=list(map(len,parts));raw=b"".join(parts)
        nfo_idx=0;sample_idx=names.index("Sample/clip.wav")
        hashes=[hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)]
        info={b"name":b"generated",b"piece length":P,b"pieces":b"".join(hashes),
              b"files":[{b"length":len(data),b"path":[x.encode() for x in name.split("/")]} for name,data in zip(names,parts)]}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);seedpath=root/"seed";seedpath.mkdir()
            for name,data in zip(names,parts):
                p=seedpath/"generated"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
            ti=lt.torrent_info(lt.bencode({b"info":info}))
            self.assertEqual(ti.num_files(),3)
            seed=session();down=session()
            p=lt.add_torrent_params();p.ti=ti;p.save_path=str(seedpath)
            p.flags&=~lt.torrent_flags.auto_managed;p.flags&=~lt.torrent_flags.paused;p.flags|=lt.torrent_flags.seed_mode
            sh=seed.add_torrent(p);wait(lambda:sh.status().is_seeding and seed.listen_port()>0,"seed ready")
            p=lt.add_torrent_params();p.ti=ti;p.save_path=str(root/"down")
            p.flags&=~lt.torrent_flags.auto_managed;p.flags&=~lt.torrent_flags.paused;p.piece_priorities=[0]*ti.num_pieces()
            h=down.add_torrent(p);wait(lambda:list(h.get_piece_priorities())==[0]*ti.num_pieces(),"zero priorities")
            store=VerifiedStore(len(raw),hashes,set(range(ti.num_pieces())))
            selected=set();authorized=set()
            def acquire(f,cap):
                nonlocal selected
                required,_=pieces_for([(f,0,lengths[f])],lengths)
                union=selected|required
                cost=sum(min(P,len(raw)-i*P) for i in union)
                if cost>cap:raise PermissionError("piece closure budget")
                missing=union-set(store.data)
                if missing:
                    pri=[7 if i in union else 0 for i in range(ti.num_pieces())]
                    h.prioritize_pieces(pri);wait(lambda:list(h.get_piece_priorities())==pri,"priorities")
                    h.connect_peer(("127.0.0.1",seed.listen_port()))
                    wait(lambda:all(h.have_piece(i) for i in missing),"transfer")
                    received={}
                    for i in sorted(missing):h.read_piece(i)
                    def alerts():
                        for a in down.pop_alerts():
                            if isinstance(a,lt.read_piece_alert):
                                if a.error.value()!=0:raise RuntimeError("piece read")
                                received[int(a.piece)]=bytes(a.buffer)
                        return missing.issubset(received)
                    wait(alerts,"read pieces")
                    for i in missing:
                        self.assertEqual(received[i],raw[i*P:(i+1)*P]);store.admit(i,received[i])
                selected=union;authorized.add(f)
                return read_file(f),cost
            def read_file(f):
                if f not in authorized:raise PermissionError("file not admitted")
                return store.read(sum(lengths[:f]),lengths[f])
            try:
                self.assertEqual(h.status().total_payload_download,0)
                with self.assertRaises(PermissionError):acquire(nfo_idx,P-1)
                nfo,nfo_cost=acquire(nfo_idx,P)
                self.assertEqual(nfo,parts[nfo_idx])
                with self.assertRaises(PermissionError):read_file(sample_idx)
                with self.assertRaises(PermissionError):read_file(names.index("main.bin"))
                self.assertEqual(nfo_cost,P)
                nfo_rate=int(next(line.split(":")[1] for line in nfo.decode().splitlines() if line.startswith("Sample rate:")))
                sample,total=acquire(sample_idx,3*P)
                self.assertEqual(sample,parts[sample_idx])
                with wave.open(io.BytesIO(sample),"rb") as w:
                    measured=w.getframerate()
                    self.assertEqual(w.getnframes(),4000)
                self.assertNotEqual(nfo_rate,measured)
                self.assertEqual(measured,8000)
                self.assertEqual(total,P if layout=="adjacent" else P+len(parts[sample_idx])+len(parts[nfo_idx]))
                time.sleep(.25)
                self.assertEqual({i for i in range(ti.num_pieces()) if h.have_piece(i)},selected)
                self.assertEqual(int(h.status().total_payload_download),total)
                self.assertFalse(h.status().is_seeding)
                print("R23_NATIVE "+json.dumps({"layout":layout,"torrent_bytes":len(raw),"nfo_bytes":len(nfo),
                     "nfo_piece_bytes":nfo_cost,"sample_bytes":len(sample),"total_piece_bytes":total,"additional_sample_piece_bytes":total-nfo_cost,
                     "completed_pieces":sorted(selected),"nfo_claim_hz":nfo_rate,"sample_measured_hz":measured,
                     "conflict":True,"incidental_bytes_not_authorized":True,"whole_torrent_complete":False}),flush=True)
            finally:down.remove_torrent(h);seed.remove_torrent(sh)
    def test_adjacent(self):self.run_layout("adjacent")
    def test_separated(self):self.run_layout("separated")
if __name__=="__main__":unittest.main()
