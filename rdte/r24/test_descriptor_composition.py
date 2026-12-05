"""R24: actual BCE binaries and generated native multi-file peer, no external traffic."""
import base64, hashlib, io, json, os, random, subprocess, sys, tempfile, time, unittest, wave
from pathlib import Path
from urllib.request import urlopen
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"r23"))
import test_descriptor_native as prior
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"bce_preview"))
import test_preview as r20
lt, P, session, wait, VerifiedStore = prior.lt,prior.P,prior.session,prior.wait,prior.VerifiedStore
NFO="╔═╗\r\nTitle: Generated nature study\r\nAudio: English\r\nNotes: <img src=x onerror=alert(1)>\r\n".encode("cp437")

class NativeComposition(unittest.TestCase):
    def test_actual_bce_descriptor(self):
        names,parts=prior.fixture("separated")
        names=[names[1],names[0],names[2]]
        parts=[parts[1],NFO,parts[2]]
        sizes=list(map(len,parts));raw=b"".join(parts)
        hashes=[hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)]
        info={b"name":b"generated",b"piece length":P,b"pieces":b"".join(hashes),
              b"files":[{b"length":len(data),b"path":[x.encode() for x in name.split("/")]} for name,data in zip(names,parts)]}
        encoded=lt.bencode(info)
        target=hashlib.sha1(encoded).hexdigest()
        r20.SIZES=tuple(sizes);r20.NAMES=tuple(names)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);seedpath=root/"seed";seedpath.mkdir()
            for name,data in zip(names,parts):
                p=seedpath/"generated"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
            ti=lt.torrent_info(lt.bencode({b"info":info}))
            def params(save):
                p=lt.add_torrent_params();p.save_path=str(save)
                p.flags&=~lt.torrent_flags.auto_managed;p.flags&=~lt.torrent_flags.paused
                return p
            seed=session();p=params(seedpath);p.ti=ti;p.flags|=lt.torrent_flags.seed_mode
            sh=seed.add_torrent(p);wait(lambda:sh.status().is_seeding and seed.listen_port()>0,"seed ready")
            peer=("127.0.0.1",seed.listen_port())
            ms=session();p=lt.parse_magnet_uri("magnet:?xt=urn:btih:"+target)
            p.save_path=str(root/"metadata");p.flags&=~lt.torrent_flags.auto_managed;p.flags&=~lt.torrent_flags.paused
            p.flags|=lt.torrent_flags.upload_mode
            if hasattr(lt.torrent_flags,"default_dont_download"):p.flags|=lt.torrent_flags.default_dont_download
            mh=ms.add_torrent(p);self.assertFalse(mh.status().has_metadata)
            mh.connect_peer(peer);wait(lambda:mh.status().has_metadata,"metadata ready")
            remote=mh.torrent_file();actual=bytes(remote.metadata())
            self.assertEqual(actual,encoded)
            self.assertEqual(int(mh.status().total_payload_download),0)
            self.assertFalse(any(mh.have_piece(i) for i in range(remote.num_pieces())))
            m={"target":target,"manifest_sha256":hashlib.sha256(actual).hexdigest(),"source":"btse",
               "verification":"INFOHASH_VERIFIED","files_complete":True,
               "files":[{"index":i,"path":remote.files().file_path(i),"size":remote.files().file_size(i)} for i in range(remote.num_files())]}
            self.assertEqual([f["path"] for f in m["files"]],["generated/"+n for n in names])
            ms.remove_torrent(mh)
            down=session();p=params(root/"down");p.ti=remote;p.piece_priorities=[0]*remote.num_pieces()
            h=down.add_torrent(p);wait(lambda:list(h.get_piece_priorities())==[0]*remote.num_pieces(),"zero priorities")
            store=VerifiedStore(len(raw),hashes,set(range(remote.num_pieces())))
            def fetch(selected,f,off,n):
                self.assertEqual(f,1)
                pri=[7 if i in selected else 0 for i in range(remote.num_pieces())]
                h.prioritize_pieces(pri);wait(lambda:list(h.get_piece_priorities())==pri,"selected priorities")
                h.connect_peer(peer);wait(lambda:all(h.have_piece(i) for i in selected),"selected transfer")
                received={}
                for i in selected:h.read_piece(i)
                def alerts():
                    for a in down.pop_alerts():
                        if isinstance(a,lt.read_piece_alert):
                            self.assertEqual(a.error.value(),0);received[int(a.piece)]=bytes(a.buffer)
                    return selected.issubset(received)
                wait(alerts,"selected readback")
                for i in selected:
                    self.assertEqual(received[i],raw[i*P:(i+1)*P]);store.admit(i,received[i])
                return store.read(sum(sizes[:f])+off,n)
            svc=r20.Service(m,fetch)
            try:
                with r20.serve(r20.handler(svc)) as btse:
                    env=dict(os.environ,BCE_AUTH_USER="r24-fixture",BCE_AUTH_PASSWORD="fixture-password-only",
                      BCE_BITMAGNET_GRAPHQL="",BCE_BTSE_PREVIEW_URL=btse,BCE_BTSE_PREVIEW_TOKEN=r20.TOKEN_A,
                      BCE_BTSE_PREVIEW_TARGET=target,BCE_BTSE_PREVIEW_EPOCH="1",BCE_BTSE_INSPECTION="1")
                    with open("evidence/bce-server.log","wb") as log:
                        proc=subprocess.Popen(["./bin/bce","-listen","127.0.0.1:3086"],env=env,stdout=log,stderr=log)
                        try:
                            for _ in range(100):
                                if proc.poll() is not None:self.fail("BCE exited")
                                try:
                                    with urlopen("http://127.0.0.1:3086/healthz",timeout=1) as r:
                                        if r.status==200:break
                                except OSError:pass
                                time.sleep(.1)
                            else:self.fail("BCE readiness")
                            def cli(op,*args,body=None,ok=True):
                                p=subprocess.run(["./bin/bce-cli","-server","http://127.0.0.1:3086","-operation",op,*args],
                                    env=env,input=None if body is None else json.dumps(body),text=True,capture_output=True,timeout=80)
                                if ok:self.assertEqual(p.returncode,0,p.stderr+p.stdout)
                                else:self.assertNotEqual(p.returncode,0)
                                return json.loads(p.stdout)
                            listing=cli("inspect-manifest","-query",target)
                            candidates=listing["descriptor_candidates"]
                            self.assertEqual([(x["kind"],x["index"]) for x in candidates],[("nfo",1),("sample_media",2)])
                            self.assertEqual(svc.calls,0);self.assertEqual(int(h.status().total_payload_download),0)
                            q=r20.sample_request(m,request_id="r24-native",length=len(NFO),max_piece_bytes=P)
                            denied=cli("inspect-sample","-input","-",body=dict(q,max_piece_bytes=sizes[1]+sizes[2]-1),ok=False)
                            self.assertEqual(svc.calls,0)
                            result=cli("inspect-sample","-input","-",body=q)
                            self.assertEqual(base64.b64decode(result["content_base64"]),NFO)
                            obs=result["descriptor_enrichment"]
                            self.assertEqual(obs["encoding"],"CP437_HEURISTIC")
                            self.assertEqual(obs["coverage"],"FULL_DESCRIPTOR")
                            self.assertEqual(obs["claims"]["title"],"Generated nature study")
                            self.assertEqual(obs["trust"],"SOURCE_CLAIMS_NOT_VERIFIED")
                            self.assertTrue(obs["text"].startswith("╔═╗"))
                            self.assertEqual(cli("inspect-sample","-input","-",body=q),result)
                            self.assertEqual(svc.calls,1)
                            time.sleep(.25)
                            have={i for i in range(remote.num_pieces()) if h.have_piece(i)}
                            # In this layout primary is exactly 128 pieces. NFO + sample share final short piece.
                            self.assertEqual(have,{128});self.assertFalse(h.status().is_seeding)
                            payload=int(h.status().total_payload_download)
                            self.assertEqual(payload,sizes[1]+sizes[2])
                            # The exact R20 service grants only file 1. Incidental sample bytes remain private.
                            self.assertEqual(r20.req(btse,"/samples",body=dict(q,request_id="sample-denied",file_index=2,length=44))[0],403)
                            print("R24_COMPOSE "+json.dumps({"actual_bce":True,"actual_cli":True,"actual_native_peer":True,
                              "manifest_files":3,"manifest_payload_bytes":0,"candidates":2,"nfo_bytes":len(NFO),
                              "piece_bytes":payload,"torrent_bytes":len(raw),"verified_pieces":sorted(have),
                              "explicit_fetches":svc.calls,"implicit_fetches":0,"sample_scope_denied":True,
                              "exact_replay":True,"cp437":True,"source_claims_not_facts":True,"complete":False},sort_keys=True),flush=True)
                        finally:
                            proc.terminate()
                            try:proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:proc.kill();proc.wait()
            finally:
                down.remove_torrent(h);seed.remove_torrent(sh)
if __name__=="__main__":unittest.main()
