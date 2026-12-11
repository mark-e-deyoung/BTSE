"""R48 native libtorrent v1 metainfo differential. Generated, loopback-only.

Uses the same exact R24 generated fixture and native libtorrent module that
qualify BCE descriptor acquisition; no public tracker or external network.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"r24"))
import test_descriptor_composition as r24

lt = r24.lt
P = r24.P
def oracle_call(info_raw,plan,expect_ok=True):
    request={"InfoBase64":base64.b64encode(info_raw).decode("ascii"),"Plan":plan}
    proc=subprocess.run(["/tmp/btse-r48-v1-check"],input=json.dumps(request),text=True,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    if expect_ok:
        assert proc.returncode==0,(proc.returncode,proc.stderr)
        return json.loads(proc.stdout)
    assert proc.returncode!=0 and not proc.stdout,(proc.returncode,proc.stdout)
    return proc.stderr.strip()

def main():
    names,parts=r24.prior.fixture("separated")
    names=[names[1],names[0],names[2]]
    parts=[parts[1],r24.NFO,parts[2]]
    sizes=list(map(len,parts))
    whole=b"".join(parts)
    piece_hashes=[hashlib.sha1(whole[i:i+P]).digest() for i in range(0,len(whole),P)]
    info={b"name":b"generated",b"piece length":P,b"pieces":b"".join(piece_hashes),
      b"files":[{b"length":len(data),b"path":[x.encode() for x in name.split("/")]}
             for name,data in zip(names,parts)]}
    encoded=lt.bencode(info)
    ti=lt.torrent_info(lt.bencode({b"info":info}))
    native=bytes(ti.metadata())
    assert native==encoded,"native libtorrent metadata not byte-identical to encoded info"
    assert ti.num_files()==len(sizes)
    assert [int(ti.files().file_size(i)) for i in range(ti.num_files())]==sizes
    assert ti.num_pieces()==len(piece_hashes)
    target=hashlib.sha1(native).hexdigest()
    digest="sha256:"+hashlib.sha256(native).hexdigest()
    scope={"Subject":"generated-owner","Target":target,"Manifest":digest,
           "Access":"descriptor","Grant":"generated-test-not-real-HLIB","Epoch":2}
    plan={"Scope":scope,"FileIndex":1,"FileSizes":sizes,"PieceLength":P,
      "PieceSHA1":[x.hex() for x in piece_hashes],
      "Offset":0,"Length":len(r24.NFO)}
    receipt=oracle_call(native,plan)
    assert receipt["info_hash"]==target and receipt["manifest_sha256"]==digest
    assert receipt["file_count"]==3 and receipt["piece_count"]==len(piece_hashes)
    # Mutate only resolver proposal, keep the same native verified info raw.
    attacks={
      "other-file-size":lambda q:q["FileSizes"].__setitem__(0,q["FileSizes"][0]+1),
      "wrong-piece-length":lambda q:q.__setitem__("PieceLength",P*2),
      "wrong-piece-sha1":lambda q:q["PieceSHA1"].__setitem__(0,"0"*40),
      "wrong-target":lambda q:q["Scope"].__setitem__("Target","0"*40),
      "wrong-manifest":lambda q:q["Scope"].__setitem__("Manifest","sha256:"+"f"*64),
      "fake-extra-file":lambda q:q["FileSizes"].append(1),
      "removed-piece":lambda q:q["PieceSHA1"].pop(),
    }
    for name,change in attacks.items():
        bad=copy.deepcopy(plan);change(bad)
        oracle_call(native,bad,expect_ok=False)
    oracle_call(native+b"e",plan,expect_ok=False)
    # Independent existing R24 native loopback metadata + one selected piece.
    r24.NativeComposition("test_actual_bce_descriptor").test_actual_bce_descriptor()
    print("R48_NATIVE_ORACLE "+json.dumps({
      "actual_libtorrent_info":True,"exact_bytes":len(native),
      "files":len(sizes),"pieces":len(piece_hashes),
      "infohash_matches":True,"manifest_sha256_matches":True,
      "independent_go_canonical_parser":True,
      "geometry_spoof_cases":len(attacks),"trailing_info_refused":True,
      "native_peer_test":True,"external_peers":False,
      "auto_acquisition":False,"HLIB_grant_proven":False
    },sort_keys=True),flush=True)

if __name__=="__main__":main()
