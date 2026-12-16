"""Generated-only recovery exercise in an isolated test-owned directory."""
import hashlib
import json
import os
from pathlib import Path
import random
import sys
import zipfile

def expected():
    files={"catalog/readme.txt":b"Generated local-peer protocol fixture.\n"*17,
           "catalog/checksums.bin":bytes(range(256))*37,
           "payload.bin":random.Random(65012).randbytes(2097249)}
    return {"job-%04d/"%i+k:hashlib.sha256(v).hexdigest()
            for i in range(1,9) for k,v in files.items()}

def verify(path):
    hashes=expected()
    with zipfile.ZipFile(path) as z:
        if sorted(z.namelist())!=sorted(hashes):
            raise ValueError("archive inventory")
        for member in z.infolist():
            if member.file_size>2107384 or member.compress_type!=zipfile.ZIP_STORED:
                raise ValueError("unexpected member")
            if hashlib.sha256(z.read(member)).hexdigest()!=hashes[member.filename]:
                raise ValueError("archive drift")
    return hashes

def publish(root,dest,cut):
    tmp=dest/"candidate"
    final=dest/"complete.zip"
    with tmp.open("xb") as f:
        with zipfile.ZipFile(f,"w") as z:
            for index,key in enumerate(expected()):
                task,rel=key.split("/",1)
                z.writestr(key,(root/task/"work/staging/generated"/rel).read_bytes())
                if cut=="partial" and index==4:
                    f.flush()
                    os.fsync(f.fileno())
                    os._exit(71)
        f.flush()
        os.fsync(f.fileno())
    verify(tmp)
    if cut=="prepared":
        os._exit(72)
    os.link(tmp,final)
    fd=os.open(dest,os.O_DIRECTORY)
    try:
        os.fsync(fd)
        if cut=="published":
            os._exit(73)
        tmp.unlink()
        os.fsync(fd)
    finally:
        os.close(fd)

if __name__=="__main__":
    if sys.argv[1]=="verify":
        print(json.dumps(verify(Path(sys.argv[2]))))
    else:
        publish(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[1])
