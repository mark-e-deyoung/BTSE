"""R24 synthetic fixed-budget selection DOE. Not a real-world relevance model."""
import itertools, json, random, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"selective"))
from test_selective import pieces_for

# Hypothetical information utility, fixed before running. Not measured semantic value.
CANDIDATES=[("nfo",10,900),("readme",7,3300),("sfv",5,1600),
            ("subtitle",4,4096),("manifest",8,2200),("cue",6,800)]
def fixture(seed):
    rng=random.Random(seed)
    files=[(name,weight,rng.randint(1,size)) for name,weight,size in CANDIDATES]
    # Randomly intersperse unrelated filler; it is never a candidate.
    files += [(f"primary-{i}",0,rng.randint(1000,400000)) for i in range(5)]
    rng.shuffle(files)
    return files

def evaluate(files,piece_size,budget,warm):
    lengths=[f[2] for f in files];total=sum(lengths)
    candidate=[i for i,f in enumerate(files) if f[1]>0]
    pieces={i:pieces_for([(i,0,lengths[i])],lengths,piece_size=piece_size)[0] for i in candidate}
    def cost(chosen):
        union=set().union(*(pieces[i] for i in chosen)) if chosen else set()
        return sum(min(piece_size,total-i*piece_size) for i in union-warm)
    def score(chosen):return sum(files[i][1] for i in chosen)
    def addable(chosen,i):return cost(chosen+[i])<=budget
    fixed=[]
    for i in sorted(candidate,key=lambda i:(-files[i][1],i)):
        if addable(fixed,i):fixed.append(i)
    marginal=[]
    while True:
        feasible=[i for i in candidate if i not in marginal and addable(marginal,i)]
        if not feasible:break
        before=cost(marginal)
        def priority(i):
            extra=cost(marginal+[i])-before
            return (extra==0,files[i][1]/max(extra,1),files[i][1],-i)
        marginal.append(max(feasible,key=priority))
    opts=[list(s) for n in range(len(candidate)+1) for s in itertools.combinations(candidate,n)]
    oracle=max((s for s in opts if cost(s)<=budget),key=lambda s:(score(s),-cost(s),tuple(-i for i in s)))
    result={}
    for name,selected in [("rank",fixed),("marginal",marginal),("exact",oracle)]:
        assert set(selected)<=set(candidate) and len(selected)==len(set(selected))
        assert cost(selected)<=budget
        result[name]={"score":score(selected),"cost":cost(selected),"count":len(selected)}
    assert result["exact"]["score"]>=max(result["rank"]["score"],result["marginal"]["score"])
    return result

class Planning(unittest.TestCase):
    def test_equal_budget_doe(self):
        rows=[]
        for seed in [2401,2402,2403]:
            for rep in range(12):
                files=fixture(seed*100+rep)
                for piece in [16384,65536,262144]:
                    for multiplier in [1,2,4]:
                        for cache in ["cold","warm"]:
                            # A single already verified same-target/same-scope piece.
                            # Read access still needs explicit per-file admission.
                            warm={0} if cache=="warm" else set()
                            row=evaluate(files,piece,multiplier*piece,warm)
                            rows.append((piece,multiplier,cache,row))
        self.assertEqual(len(rows),648)
        by=[]
        for cache in ["cold","warm"]:
            selected=[r[3] for r in rows if r[2]==cache]
            summary={"cache":cache,"cells":len(selected)}
            for name in ["rank","marginal","exact"]:
                summary[name]={"utility":sum(r[name]["score"] for r in selected),
                    "charged_bytes":sum(r[name]["cost"] for r in selected),
                    "items":sum(r[name]["count"] for r in selected)}
            summary["marginal_wins"]=sum(r["marginal"]["score"]>r["rank"]["score"] for r in selected)
            summary["rank_wins"]=sum(r["rank"]["score"]>r["marginal"]["score"] for r in selected)
            summary["ties"]=sum(r["rank"]["score"]==r["marginal"]["score"] for r in selected)
            summary["marginal_exact_matches"]=sum(r["marginal"]["score"]==r["exact"]["score"] for r in selected)
            by.append(summary)
            print("R24_DOE "+json.dumps(summary,sort_keys=True),flush=True)
        Path("evidence").mkdir(exist_ok=True)
        Path("evidence/planner-cells.json").write_text(json.dumps(rows,sort_keys=True)+"\n")
        # No promotion of a heuristic solely on this constructed distribution.
        print("R24_PLAN "+json.dumps({"cells":len(rows),"distinct_layouts":36,"piece_sizes":[16384,65536,262144],
            "budget_piece_multipliers":[1,2,4],"utility":"hypothetical fixed weights","real_network":False,
            "cache_scope":"same target/authority fixture","authorization":"plan only"},sort_keys=True),flush=True)
if __name__=="__main__":unittest.main()
