package trace

import ("fmt";"testing")
func fixture(outcome string)[]Event{
 result:=make([]Event,8)
 kinds:=[]string{"OBSERVATION","PLAN","IDENTITY","ADMISSION","FENCE","EFFECT","RECEIPT","PRESENTATION"}
 planes:=[]string{"BCE","BTSE","HLIB","BTSE","RESOURCE","RESOURCE","BTSE","BCE"}
 for i:=0;i<8;i++{
  e:=Event{ID:fmt.Sprintf("event-%d",i),Kind:kinds[i],Plane:planes[i],
   TraceID:"generated-trace-r25",Target:"fixture-infohash",Manifest:"sha256:fixture",
   Access:"descriptor-only",Epoch:7}
  if i>0 {e.Parent=result[i-1].ID}
  if i>=1 {e.Budget=8192}
  if i>=2 {e.Subject="fixture-subject"}
  if i>=3 {e.Grant="fixture-grant"}
  if i>=5 {
   e.Charge=8133;e.Outcome=outcome
   if outcome=="COMMITTED"{e.Evidence="sha256:verified-piece"}
  }
  if i==7 {e.Statement="SOURCE_CLAIM"}
  result[i]=e
 }
 return result
}
func duplicate(a []Event)[]Event{b:=append([]Event(nil),a...);return b}
func TestR25ValidCausalClosure(t *testing.T) {
 committed:=fixture("COMMITTED")
 result,err:=Validate(committed)
 if err!=nil || !result.EffectKnown || result.Stages!=8 || result.ChargedBytes!=8133{
  t.Fatalf("valid committed rejected: %+v %v",result,err)
 }
 committed[7].Statement="MEASURED"
 if _,err:=Validate(committed);err!=nil{t.Fatal(err)}
 unknown:=fixture("UNKNOWN")
 if out,err:=Validate(unknown);err!=nil || out.EffectKnown{t.Fatalf("unknown result %+v %v",out,err)}
 unknown[7].Statement="MEASURED"
 if _,err:=Validate(unknown);err==nil{t.Fatal("unresolved effect presented as measured")}
 t.Log("R25_CAUSAL valid_committed=true valid_unknown=true unknown_not_promoted=true")
}
func TestR25AdversarialCrossPlaneMutation(t *testing.T){
 base:=fixture("COMMITTED")
 mutations:=[]struct{name string;f func([]Event)}{
  {"stage-skip",func(a []Event){a[4].Kind="EFFECT"}},
  {"plane-impersonation",func(a []Event){a[2].Plane="BCE"}},
  {"parent-gap",func(a []Event){a[6].Parent=a[3].ID}},
  {"duplicate-id",func(a []Event){a[6].ID=a[5].ID}},
  {"trace-drift",func(a []Event){a[6].TraceID="other"}},
  {"target-drift",func(a []Event){a[4].Target="other"}},
  {"manifest-drift",func(a []Event){a[5].Manifest="other"}},
  {"epoch-drift",func(a []Event){a[4].Epoch=8}},
  {"scope-drift",func(a []Event){a[5].Access="media"}},
  {"budget-inflation",func(a []Event){a[5].Budget=99999}},
  {"early-grant",func(a []Event){a[1].Grant="forged"}},
  {"grant-drift",func(a []Event){a[5].Grant="other"}},
  {"identity-drift",func(a []Event){a[4].Subject="other"}},
  {"overbudget",func(a []Event){a[5].Charge=8193}},
  {"missing-effect-witness",func(a []Event){a[5].Evidence=""}},
  {"receipt-inflation",func(a []Event){a[6].Charge=8000}},
  {"inert-claim-promoted",func(a []Event){a[7].Statement="VERIFIED_ALL"}},
  {"premature-measurement",func(a []Event){a[3].Statement="MEASURED"}},
  {"spurious-root-parent",func(a []Event){a[0].Parent="other"}},
 }
 for _,m:=range mutations{
  test:=duplicate(base)
  m.f(test)
  if _,err:=Validate(test);err==nil{t.Errorf("%s unexpectedly accepted",m.name)}
 }
 t.Logf("R25_CAUSAL_NEGATIVES attempted=%d generated_only=true signatures_verified=false resource_fence_executed=false",len(mutations))
}
func TestR25UnknownCannotReplayIntoSuccess(t *testing.T){
 base:=fixture("UNKNOWN")
 bad:=duplicate(base);bad[6].Outcome="COMMITTED"
 if _,err:=Validate(bad);err==nil{t.Fatal("receipt fabricated success")}
 bad=duplicate(base);bad[7].Outcome="COMMITTED"
 if _,err:=Validate(bad);err==nil{t.Fatal("presentation fabricated success")}
 bad=duplicate(base);bad[7].Evidence="sha256:invented"
 if _,err:=Validate(bad);err==nil{t.Fatal("presentation fabricated witness")}
}
func TestR25TruncationAndExtraEvents(t *testing.T){
 base:=fixture("COMMITTED")
 for n:=0;n<len(base);n++ {if _,err:=Validate(base[:n]);err==nil{t.Fatalf("truncated at %d",n)}}
 excess:=append(duplicate(base),base[7])
 if _,err:=Validate(excess);err==nil{t.Fatal("extra unlinked event")}
}
