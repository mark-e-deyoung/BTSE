// R40 cost preview exports exactly the verified-piece planner's *geometry*.
// No peer, source, grant, HLIB credential, or provider observation is accessed.
package task
func AdvisoryPieceClosure(p PiecePlan)([]int,[]int64,error){
 cells,_,_,_,err:=planPieces(p)
 if err!=nil{return nil,nil,err}
 ids:=make([]int,0,len(cells));sizes:=make([]int64,0,len(cells))
 for _,c:=range cells{ids=append(ids,c.index);sizes=append(sizes,c.size)}
 return ids,sizes,nil
}
