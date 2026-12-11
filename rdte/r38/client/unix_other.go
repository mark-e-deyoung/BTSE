//go:build !linux
package client
import (
 "context"
 "io"
)
func ExecuteUnix(context.Context,string,io.Reader,io.Writer)(int,error){
 return 0,ErrRefused
}
