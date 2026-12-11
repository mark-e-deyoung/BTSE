//go:build !linux

// No alternate privileged, network-facing or unlocked service is invented.
package runtime
import (
 "errors"
 task "../../r26/task"
)
var ErrAuthority=errors.New("R41 external identity required")
var ErrPrivate=errors.New("R41 private owned runtime required")
var ErrOccupied=errors.New("R41 runtime unavailable")
var ErrUnsupported=errors.New("R41 Linux local filesystem/runtime qualification required")
type Service struct {}
func Start(string,task.RequestAuthenticator,task.Admission)(*Service,error){return nil,ErrUnsupported}
func(s *Service) SocketPath()string{return ""}
func(s *Service) Close()error{return nil}
