//go:build btse_generated_fixture

// Disposable test-only signer, intentionally no stored private key.
// This is NOT a credential issuer or an HLIB substitute.
package main

import (
 "crypto/ed25519"
 "crypto/rand"
 "encoding/hex"
 "fmt"
 "os"
 "path/filepath"
 "syscall"
)
func writeOnce(path string, value []byte) error {
 if !filepath.IsAbs(path) {return fmt.Errorf("not absolute")}
 fd,err:=syscall.Open(path,syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW,0600)
 if err!=nil{return err}
 f:=os.NewFile(uintptr(fd),"fixture-output")
 if _,err=f.Write(value);err!=nil{_ =f.Close();return err}
 if err=f.Sync();err!=nil{_ =f.Close();return err}
 return f.Close()
}
func main(){
 if os.Getenv("BTSE_R68_SYNTHETIC_RECOVERY")!="1"||len(os.Args)!=4 {
  fmt.Fprintln(os.Stderr,"R68_FIXTURE_SIGNER_REFUSED");os.Exit(2)
 }
 st,err:=os.Lstat(os.Args[1])
 if err!=nil||!st.Mode().IsRegular()||st.Mode()&os.ModeSymlink!=0||st.Size()<1||st.Size()>4096 {
  fmt.Fprintln(os.Stderr,"R68_FIXTURE_INPUT_REFUSED");os.Exit(2)
 }
 raw,err:=os.ReadFile(os.Args[1])
 if err!=nil{os.Exit(2)}
 pub,priv,err:=ed25519.GenerateKey(rand.Reader)
 if err!=nil{os.Exit(2)}
 sig:=ed25519.Sign(priv,raw)
 if writeOnce(os.Args[2],[]byte(hex.EncodeToString(pub)))!=nil||
    writeOnce(os.Args[3],[]byte(hex.EncodeToString(sig)))!=nil {
  fmt.Fprintln(os.Stderr,"R68_FIXTURE_SIGNER_OUTPUT_REFUSED");os.Exit(2)
 }
 fmt.Println("R68_GENERATED_SIGN_ONLY_NOT_HLIB")
}