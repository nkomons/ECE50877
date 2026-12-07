package main
import ("crypto/tls";"os")
func main(){ c,err:=tls.Dial("tcp","127.0.0.1:4443",&tls.Config{InsecureSkipVerify:true}); if err!=nil{os.Exit(0)}; c.Close() }
