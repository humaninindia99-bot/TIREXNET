package main

import (
"flag"
"fmt"
"log"
"os"
"os/signal"
"syscall"
"time"

soar "soar-mobile/soar"
)

func main() {
resolvers := flag.String("resolvers", "", "comma-separated DNS resolvers")
zone := flag.String("zone", "", "Soar tunnel zone")
// accept both -key and -public-key
key := flag.String("key", "", "Soar Ed25519 public key")
publicKey := flag.String("public-key", "", "Soar Ed25519 public key (alias)")
host := flag.String("host", "127.0.0.1", "SOCKS5 listen host")
port := flag.Int("port", 10809, "SOCKS5 listen port")
listen := flag.String("listen", "", "SOCKS5 listen addr host:port (overrides host/port)")
discovery := flag.Bool("discovery", false, "enable resolver discovery")
country := flag.String("country", "", "resolver discovery country")
candidates := flag.String("candidates", "", "additional discovery resolvers")
tcpMode := flag.String("tcp", "auto", "TCP mode: auto/on/only/off")
tcpMode2 := flag.String("tcp-mode", "", "alias of -tcp")
upstream := flag.String("upstream-socks", "", "optional upstream SOCKS5 host:port (Soar+SSH hop)")
upstreamUser := flag.String("upstream-user", "", "upstream SOCKS5 username")
upstreamPass := flag.String("upstream-pass", "", "upstream SOCKS5 password")
verbose := flag.Bool("verbose", false, "verbose logging")
flag.Parse()

pk := *key
if pk == "" {
pk = *publicKey
}
if *zone == "" || pk == "" {
log.Fatal("zone and key/public-key are required")
}
tcp := *tcpMode
if *tcpMode2 != "" {
tcp = *tcpMode2
}
addr := *listen
if addr == "" {
if *port < 1 || *port > 65535 {
log.Fatal("invalid listen port")
}
addr = fmt.Sprintf("%s:%d", *host, *port)
}
if *resolvers == "" && !*discovery {
log.Fatal("at least one resolver or --discovery is required")
}

client, err := soar.NewClient(*resolvers, *zone, pk, addr)
if err != nil {
log.Fatalf("Soar configuration failed: %v", err)
}
client.SetDiscovery(*discovery, *country)
client.SetDiscoveryCandidates(*candidates)
client.SetTCPMode(tcp)
client.SetVerbose(*verbose)
if *upstream != "" {
client.SetUpstreamSocks5(*upstream, *upstreamUser, *upstreamPass)
}
if err := client.Start(); err != nil {
log.Fatalf("Soar startup failed: %v", err)
}
defer client.Stop()
fmt.Printf("Connected! SOCKS5 proxy listening on %s\n", addr)

signals := make(chan os.Signal, 1)
signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
ticker := time.NewTicker(time.Second)
defer ticker.Stop()
for {
select {
case <-signals:
return
case <-ticker.C:
if !client.IsRunning() {
log.Fatal("Soar SOCKS5 listener stopped")
}
}
}
}
