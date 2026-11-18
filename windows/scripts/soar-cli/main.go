package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"soar-mobile/soar"
)

func main() {
	resolvers := flag.String("resolvers", "", "comma separated resolvers")
	zone := flag.String("zone", "", "tunnel zone")
	key := flag.String("key", "", "server Ed25519 public key")
	listen := flag.String("listen", "127.0.0.1:10880", "local SOCKS5 address")
	discovery := flag.Bool("discovery", false, "discover more resolvers")
	country := flag.String("country", "", "discovery country")
	candidates := flag.String("candidates", "", "discovery candidates")
	tcp := flag.String("tcp", "auto", "TCP/53 mode")
	verbose := flag.Bool("verbose", false, "verbose log")
	flag.Parse()

	c, err := soar.NewClient(*resolvers, *zone, *key, *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
	c.SetDiscovery(*discovery, *country)
	if *candidates != "" {
		c.SetDiscoveryCandidates(*candidates)
	}
	c.SetTCPMode(*tcp)
	c.SetVerbose(*verbose)
	if err := c.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
	fmt.Println("Soar client started")
	go func() {
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if c.IsEstablished() {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if c.IsRunning() {
			fmt.Println("Connected! SOCKS5 proxy listening on " + *listen)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	c.Stop()
}
