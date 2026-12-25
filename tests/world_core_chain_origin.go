// Standalone HTTP/2 TLS origin for the NIC-less World browser fixture.
// Build with GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o chain-origin tests/world_core_chain_origin.go
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Timing-Allow-Origin", "*")
		if strings.HasPrefix(r.Host, "udp-") {
			w.Header().Set("Alt-Svc", `h3=":443"; ma=3600`)
		}
		switch r.URL.Path {
		case "/index.html":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><meta charset=utf-8><script>new PerformanceObserver(entries=>{window.fixtureLCP=entries.getEntries().at(-1).startTime}).observe({type:"largest-contentful-paint",buffered:true})</script><link rel="icon" href="data:,"><link rel="stylesheet" href="https://style-%[1]s/screen.css"><main><h1>World fixture ready</h1><img width="320" height="120" src="https://image-%[1]s/hero.svg"></main>`, r.Host)
		case "/warm.html":
			fmt.Fprint(w, "<!doctype html><link rel=icon href=data:,>route control")
		case "/screen.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, "body{margin:28px;color:#123;font:24px sans-serif}main{display:block}")
		case "/hero.svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			fmt.Fprint(w, `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="120"><rect width="320" height="120" fill="#375"/></svg>`)
		default:
			http.NotFound(w, r)
		}
	})
	log.Fatal(http.ListenAndServeTLS(os.Args[1], "/server.pem", "/server.key", nil))
}
