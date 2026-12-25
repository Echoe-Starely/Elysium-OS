// Run this fixture in an isolated Linux environment with only loopback.
// It needs the World renderer and either the released or protected Mihomo core.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	loopback   = "127.0.0.1"
	entryIP    = "127.0.0.2"
	landingIP  = "127.0.0.3"
	udpIP      = "127.0.0.4"
	explicitIP = "127.0.0.8"
	lowerIP    = "127.0.0.9"
)

type observation struct {
	nonce string
	from  string
}

func ipAddress(ip string, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(ip), port)
}

func ipv4Wire(addr netip.AddrPort) []byte {
	ip := addr.Addr().As4()
	return binary.BigEndian.AppendUint16(append([]byte{1}, ip[:]...), addr.Port())
}

func wireAddress(wire []byte) (netip.AddrPort, error) {
	if len(wire) < 7 || wire[0] != 1 {
		return netip.AddrPort{}, errors.New("fixture requires an IPv4 SOCKS address")
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(wire[1:5])), binary.BigEndian.Uint16(wire[5:7])), nil
}

func udpWire(addr netip.AddrPort, payload []byte) []byte {
	return append(append([]byte{0, 0, 0}, ipv4Wire(addr)...), payload...)
}

func udpFrame(wire []byte) (netip.AddrPort, []byte, error) {
	if len(wire) < 10 || wire[0] != 0 || wire[1] != 0 || wire[2] != 0 {
		return netip.AddrPort{}, nil, errors.New("invalid SOCKS UDP frame")
	}
	addr, err := wireAddress(wire[3:])
	return addr, wire[10:], err
}

func socksClient(address netip.AddrPort, command byte, target netip.AddrPort) (net.Conn, netip.AddrPort, error) {
	conn, err := net.DialTimeout("tcp4", address.String(), 2*time.Second)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write([]byte{5, 1, 0}); err == nil {
		var greeting [2]byte
		_, err = io.ReadFull(conn, greeting[:])
		if err == nil && greeting != [2]byte{5, 0} {
			err = fmt.Errorf("unexpected SOCKS greeting %v", greeting)
		}
	}
	if err == nil {
		_, err = conn.Write(append([]byte{5, command, 0}, ipv4Wire(target)...))
	}
	if err == nil {
		var reply [10]byte
		_, err = io.ReadFull(conn, reply[:])
		if err == nil && (reply[0] != 5 || reply[1] != 0) {
			err = fmt.Errorf("SOCKS command %d failed with reply %v", command, reply)
		}
		if err == nil {
			var bound netip.AddrPort
			bound, err = wireAddress(reply[3:])
			if err == nil {
				return conn, bound, nil
			}
		}
	}
	conn.Close()
	return nil, netip.AddrPort{}, err
}

func sockRequest(conn *net.TCPConn) (byte, netip.AddrPort, error) {
	var greeting [2]byte
	_, err := io.ReadFull(conn, greeting[:])
	if err != nil || greeting[0] != 5 {
		return 0, netip.AddrPort{}, errors.New("missing SOCKS5 greeting")
	}
	if _, err = io.CopyN(io.Discard, conn, int64(greeting[1])); err != nil {
		return 0, netip.AddrPort{}, err
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return 0, netip.AddrPort{}, err
	}
	var request [10]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	addr, err := wireAddress(request[3:])
	return request[1], addr, err
}

func relayTCP(inbound *net.TCPConn, target netip.AddrPort, source string) {
	dialer := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	upstream, err := dialer.Dial("tcp4", target.String())
	if err != nil {
		return
	}
	defer upstream.Close()
	if _, err := inbound.Write(append([]byte{5, 0, 0}, ipv4Wire(ipAddress("0.0.0.0", 0))...)); err != nil {
		return
	}
	closed := make(chan struct{})
	go func() {
		io.Copy(upstream, inbound)
		upstream.(*net.TCPConn).CloseWrite()
		close(closed)
	}()
	io.Copy(inbound, upstream)
	inbound.Close()
	<-closed
}

func relayUDP(inbound *net.TCPConn, source string, allowed map[netip.AddrPort]bool) {
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(ipAddress(loopback, 0)))
	if err != nil {
		return
	}
	defer listener.Close()
	address := listener.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, err := inbound.Write(append([]byte{5, 0, 0}, ipv4Wire(address)...)); err != nil {
		return
	}
	go func() {
		io.Copy(io.Discard, inbound)
		listener.Close()
	}()
	buffer := make([]byte, 1024)
	for {
		n, sender, err := listener.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		address, payload, err := udpFrame(buffer[:n])
		if err != nil || !sender.Addr().IsLoopback() || !allowed[address] {
			continue
		}
		response, err := queryUDP(address, source, payload, time.Second)
		if err == nil {
			listener.WriteToUDPAddrPort(udpWire(address, response), sender)
		}
	}
}

func serveSOCKS(listener *net.TCPListener, source string, tcp, udp map[netip.AddrPort]bool, peers chan<- string) {
	for {
		inbound, err := listener.AcceptTCP()
		if err != nil {
			return
		}
		go func() {
			defer inbound.Close()
			inbound.SetDeadline(time.Now().Add(5 * time.Second))
			if peers != nil {
				peers <- inbound.RemoteAddr().(*net.TCPAddr).IP.String()
			}
			command, address, err := sockRequest(inbound)
			if err != nil {
				return
			}
			switch {
			case command == 1 && tcp[address]:
				relayTCP(inbound, address, source)
			case command == 3 && len(udp) > 0:
				relayUDP(inbound, source, udp)
			}
		}()
	}
}

func queryUDP(destination netip.AddrPort, source string, payload []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(ipAddress(source, 0)), net.UDPAddrFromAddrPort(destination))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	return buf[:n], err
}

func echoUDP(listener *net.UDPConn, received chan<- observation) {
	buffer := make([]byte, 1024)
	for {
		n, remote, err := listener.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		nonce := string(buffer[:n])
		peer := remote.Addr().String()
		received <- observation{nonce, peer}
		listener.WriteToUDPAddrPort([]byte(nonce+"|"+peer), remote)
	}
}

func assertUDP(listener, destination netip.AddrPort, received <-chan observation, nonce, peer string) error {
	conn, relay, err := socksClient(listener, 3, ipAddress("0.0.0.0", 0))
	if err != nil {
		return err
	}
	defer conn.Close()
	if relay.Addr().IsUnspecified() {
		relay = netip.AddrPortFrom(listener.Addr(), relay.Port())
	}
	if !relay.Addr().IsLoopback() {
		return fmt.Errorf("fixture refused non-loopback UDP relay %s", relay)
	}
	answer, err := queryUDP(relay, loopback, udpWire(destination, []byte(nonce)), 900*time.Millisecond)
	if peer == "" {
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			return fmt.Errorf("%s: expected UDP rejection, got %q (%v)", nonce, answer, err)
		}
		select {
		case packet := <-received:
			return fmt.Errorf("%s: rejected probe reached the origin: %+v", nonce, packet)
		default:
			return nil
		}
	}
	if err != nil {
		return err
	}
	address, payload, err := udpFrame(answer)
	if err != nil || address != destination || string(payload) != nonce+"|"+peer {
		return fmt.Errorf("%s: unexpected UDP reply from %s: %q (%v)", nonce, address, payload, err)
	}
	if packet := <-received; packet != (observation{nonce, peer}) {
		return fmt.Errorf("%s: unexpected packet at the UDP origin: %+v", nonce, packet)
	}
	return nil
}

func assertTCP(listener, destination netip.AddrPort, peer string) error {
	conn, _, err := socksClient(listener, 1, destination)
	if err != nil {
		return err
	}
	defer conn.Close()
	request, err := http.NewRequest("GET", "http://"+destination.String(), nil)
	if err != nil {
		return err
	}
	request.Close = true
	if err = request.Write(conn); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || string(body) != peer {
		return fmt.Errorf("expected TCP origin peer %s, got %q (%v)", peer, body, err)
	}
	return nil
}

func listenTCP() (*net.TCPListener, error) {
	return net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(ipAddress(loopback, 0)))
}

func tcpAddress(listener *net.TCPListener) netip.AddrPort {
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

func control(client *http.Client, method, route, body string) error {
	request, err := http.NewRequest(method, "http://localhost"+route, strings.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("controller returned HTTP %d for %s", response.StatusCode, route)
	}
	return nil
}

func socksReady(logPath string, addresses ...netip.AddrPort) bool {
	messages, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(messages), "SOCKS[world-transparent] proxy listening") ||
		!strings.Contains(string(messages), "SOCKS[ordinary-socks] proxy listening") {
		return false
	}
	for _, address := range addresses {
		conn, err := net.DialTimeout("tcp4", address.String(), 100*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
	}
	return true
}

func verify(renderer, core string, protected bool) error {
	tcpOrigin, err := listenTCP()
	if err != nil {
		return err
	}
	defer tcpOrigin.Close()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprint(w, host)
	}), ReadHeaderTimeout: 2 * time.Second}
	defer server.Close()
	go server.Serve(tcpOrigin)

	udpOrigins := []netip.AddrPort{ipAddress(loopback, 443), ipAddress(lowerIP, 443), ipAddress(explicitIP, 443), ipAddress(loopback, 0)}
	received := make(chan observation, 16)
	allowedUDP := make(map[netip.AddrPort]bool)
	for i, address := range udpOrigins {
		listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
		if err != nil {
			return fmt.Errorf("bind local UDP origin %s: %w", address, err)
		}
		defer listener.Close()
		actual := listener.LocalAddr().(*net.UDPAddr).AddrPort()
		udpOrigins[i] = actual
		allowedUDP[actual] = true
		go echoUDP(listener, received)
	}

	var listeners []*net.TCPListener
	for range 5 {
		listener, err := listenTCP()
		if err != nil {
			return err
		}
		defer listener.Close()
		listeners = append(listeners, listener)
	}
	entry, landing, udp, marked, ordinary := listeners[0], listeners[1], listeners[2], listeners[3], listeners[4]
	origin := tcpAddress(tcpOrigin)
	landingPeers := make(chan string, 4)
	go serveSOCKS(entry, entryIP, map[netip.AddrPort]bool{origin: true, tcpAddress(landing): true}, nil, nil)
	go serveSOCKS(landing, landingIP, map[netip.AddrPort]bool{origin: true}, nil, landingPeers)
	go serveSOCKS(udp, udpIP, nil, allowedUDP, nil)
	markedAddr, ordinaryAddr := tcpAddress(marked), tcpAddress(ordinary)
	marked.Close()
	ordinary.Close()

	profile := map[string]any{
		"proxies": []map[string]any{
			{"name": "Airport", "type": "socks5", "server": loopback, "port": tcpAddress(entry).Port(), "udp": false},
			{"name": "Exit", "type": "socks5", "server": loopback, "port": tcpAddress(landing).Port(), "udp": false, "dialer-proxy": "Proxies"},
			{"name": "UdpRelay", "type": "socks5", "server": loopback, "port": tcpAddress(udp).Port(), "udp": true},
		},
		"proxy-groups": []map[string]any{
			{"name": "Proxies", "type": "select", "proxies": []string{"Airport"}},
			{"name": "Landing", "type": "select", "proxies": []string{"Exit"}},
			{"name": "Datagrams", "type": "select", "proxies": []string{"UdpRelay"}},
			{"name": "All", "type": "select", "proxies": []string{"Proxies", "Landing", "Datagrams", "DIRECT"}},
		},
		"rules": []string{
			"IP-CIDR," + explicitIP + "/32,DIRECT,no-resolve",
			"IP-CIDR,127.0.0.0/8,All,no-resolve",
			"IP-CIDR," + lowerIP + "/32,DIRECT,no-resolve",
		},
	}
	root, err := os.MkdirTemp("", "world-udp-egress-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	source := filepath.Join(root, "source.json")
	config := filepath.Join(root, "mihomo.json")
	controller := filepath.Join(root, "core.sock")
	profileBytes, err := json.Marshal(profile)
	if err != nil {
		return err
	}
	if err := os.WriteFile(source, profileBytes, 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, renderer, "render", source, config, "rule").CombinedOutput(); err != nil {
		return fmt.Errorf("render: %w: %s", err, output)
	}
	configBytes, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	var rendered map[string]any
	if err := json.Unmarshal(configBytes, &rendered); err != nil {
		return err
	}
	rendered["mixed-port"] = 0
	rendered["external-controller-unix"] = controller
	rendered["listeners"] = []map[string]any{
		{"name": "world-transparent", "type": "socks", "listen": loopback, "port": markedAddr.Port(), "udp": true},
		{"name": "ordinary-socks", "type": "socks", "listen": loopback, "port": ordinaryAddr.Port(), "udp": true},
	}
	rendered["dns"] = map[string]bool{"enable": false}
	rendered["sniffer"] = map[string]bool{"enable": false}
	rendered["log-level"] = "info"
	configBytes, err = json.Marshal(rendered)
	if err != nil {
		return err
	}
	if err := os.WriteFile(config, configBytes, 0600); err != nil {
		return err
	}
	log, err := os.Create(filepath.Join(root, "core.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	process := exec.CommandContext(ctx, core, "-d", root, "-f", config)
	process.Stdout = log
	process.Stderr = log
	if err := process.Start(); err != nil {
		return err
	}
	defer func() { process.Process.Kill(); process.Wait() }()
	defer func() {
		contents, _ := os.ReadFile(log.Name())
		fmt.Print(string(contents))
	}()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", controller)
	}}}
	defer client.CloseIdleConnections()
	ready := false
	for range 60 {
		if control(client, "GET", "/version", "") == nil && control(client, "GET", "/proxies/All", "") == nil &&
			socksReady(log.Name(), markedAddr, ordinaryAddr) {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		return errors.New("Mihomo controller, All selector, or fixture listeners did not become ready")
	}
	selectGroup := func(choice string) error {
		return control(client, "PUT", "/proxies/All", fmt.Sprintf(`{"name":%q}`, choice))
	}
	for _, path := range []struct{ choice, source string }{{"DIRECT", loopback}, {"Proxies", entryIP}, {"Landing", landingIP}} {
		if err := selectGroup(path.choice); err != nil {
			return err
		}
		if err := assertTCP(markedAddr, origin, path.source); err != nil {
			return fmt.Errorf("TCP route %s: %w", path.choice, err)
		}
	}
	select {
	case peer := <-landingPeers:
		if peer != entryIP || len(landingPeers) != 0 {
			return fmt.Errorf("unexpected TCP landing peer %s (additional connections: %d)", peer, len(landingPeers))
		}
	default:
		return errors.New("TCP landing did not record an inbound connection")
	}
	protectedPeer := loopback
	if protected {
		protectedPeer = ""
	}
	for _, route := range []struct {
		name     string
		listener netip.AddrPort
		target   int
		peer     string
	}{
		{"implicit-direct", markedAddr, 0, protectedPeer},
		{"lower-direct-rule", markedAddr, 1, protectedPeer},
		{"earlier-explicit-direct", markedAddr, 2, loopback},
		{"other-udp-port", markedAddr, 3, loopback},
		{"ordinary-ingress", ordinaryAddr, 0, loopback},
	} {
		if err := assertUDP(route.listener, udpOrigins[route.target], received, route.name, route.peer); err != nil {
			return fmt.Errorf("UDP route %s: %w", route.name, err)
		}
		fmt.Printf("PASS %s: origin peer %q\n", route.name, route.peer)
	}
	for _, path := range []struct{ choice, peer string }{{"Datagrams", udpIP}, {"DIRECT", loopback}} {
		if err := selectGroup(path.choice); err != nil {
			return err
		}
		if err := assertUDP(markedAddr, udpOrigins[0], received, path.choice, path.peer); err != nil {
			return fmt.Errorf("UDP route %s: %w", path.choice, err)
		}
		fmt.Printf("PASS %s: origin peer %s\n", path.choice, path.peer)
	}
	if protected {
		contents, err := os.ReadFile(log.Name())
		if err != nil {
			return err
		}
		for _, destination := range udpOrigins[:2] {
			found := false
			for _, line := range strings.Split(string(contents), "\n") {
				found = found || strings.Contains(line, "[UDP]") && strings.Contains(line, destination.String()) && strings.Contains(line, "using REJECT")
			}
			if !found {
				return fmt.Errorf("Mihomo did not log explicit UDP rejection for %s", destination)
			}
		}
	}
	return nil
}

func main() {
	if len(os.Args) != 4 || (os.Args[3] != "protected" && os.Args[3] != "legacy") {
		fmt.Fprintln(os.Stderr, "usage: world_udp_egress_fixture RENDERER CORE protected|legacy")
		os.Exit(2)
	}
	if err := verify(os.Args[1], os.Args[2], os.Args[3] == "protected"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("PASS %s real-core UDP egress and TCP chain\n", os.Args[3])
}
