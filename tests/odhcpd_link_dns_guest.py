"""Offline LAN DNS regression with two links, the packaged netifd and odhcp6c."""
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time

import lab


def ra(dev, timeout=3, required_dns=None):
    idx = socket.if_nametoindex(dev)
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\x00")
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        s.settimeout(0.2)
        deadline = time.monotonic() + timeout
        next_rs = 0
        while time.monotonic() < deadline:
            if time.monotonic() > next_rs:
                s.sendto(bytes([133, 0, 0, 0, 0, 0, 0, 0]), ("ff02::2", 0, 0, idx))
                next_rs = time.monotonic() + 0.6
            try:
                data, addr = s.recvfrom(4096)
            except TimeoutError:
                continue
            if data[0] != 134:
                continue
            records = {}
            i = 16
            while i + 2 <= len(data) and data[i+1]:
                size = 8 * data[i+1]
                if data[i] == 25:
                    for off in range(i+8, i+size, 16):
                        records[str(ipaddress.IPv6Address(data[off:off+16]))] = int.from_bytes(data[i+4:i+8], "big")
                i += size
            if required_dns is None or records.get(required_dns, 0) > 0:
                return [addr[0], records]
        return None


def opts(data):
    fields = {}
    off = 0
    while off+4 <= len(data):
        kind, count = struct.unpack_from("!HH", data, off)
        off += 4
        fields[kind] = data[off:off+count]
        off += count
    return fields


def response(dev, relay):
    idx = socket.if_nametoindex(dev)
    transaction = os.urandom(3)
    def option(k,v): return struct.pack("!HH", k, len(v))+v
    data = bytes([11])+transaction+option(1, bytes.fromhex("00030001020000000103"))+option(6, struct.pack("!H", 23))
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode()+b"\0")
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if relay:
            data = bytes([12, 0])+socket.inet_pton(socket.AF_INET6,"fd73:4::1")+socket.inet_pton(socket.AF_INET6,"fe80::45")+option(9,data)
        s.bind(("::", 547 if relay else 546))
        s.settimeout(.6)
        for _ in range(4):
            s.sendto(data, ("ff02::1:2", 547, 0, idx))
            try:
                reply, _ = s.recvfrom(8192)
            except TimeoutError:
                continue
            if relay and reply[0] == 13:
                reply = opts(reply[34:]).get(9,b"")
            if reply[:4] != bytes([7])+transaction:
                continue
            raw = opts(reply[4:]).get(23,b"")
            return [str(ipaddress.IPv6Address(raw[p:p+16])) for p in range(0,len(raw),16)]
        return None


def run():
    lab.topology()
    root = Path("/tmp/openwrt")
    for folder in ("proc","sys","dev"):
        lab.run("mount","-o","bind","/"+folder,str(root/folder))
    (root/"tmp/run/ubus").mkdir(exist_ok=True, parents=True)
    (root/"tmp/hosts").mkdir(exist_ok=True, parents=True)
    (root/"tmp/odhcpd-pio").mkdir(exist_ok=True, parents=True)
    network = ""
    dhcp = "config odhcpd 'odhcpd'\n option piodir '/tmp/odhcpd-pio'\n option loglevel '4'\n"
    for i, (dev, name) in enumerate((("lan0","lan"),("wan0","guest")),1):
        network += (f"config interface '{name}'\n option device '{dev}'\n option proto 'static'\n"
                    f" list ipaddr '10.73.{i}.1/24'\n list ip6addr 'fd73:{i}::1/64'\n"
                    f" list ip6addr '2001:db8:{i}::1/64'\n")
        dhcp += (f"config dhcp '{name}'\n option interface '{name}'\n option ra 'server'\n option dhcpv6 'server'\n"
                 " option ra_default '1'\n option ra_maxinterval '8'\n option ra_mininterval '4'\n list ra_flags 'managed-config'\n")
    (root/"etc/config/network").write_text(network)
    conf = root/"etc/config/dhcp"
    conf.write_text(dhcp)
    callback = root/"tmp/write-lease"
    callback.write_text('#!/bin/sh\nprintf "%s;%s;%s;%s\\n" "$2" "$RDNSS" "$RA_DNS" "$ADDRESSES" >> "/tmp/nd-test-$1"\n')
    callback.chmod(0o755)
    def chroot():
        os.chroot(root)
        os.chdir("/")
    def start(*args):
        child = subprocess.Popen(args, preexec_fn=chroot, stdin=subprocess.DEVNULL)
        stack.callback(lab.kill, child)
        return child
    def inside(*args):
        return subprocess.run(args, preexec_fn=chroot, text=True, capture_output=True)
    def probe(ns, func, *args):
        out = subprocess.run(["ip","netns","exec",ns,sys.executable,__file__,func,*args],capture_output=True,text=True,timeout=8)
        assert out.returncode==0,(func,ns,out.stderr)
        return json.loads(out.stdout)
    def wait(expect, desc, budget=10):
        deadline=time.monotonic()+budget
        while time.monotonic()<deadline:
            val=expect()
            if val: return val
            time.sleep(.25)
        raise AssertionError(desc)
    def records(ns,dev):
        return probe(ns,"ra",dev)
    def match_ra(ns,dev,expected,withdraw=None):
        def match():
            result=records(ns,dev)
            if not result: return None
            src,values=result
            selected=[a for a,t in values.items() if t>0]
            if selected==[expected or src] and (not withdraw or values.get(withdraw)==0):
                return result
        return wait(match,("advertisement",ns,expected,withdraw))
    def verify(label):
        for i,(ns,dev) in enumerate((("client","client0"),("peer","peer0")),1):
            old=f"fd73:{i}::1"
            src,values=match_ra(ns,dev,None)
            assert ipaddress.ip_address(src).is_link_local and 1 <= values[src] <= 24 and set(values)=={src}, (old,values)
            assert probe(ns,"dhcp",dev)==[src]
            print("PASS",label,dev,"RDNSS",values,"DHCPv6 option 23",src,flush=True)
    def ready(name):
        data=inside("/bin/ubus","call",f"network.interface.{name}","status")
        return data.returncode==0 and json.loads(data.stdout).get("up")
    with ExitStack() as stack:
        start("/sbin/ubusd")
        wait(lambda: (root/"tmp/run/ubus/ubus.sock").exists(), "ubusd")
        start("/sbin/netifd")
        for name in ("lan","guest"): wait(lambda: ready(name), "netifd "+name)
        print("PASS native netifd with two logical LANs and actual ubus",flush=True)
        old=start("/usr/sbin/odhcpd","-f")
        legacy=match_ra("client","client0","fd73:1::1")
        print("PASS released r1226 previously advertises",legacy,flush=True)
        lab.kill(old)
        candidate=root/"tmp/odhcpd-candidate"
        candidate.write_bytes(Path("/candidate-odhcpd").read_bytes());candidate.chmod(0o755)
        server=start("/tmp/odhcpd-candidate","-f")
        verify("upgrade")
        lab.kill(server)
        server=start("/tmp/odhcpd-candidate","-f")
        verify("restart")
        # The peer is a second legitimate RA source on the same layer-2 link.
        # It explicitly advertises the very ULA that the previous firmware used.
        other_cfg=root/"tmp/other-router"
        other_cfg.mkdir()
        (other_cfg/"dhcp").write_text("config dhcp 'other'\n option interface 'other'\n option ifname 'client0'\n option ra 'server'\n option ra_default '1'\n list dns 'fd73:1::1'\n")
        def client_chroot():
            fd=os.open("/run/netns/client",os.O_RDONLY)
            os.setns(fd,0);os.close(fd);chroot()
        second_ra=subprocess.Popen(["/usr/sbin/odhcpd","-u","-c","/tmp/other-router","-f"],preexec_fn=client_chroot)
        stack.callback(lab.kill,second_ra)
        other=ra("lan0",timeout=22,required_dns="fd73:1::1")
        assert other,("other router explicit ULA",second_ra.poll())
        chosen,seen=match_ra("client","client0",None)
        assert set(seen)=={chosen} and chosen!=other[0]
        lab.run("ip","-6","addr","add","2001:db8:457::1/64","dev","lan0","nodad")
        chosen,seen=match_ra("client","client0",None)
        assert set(seen)=={chosen},seen
        print("PASS independent second router retained its explicit ULA; new prefix triggered no unsolicited DNS withdrawal",flush=True)
        lab.kill(second_ra)
        previous=match_ra("peer","peer0",None)[0]
        lab.run("ip","-6","addr","add","fe80::7788/64","dev","wan0","nodad")
        lab.run("ip","-6","addr","del",previous+"/64","dev","wan0")
        new,values=match_ra("peer","peer0","fe80::7788",previous)
        assert probe("peer","dhcp","peer0")==[new] and values[previous]==0
        print("PASS rotated address on same LAN: previous automatic DNS lifetime zero, new DHCPv6 option",new,flush=True)
        assert probe("client","relay","client0")==["fd73:1::1"]
        print("PASS relayed Information-request receives routable ULA",flush=True)
        conf.write_text(dhcp.replace("option interface 'guest'","option interface 'guest'\n list dns '2001:db8::53'"))
        server.send_signal(signal.SIGHUP)
        match_ra("peer","peer0","2001:db8::53",new)
        assert probe("peer","dhcp","peer0")==["2001:db8::53"]
        print("PASS manual resolver after reload",flush=True)
        def expired():
            row=records("peer","peer0")
            return row and set(row[1])=={"2001:db8::53"} and row[1]["2001:db8::53"]>0
        wait(expired,"finite withdrawal expired without refresh extension",32)
        print("PASS expired automatic withdrawal dropped; manual DNS retained",flush=True)
        conf.write_text(dhcp.replace("option interface 'guest'","option interface 'guest'\n option dns_service '0'\n option ra_dns '0'"))
        server.send_signal(signal.SIGHUP);time.sleep(1)
        assert probe("peer","dhcp","peer0")==[]
        guest_ra=records("peer","peer0")
        assert guest_ra and not any(guest_ra[1].values()),guest_ra
        print("PASS disabled router DNS omits local resolvers",flush=True)
        conf.write_text(dhcp.replace("option interface 'guest'\n option ra 'server'\n option dhcpv6 'server'",
                                     "option interface 'guest'\n option ra 'disabled'\n option dhcpv6 'disabled'"))
        server.send_signal(signal.SIGHUP);time.sleep(1.5)
        assert records("peer","peer0") is None and probe("peer","dhcp","peer0") is None
        print("PASS IPv6 advertisement and DHCPv6 disabled on guest only",flush=True)
        # Keep the same real client across the old-to-new daemon upgrade. Its
        # lease callback records option 23; the RA source is logged separately.
        lab.kill(server)
        conf.write_text(dhcp)
        old=start("/usr/sbin/odhcpd","-f")
        match_ra("client","client0","fd73:1::1")
        def in_ns():
            fd=os.open("/run/netns/client",os.O_RDONLY)
            os.setns(fd,0);os.close(fd);chroot()
        proc=subprocess.Popen(["/usr/sbin/odhcp6c","-N","force","-s","/tmp/write-lease","-t","2","client0"],preexec_fn=in_ns)
        stack.callback(lab.kill,proc)
        lease=root/"tmp/nd-test-client0"
        def rows():
            return lease.read_text().splitlines() if lease.exists() else []
        def owns(line,addr):
            p=line.split(";")
            return len(p)==4 and addr in p[1].split() and p[3]
        bound=wait(lambda: next((r for r in rows() if r.startswith("bound;") and owns(r,"fd73:1::1")),None),("automatic bound",lease),22)
        lab.kill(old)
        server=start("/tmp/odhcpd-candidate","-f")
        addr=match_ra("client","client0",None)[0]
        capture=subprocess.Popen([sys.executable,__file__,"capture","lan0"],stdout=subprocess.PIPE,text=True)
        stack.callback(lab.kill,capture)
        assert capture.stdout.readline().strip()=="ready"
        before=len(rows())
        proc.send_signal(signal.SIGUSR1)
        try:
            renewed=wait(lambda: next((r for r in rows()[before:] if owns(r,addr)),None),"same-client option 23 change",26)
        finally:
            wire=capture.communicate(timeout=22)[0].strip().splitlines()
            print("LEASE_OBSERVED",rows(),"WIRE",wire,flush=True)
        assert any(line.startswith("5 ") for line in wire) and any(line.startswith("7 ") and addr in line for line in wire),wire
        print("PASS same odhcp6c across old to new: actual RENEW and matching REPLY",wire,"callback",bound.split(";")[:2],renewed.split(";")[:2],flush=True)
        conf.write_text("config dhcp 'lan'\n option interface 'lan'\n option ndp 'relay'\n option master '1'\n"
                        "config dhcp 'guest'\n option interface 'guest'\n option ndp 'relay'\n")
        server.send_signal(signal.SIGHUP)
        for dev in ("lan0","wan0"):
            wait(lambda: Path(f"/proc/sys/net/ipv6/conf/{dev}/proxy_ndp").read_text().strip()=="1","NDP relay "+dev)
        local="fe80::e741"
        lab.run("ip","-6","addr","add",local+"/64","dev","wan0","nodad")
        time.sleep(1)
        for action in ("after-add","after-delete"):
            if action=="after-delete":
                lab.run("ip","-6","addr","del",local+"/64","dev","wan0")
                time.sleep(.25)
            entries=lab.run("ip","-6","neigh","show","proxy","dev","lan0",capture_output=True,text=True).stdout
            assert local not in entries,(action,entries)
        print("PASS NDP relay on both LANs never published the other link's new local address",flush=True)


def capture_renew(dev):
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as sock:
        sock.bind((dev,3))
        sock.settimeout(0.5)
        print("ready",flush=True)
        end=time.monotonic()+13
        transactions=set()
        while time.monotonic()<end:
            try: packet=sock.recv(8192)
            except TimeoutError: continue
            if len(packet)<66 or packet[12:14]!=b"\x86\xdd": continue
            proto,off=packet[20],54
            while proto in (0,43,60) and off+2<len(packet):
                proto,size=packet[off],8*(packet[off+1]+1)
                off+=size
            if proto!=17 or off+12>len(packet):continue
            ports=struct.unpack_from("!HH",packet,off)
            if ports not in ((546,547),(547,546)): continue
            data=packet[off+8:]
            if len(data)<4: continue
            if ports==(546,547):
                transactions.add(data[1:4])
                print(data[0],data[1:4].hex(),flush=True)
            if data[0]==7 and ports==(547,546) and data[1:4] in transactions:
                addresses=opts(data[4:]).get(23,b"")
                print("7",data[1:4].hex(),[str(ipaddress.IPv6Address(addresses[n:n+16])) for n in range(0,len(addresses),16)],flush=True)


if __name__=="__main__":
    mode=sys.argv[1]
    if mode=="run": run()
    elif mode=="capture": capture_renew(sys.argv[2])
    elif mode=="ra": print(json.dumps(ra(sys.argv[2])))
    else: print(json.dumps(response(sys.argv[2], mode=="relay")))
