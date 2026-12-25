let fs = require("fs");
let cfg = json(fs.readfile(getenv("BOOT")));
let net = json(fs.readfile(getenv("ADDRESSES")));
if (type(cfg) != "object" || type(net) != "array" || length(net) != 1)
    die("World interface settings unavailable");
let listeners = ["[::]:17894"];
for (let address in net[0].addr_info || []) {
    if (address.tentative || address.dadfailed || address.scope == "host") continue;
    let ip = address.local;
    if (type(ip) != "string") continue;
    if (address.family == "inet") push(listeners, ip + ":17894");
}
cfg.control_socket = "/tmp/elysium-world-control/world.sock";
cfg.listen = "127.0.0.1:17890";
cfg.transparent_listen = ["127.0.0.1:17893", "[::1]:17893"];
cfg.transparent_udp = true;
cfg.dns_listen = listeners;
cfg.dns_ipv6_interface = net[0].ifname;
cfg.reserve_r1224_fakeip_range = true;
cfg.fake_ip_state = getenv("PERSISTENT") + "/fake-ip.state";
printf("%J\n", cfg);
