"""Which NVD searches each topic needs, and how a CVE (especially a Linux kernel one) is tagged with topics."""
import re

# key -> label, NVD keywordSearch phrases. The Linux kernel search also feeds ceph / virt / network through
# the kernel subsystem of each record (fs/ceph, KVM, net/...), so it always runs.
TOPICS = {
    "ceph": {"label": "Ceph (RBD·RGW·CephFS·커널 클라이언트)", "queries": ["ceph"]},
    "kernel": {"label": "리눅스 커널", "queries": ["Linux kernel"]},
    "virt": {"label": "가상화 (KVM·QEMU·libvirt·Xen·virtio)", "queries": ["QEMU", "libvirt", "Xen"]},
    "network": {"label": "네트워크 (커널 네트워크 스택·netfilter·OVS·FRR)", "queries": ["Open vSwitch", "FRRouting"]},
}
ORDER = list(TOPICS)
KERNEL_QUERY = "Linux kernel"

KERNEL_LEAD = re.compile(r"^\s*In the Linux kernel, the following vulnerability has been resolved:\s*", re.I)

# Kernel subsystems (the "net/sched: act_mirred:" part of the patch subject), per topic.
SUB_CEPH = {"ceph", "libceph", "rbd", "fs/ceph"}
SUB_VIRT = {"kvm", "virtio", "vhost", "vhost-net", "vhost_net", "vfio", "xen", "xen-netback", "xen-netfront", "xen/netback",
            "hyperv", "hv_netvsc", "hv_sock", "vsock", "vmw_vsock", "virtio_net", "virtio-net", "virtio_blk", "vdpa", "iommu", "iommufd"}
SUB_NET = re.compile(
    r"^(net|netfilter|nf_tables|nft_\w+|nf_\w+|ipvs|ipv4|ipv6|tcp|udp|sctp|tipc|rds|xfrm|bridge|bonding|team|vxlan|geneve|gre|"
    r"ip6_gre|ip6_tunnel|ip_tunnel|openvswitch|tun|tap|macvlan|macsec|ipvlan|veth|mptcp|sched|net_sched|act_\w+|cls_\w+|sch_\w+|"
    r"eth|ethernet|ethtool|mlx4|mlx5|mlx5e|mlxsw|ice|i40e|iavf|ixgbe|igb|igc|bnxt|bnxt_en|be2net|nfp|octeontx2|octeontx2-pf|"
    r"octeontx2-af|qede|qed|ena|gve|hns3|enetc|virtio_net|vhost|wireguard|ppp|pppoe|l2tp|smc|af_packet|packet|neighbour|"
    r"neigh|dccp|llc|netlink|rtnetlink|devlink|page_pool|xdp|af_xdp|xsk|bpf|sock|socket|dsa|phy|netdevsim|ipip|sit|vrf|"
    r"hsr|tls|ktls|rxrpc|nfc|can|batman-adv|ax25|netrom|rose|x25|ib|rdma|rdma/\w+|ib_\w+|nvme-tcp|nvmet-tcp|iscsi)$", re.I)
NOT_INFRA_NET = {"nfc", "can", "batman-adv", "ax25", "netrom", "rose", "x25"}   # radio/hobby protocols: kernel only


def kernel_subsystem(desc):
    """("net/sched: act_mirred", "fix …") from a kernel CNA description, or ("", desc) for other records."""
    if not KERNEL_LEAD.match(desc or ""):
        return "", desc or ""
    body = KERNEL_LEAD.sub("", desc).strip()
    subject = body.split("\n", 1)[0].strip()
    parts = [p.strip() for p in subject.split(": ")]
    if len(parts) < 2:
        return "", body
    return ": ".join(parts[:-1])[:60], body


def _components(sub):
    out = []
    for p in sub.lower().split(": "):
        out.append(p)
        out.extend(x for x in p.split("/") if x)
    return out


def topics_of(query, desc, vendor_text=""):
    """Topic keys for one CVE found by `query`. Kernel records get ceph/virt/network from their subsystem."""
    t = set()
    for k, v in TOPICS.items():
        if query in v["queries"]:
            t.add(k)
    sub, _ = kernel_subsystem(desc)
    is_kernel = bool(sub) or query == KERNEL_QUERY
    if is_kernel:
        t.add("kernel")
        comps = _components(sub)
        if any(c in SUB_CEPH for c in comps):
            t.add("ceph")
        if any(c in SUB_VIRT or c.startswith("kvm") for c in comps):
            t.add("virt")
        if any(SUB_NET.match(c) and c not in NOT_INFRA_NET for c in comps):
            t.add("network")
    text = (desc or "") + " " + (vendor_text or "")
    if re.search(r"\bceph\b", text, re.I):
        t.add("ceph")
    if re.search(r"\b(qemu|libvirt|xen|kvm|virtio)\b", text, re.I) and not is_kernel:
        t.add("virt")
    if re.search(r"\b(open vswitch|openvswitch|frrouting|frr)\b", text, re.I):
        t.add("network")
    if query == KERNEL_QUERY and not sub and not re.search(r"\blinux kernel\b", desc or "", re.I):
        t.discard("kernel")    # the phrase matched something else (e.g. "runs on the Linux kernel")
    return t


def queries_for(selected):
    """NVD searches needed for the selected topics (kernel search first, no duplicates)."""
    q = [KERNEL_QUERY]
    for k in ORDER:
        if k in selected:
            q += [x for x in TOPICS[k]["queries"] if x not in q]
    return q
