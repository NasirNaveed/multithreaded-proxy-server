"""Safety checks for where the proxy may connect."""
import ipaddress
import socket


def is_public(address):
    """True only for normal internet addresses.

    Private (192.168.x.x), loopback (127.x), link-local, multicast and other
    special ranges are not public.
    """
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve(host, port):
    """All distinct IP addresses of host (a name or an address)."""
    found = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        address = info[4][0]
        if address not in found:
            found.append(address)
    return found