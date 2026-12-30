"""Best-effort NAT traversal helpers: UPnP IGD port mapping.

Direct inbound connections need the router to forward the P2P port. Where the router supports UPnP IGD
(most home routers do), we ask it to map the port for the lifetime of the node. This is strictly
best-effort: symmetric NAT, CGNAT (mobile hotspots) and routers with UPnP disabled will refuse or
ignore the request; the node keeps working outbound and can use the TCP relay (`auleon.network.relay`)
as a fallback. Nothing here is needed for consensus or P2P correctness: the P2P handshake always
validates chain_id/genesis/network on the resulting connection.

All functions are synchronous and bounded by short timeouts; `map_port_upnp` is meant to be called
from a worker thread (`asyncio.to_thread`).
"""
import http.client
import re
import socket
import urllib.parse
import xml.etree.ElementTree as ET

SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_MX = 1
UPNP_SERVICE_TYPES = (
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)
MAX_RESPONSE = 256 * 1024


def _soap(action: str, service_type: str, args: dict) -> bytes:
    body = "".join(f"<{k}>{v}</{k}>" for k, v in args.items())
    env = (f'<?xml version="1.0"?>'
           f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
           f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
           f'<s:Body><u:{action} xmlns:u="{service_type}">{body}</u:{action}></s:Body></s:Envelope>')
    return env.encode("utf-8")


def parse_ssdp_location(response: bytes):
    """Extracts the LOCATION header from an SSDP M-SEARCH response (bytes). Returns a URL or None."""
    text = response.decode("latin-1", "replace")
    m = re.search(r"(?im)^location:\s*(\S+)\s*$", text)
    return m.group(1) if m else None


def parse_device_description(xml_bytes: bytes, base_url: str):
    """Finds the first WANIPConnection/WANPPPConnection control URL in a UPnP device description.
    Returns (control_url_absolute, service_type) or None."""
    try:
        root = ET.fromstring(xml_bytes[:MAX_RESPONSE])
    except ET.ParseError:
        return None
    for svc in root.iter():
        if not svc.tag.endswith("service"):
            continue
        stype = ctrl = None
        for child in svc:
            if child.tag.endswith("serviceType"):
                stype = (child.text or "").strip()
            elif child.tag.endswith("controlURL"):
                ctrl = (child.text or "").strip()
        if stype in UPNP_SERVICE_TYPES and ctrl:
            return urllib.parse.urljoin(base_url, ctrl), stype
    return None


def _http_request(url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None,
                  timeout: float = 3.0):
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http",):
        raise ValueError("only http UPnP descriptions are supported")
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read(MAX_RESPONSE)
        return resp.status, data
    finally:
        conn.close()


def ssdp_discover(timeout: float = 2.0):
    """Sends an SSDP M-SEARCH for IGD and returns the LOCATION URLs of the answers (deduplicated)."""
    msg = ("M-SEARCH * HTTP/1.1\r\n"
           f"HOST: {SSDP_ADDR[0]}:{SSDP_ADDR[1]}\r\n"
           'MAN: "ssdp:discover"\r\n'
           f"MX: {SSDP_MX}\r\n"
           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
    locations = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.sendto(msg, SSDP_ADDR)
        import time
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                break
            loc = parse_ssdp_location(data)
            if loc and loc not in locations:
                locations.append(loc)
    except OSError:
        pass
    finally:
        s.close()
    return locations


def _gateway_service(location: str, timeout: float):
    status, data = _http_request(location, timeout=timeout)
    if status != 200:
        return None
    return parse_device_description(data, location)


def _soap_call(control_url: str, service_type: str, action: str, args: dict, timeout: float):
    headers = {"Content-Type": 'text/xml; charset="utf-8"',
               "SOAPAction": f'"{service_type}#{action}"'}
    status, data = _http_request(control_url, "POST", _soap(service_type, action, args), headers, timeout)
    if status != 200:
        raise OSError(f"UPnP {action} failed with HTTP {status}")
    return data


def _parse_tag(xml_bytes: bytes, tag: str):
    try:
        root = ET.fromstring(xml_bytes[:MAX_RESPONSE])
    except ET.ParseError:
        return None
    for el in root.iter():
        if el.tag.endswith(tag):
            return (el.text or "").strip()
    return None


def map_port_upnp(port: int, internal_host: str = "", timeout: float = 2.5,
                  description: str = "AuLEON P2P", lease: int = 3600) -> dict:
    """Asks the local UPnP IGD to forward `port` (TCP) to this host. Returns a dict with ok/external_ip/
    internal_host/error. Never raises; on failure returns ok=False and the reason."""
    out = {"ok": False, "external_ip": None, "internal_host": internal_host or None,
           "mapped_port": None, "error": None}
    try:
        locations = ssdp_discover(min(timeout, 2.0))
        if not locations:
            out["error"] = "no UPnP gateway answered SSDP"
            return out
        svc = None
        for loc in locations[:4]:
            try:
                svc = _gateway_service(loc, timeout)
            except Exception:
                svc = None
            if svc:
                break
        if not svc:
            out["error"] = "UPnP gateway has no WANIPConnection service"
            return out
        control_url, service_type = svc
        host = internal_host
        if not host:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.connect(("10.255.255.255", 1))
                    host = s.getsockname()[0]
                finally:
                    s.close()
            except OSError:
                host = "127.0.0.1"
        if not host or host.startswith("127."):
            out["error"] = "no LAN address to map to"
            return out
        out["internal_host"] = host
        try:
            ext = _soap_call(control_url, service_type, "GetExternalIPAddress", {}, timeout)
            out["external_ip"] = _parse_tag(ext, "NewExternalIPAddress")
        except Exception:
            pass
        _soap_call(control_url, service_type, "AddPortMapping", {
            "NewRemoteHost": "",
            "NewExternalPort": port,
            "NewProtocol": "TCP",
            "NewInternalPort": port,
            "NewInternalClient": host,
            "NewEnabled": 1,
            "NewPortMappingDescription": description,
            "NewLeaseDuration": lease,
        }, timeout)
        out["ok"] = True
        out["mapped_port"] = port
        return out
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out


def unmap_port_upnp(port: int, timeout: float = 1.5) -> bool:
    """Best-effort removal of the mapping created by map_port_upnp (called on shutdown)."""
    try:
        locations = ssdp_discover(min(timeout, 1.0))
        for loc in locations[:2]:
            try:
                svc = _gateway_service(loc, timeout)
            except Exception:
                continue
            if not svc:
                continue
            control_url, service_type = svc
            _soap_call(control_url, service_type, "DeletePortMapping", {
                "NewRemoteHost": "", "NewExternalPort": port, "NewProtocol": "TCP"}, timeout)
            return True
    except Exception:
        pass
    return False
