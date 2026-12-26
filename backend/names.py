"""Friendly names: IP address → service, local port → app."""
import ipaddress
import re
import subprocess
import sys
import threading
import time

SERVICES = {
    "youtube": "youtube.com googlevideo.com ytimg.com youtu.be",
    "google": "google.com googleapis.com gstatic.com 1e100.net googleusercontent.com gvt1.com gvt2.com google.co.in doubleclick.net googlesyndication.com google-analytics.com googletagmanager.com",
    "github": "github.com githubusercontent.com github.io githubassets.com githubcopilot.com ghcr.io",
    "cloudflare": "cloudflare.com cloudflare.net cloudflare-dns.com one.one.one.one cloudflareinsights.com",
    "spotify": "spotify.com scdn.co spotifycdn.com spotify.net",
    "microsoft": "microsoft.com windows.com windowsupdate.com live.com office.com office365.com msftconnecttest.com azure.com azureedge.net windows.net bing.com msn.com skype.com microsoftonline.com office.net trafficmanager.net visualstudio.com vscode-cdn.net msedge.net",
    "anthropic": "anthropic.com claude.ai claude.com",
    "openai": "openai.com chatgpt.com oaistatic.com",
    "discord": "discord.com discord.gg discordapp.com discordapp.net discord.media",
    "whatsapp": "whatsapp.com whatsapp.net",
    "meta": "facebook.com fbcdn.net instagram.com cdninstagram.com facebook.net",
    "apple": "apple.com icloud.com mzstatic.com aaplimg.com",
    "aws": "amazonaws.com cloudfront.net awsglobalaccelerator.com",
    "amazon": "amazon.com amazon.in media-amazon.com",
    "netflix": "netflix.com nflxvideo.net nflxso.net",
    "docker": "docker.com docker.io",
    "steam": "steampowered.com steamcontent.com steamstatic.com",
    "akamai": "akamai.net akamaiedge.net akamaized.net akadns.net edgekey.net edgesuite.net",
    "fastly": "fastly.net fastlylb.net",
    "slack": "slack.com slack-edge.com",
    "zoom": "zoom.us",
}
SUFFIXES = {d: name for name, domains in SERVICES.items() for d in domains.split()}
NETS = [(ipaddress.ip_network(n), s) for n, s in (
    ("1.1.1.0/24", "cloudflare"), ("1.0.0.0/24", "cloudflare"), ("104.16.0.0/12", "cloudflare"),
    ("172.64.0.0/13", "cloudflare"), ("162.158.0.0/15", "cloudflare"), ("2606:4700::/32", "cloudflare"), ("2a06:98c0::/29", "cloudflare"),
    ("8.8.8.0/24", "google"), ("8.8.4.0/24", "google"), ("142.250.0.0/15", "google"), ("172.217.0.0/16", "google"),
    ("216.58.192.0/19", "google"), ("2404:6800::/32", "google"), ("2607:f8b0::/32", "google"),
    ("140.82.112.0/20", "github"), ("185.199.108.0/22", "github"), ("160.79.104.0/21", "anthropic"),
    ("35.186.224.0/19", "spotify"), ("13.64.0.0/11", "microsoft"), ("20.0.0.0/8", "microsoft"),
    ("40.64.0.0/10", "microsoft"), ("52.96.0.0/12", "microsoft"), ("151.101.0.0/16", "fastly"))]
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}

APPS = {
    "chrome": "Chrome", "msedge": "Edge", "msedgewebview2": "Edge WebView", "firefox": "Firefox", "brave": "Brave",
    "safari": "Safari", "opera": "Opera", "spotify": "Spotify", "code": "VS Code", "cursor": "Cursor",
    "discord": "Discord", "slack": "Slack", "docker": "Docker", "com.docker.backend": "Docker", "dockerd": "Docker",
    "python": "Python", "pythonw": "Python", "python3": "Python", "node": "Node.js", "java": "Java", "javaw": "Java",
    "windowsterminal": "Terminal", "powershell": "Terminal", "pwsh": "Terminal", "cmd": "Terminal", "bash": "Terminal",
    "ssh": "SSH", "git-remote-https": "Git", "curl": "curl", "claude": "Claude", "onedrive": "OneDrive",
    "dropbox": "Dropbox", "teams": "Teams", "ms-teams": "Teams", "whatsapp": "WhatsApp", "whatsapp.root": "WhatsApp",
    "steam": "Steam", "steamwebhelper": "Steam", "zoom": "Zoom", "svchost": "Windows services", "system": "System",
}


def service(host):
    """Collapse a hostname into the node it belongs to on the map."""
    parts = host.lower().rstrip(".").split(".")
    for i in range(len(parts) - 1):
        hit = SUFFIXES.get(".".join(parts[i:]))
        if hit:
            return hit
    n = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else 2
    return ".".join(parts[-n:]) or "unknown-ip"


def app_name(process):
    base = re.sub(r"\.exe$", "", process or "", flags=re.I)
    return APPS.get(base.lower(), base[:24]) or "Unknown app"


class Names:
    """Learns names from DNS answers, TLS SNI and the OS resolver cache. Never sends lookups of its own."""

    def __init__(self, read_os_cache=False):
        self.hosts, self.cache = {}, {}
        if read_os_cache and sys.platform == "win32":
            threading.Thread(target=self._read_windows_cache, daemon=True).start()

    def learn(self, pairs):
        for ip, host in pairs:
            if len(self.hosts) > 20000:
                self.hosts.clear()
                self.cache.clear()
            if self.hosts.get(ip) != host:
                self.hosts[ip] = host
                self.cache.pop(ip, None)

    def group(self, ip):
        hit = self.cache.get(ip)
        if hit is None:
            if len(self.cache) > 20000:
                self.cache.clear()
            hit = self.cache[ip] = self._group(ip)
        return hit

    def _group(self, ip):
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return "unknown-ip"
        if addr.is_loopback:
            return "localhost"
        if addr.is_multicast or ip == "255.255.255.255":
            return "broadcast"
        if addr.is_private or addr.is_link_local:
            return "local network"
        if ip in self.hosts:
            return service(self.hosts[ip])
        return next((s for net, s in NETS if addr.version == net.version and addr in net), "unknown-ip")

    def _read_windows_cache(self):
        while True:
            try:
                text = subprocess.run(["ipconfig", "/displaydns"], capture_output=True, timeout=20,
                                      creationflags=0x08000000).stdout.decode("mbcs", "replace")
                name, previous, pairs = None, "", []
                # Parsed by shape, not by label, because the labels are translated on non-English Windows.
                for line in text.splitlines():
                    if line.strip().startswith("-----"):
                        name = previous
                    match = re.search(r" : ([0-9a-fA-F:.]{7,})$", line.rstrip())
                    if match and name and "arpa" not in name:
                        try:
                            pairs.append((str(ipaddress.ip_address(match[1])), name))
                        except ValueError:
                            pass
                    previous = line.strip() or previous
                self.learn(pairs)
            except (OSError, subprocess.SubprocessError):
                return
            time.sleep(30)
