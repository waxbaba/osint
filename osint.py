import socket
import urllib.request
import urllib.parse
import json
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import hashlib

BANNER = """
▒█████       ██████     ██▓    ███▄    █    ▄▄▄█████▓
▒██▒  ██▒   ▒██    ▒    ▓██▒    ██ ▀█   █    ▓  ██▒ ▓▒
▒██░  ██▒   ░ ▓██▄      ▒██▒   ▓██  ▀█ ██▒   ▒ ▓██░ ▒░
▒██   ██░     ▒   ██▒   ░██░   ▓██▒  ▐▌██▒   ░ ▓██▓ ░ 
░ ████▓▒░   ▒██████▒▒   ░██░   ▒██░   ▓██░     ▒██▒ ░ 
░ ▒░▒░▒░    ▒ ▒▓▒ ▒ ░   ░▓     ░ ▒░   ▒ ▒      ▒ ░░   
  ░ ▒ ▒░    ░ ░▒  ░ ░    ▒ ░   ░ ░░   ░ ▒░       ░    
░ ░ ▒ ▒     ░  ░  ░      ▒ ░      ░   ░ ░      ░      
    ░ ░           ░      ░              ░             
"""

TITLE = ""

class Colors:
    WHITE = '\033[97m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

# --- 1. IP ---
def run_ip_osint():
    target = input(f"\n{Colors.WHITE}[?] Enter the IP address to query: {Colors.ENDC}").strip()
    try:
        clean_ip = str(ipaddress.ip_address(target))
    except ValueError:
        print(f"{Colors.WHITE}[-] Invalid IP format: {target}{Colors.ENDC}")
        return

    print(f"{Colors.WHITE}[*] Gathering data for: {clean_ip}...{Colors.ENDC}")

    rdns = "Unresolved / None"
    try:
        rdns = socket.gethostbyaddr(clean_ip)[0]
    except Exception:
        pass

    common_ports = {21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "RDP", 8080: "HTTP-Alt"}
    open_ports = []
    for port, service in common_ports.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            if s.connect_ex((clean_ip, port)) == 0:
                open_ports.append(f"{port}/{service}")
            s.close()
        except Exception:
            pass
    ports_str = ", ".join(open_ports) if open_ports else "None detected (Filtered/Closed)"

    try:
        url1 = f"https://ipapi.co/{clean_ip}/json/"
        req1 = urllib.request.Request(url1, headers={'User-Agent': 'Mozilla/5.0'})
        data1 = {}
        with urllib.request.urlopen(req1, timeout=5) as resp1:
            data1 = json.loads(resp1.read().decode())

        url2 = f"https://ipwho.is/{clean_ip}"
        req2 = urllib.request.Request(url2, headers={'User-Agent': 'Mozilla/5.0'})
        data2 = {}
        try:
            with urllib.request.urlopen(req2, timeout=4) as resp2:
                data2 = json.loads(resp2.read().decode())
        except Exception:
            pass

        conn_info = data2.get('connection', {})
        flag_info = data2.get('flag', {})
        lat, lon = data1.get('latitude'), data1.get('longitude')

        print(f"""{Colors.WHITE}
===========================================================================
 [🔍] IP REPORT: {clean_ip}
===========================================================================
 [+] AUTOMATED FINDINGS:
   • Reverse DNS (PTR)  : {rdns}
   • Country / Region   : {data1.get('country_name', 'Unknown')} / {data1.get('region', 'Unknown')} {flag_info.get('emoji', '')}
   • City / Postal      : {data1.get('city', 'Unknown')} / {data1.get('postal', 'Unknown')}
   • ISP / Provider     : {data1.get('org', 'Unknown')}
   • Org / ASN          : {data1.get('asn', 'Unknown')} | {conn_info.get('org', 'N/A')}
   • Network Type       : {'⚠️ Hosting / Cloud / Datacenter' if conn_info.get('hosting') else '✅ Residential / Standard Network'}
   • Connection Type    : {conn_info.get('type', 'Unknown')}
   • Timezone / Offset  : {data1.get('timezone', 'Unknown')} ({data1.get('utc_offset', 'N/A')})
   • Coordinates        : Lat: {lat} | Lon: {lon}
   • Detected Open Ports: {ports_str}

 [🔗] DEEP INVESTIGATION & FALLBACK PORTALS:
   • Google Maps View   : https://www.google.com/maps/search/?api=1&query={lat},{lon}
   • CentralOps Domain  : https://centralops.net/co/?utm_source=&addr={clean_ip}&svc_whois=true&svc_dns=true
   • Shodan Host Intel  : https://www.shodan.io/host/{clean_ip}
   • Censys Host Search : https://search.censys.io/hosts/{clean_ip}
   • AbuseIPDB History  : https://bgp.he.net/ip//{clean_ip}
   • VirusTotal Report  : https://www.virustotal.com/gui/ip-address/{clean_ip}
   • BGP / ASN Routing  : https://bgp.he.net/ip/{clean_ip}
===========================================================================
{Colors.ENDC}""")
    except Exception as e:
        print(f"{Colors.WHITE}[-] Primary API error ({e}). Use these direct lookup links:")
        print(f"   • CentralOps : https://centralops.net/co/?utm_source=&addr={clean_ip}&svc_whois=true&svc_dns=true")
        print(f"   • Shodan     : https://www.shodan.io/host/{clean_ip}")
        print(f"   • VirusTotal : https://www.virustotal.com/gui/ip-address/{clean_ip}")
        print(f"   • he.net     : https://bgp.he.net/ip/{clean_ip}\n{Colors.ENDC}")

# --- 2. Username OSINT ---
def check_deep_presence(item):
    platform_name, url = item
    try:
        req = urllib.request.Request(url, headers={
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept-Language': 'en-US,en;q=0.5'
        })
        with urllib.request.urlopen(req, timeout=5) as response:
            if response.status == 200:
                return (True, platform_name, url)
    except Exception:
        pass
    return (False, platform_name, url)

def run_username_osint():
    username = input(f"\n{Colors.WHITE}[?] Enter the username to search across the web: {Colors.ENDC}").strip()
    if not username:
        return

    platforms = {
        "GitHub": f"https://github.com/{username}",
        "GitLab": f"https://gitlab.com/{username}",
        "Twitter / X": f"https://x.com/{username}",
        "Instagram": f"https://www.instagram.com/{username}/",
        "Reddit": f"https://www.reddit.com/user/{username}",
        "TikTok": f"https://www.tiktok.com/@{username}",
        "Twitch": f"https://www.twitch.tv/{username}",
        "Steam": f"https://steamcommunity.com/id/{username}",
        "Pinterest": f"https://www.pinterest.com/{username}/",
        "SoundCloud": f"https://soundcloud.com/{username}",
        "Medium": f"https://medium.com/@{username}",
        "Spotify": f"https://open.spotify.com/user/{username}",
        "Vimeo": f"https://vimeo.com/{username}",
        "Telegram": f"https://t.me/{username}",
        "Keybase": f"https://keybase.io/{username}",
        "Roblox": f"https://www.roblox.com/user.aspx?username={username}",
        "Chess.com": f"https://www.chess.com/member/{username}",
        "HackerRank": f"https://www.hackerrank.com/{username}",
        "Behance": f"https://www.behance.net/{username}",
        "Dribbble": f"https://dribbble.com/{username}",
        "DeviantArt": f"https://www.deviantart.com/{username}",
        "About.me": f"https://about.me/{username}",
        "Linktree": f"https://linktr.ee/{username}",
        "Patreon": f"https://www.patreon.com/{username}",
        "BuyMeACoffee": f"https://www.buymeacoffee.com/{username}"
    }

    print(f"\n{Colors.WHITE}[*] Running concurrent deep scan for '{username}' across {len(platforms)} platforms...")
    print("=" * 75)

    found_list = []
    unverified_list = []

    with ThreadPoolExecutor(max_workers=12) as executor:
        results = executor.map(check_deep_presence, platforms.items())
        for status, name, link in results:
            if status:
                found_list.append((name, link))
            else:
                unverified_list.append((name, link))

    print(f"\n [+] CONFIRMED / ACTIVE ACCOUNTS ({len(found_list)}):")
    if found_list:
        for name, link in found_list:
            print(f"   • {name:<16} : FOUND -> {link}")
    else:
        print("   • No direct public profiles confirmed via HTTP status.")

    print(f"\n [?] UNVERIFIED / MANUAL CHECK LINKS:")
    for name, link in unverified_list:
        print(f"   • {name:<16} : {link}")

    encoded_user = urllib.parse.quote(f'"{username}"')
    print(f"""
 [🔗] WEB-WIDE SEARCH DORKS FOR '{username}':
   • Google Exact Match : https://www.google.com/search?q={encoded_user}
   • Yandex Search      : https://yandex.com/search/?text={encoded_user}
   • WhatsMyName Web    : https://whatsmyname.app/
===========================================================================
{Colors.ENDC}""")

# --- 3. Address OSINT ---
def run_address_osint():
    address = input(f"\n{Colors.WHITE}[?] Enter the address, landmark, or coordinates to query: {Colors.ENDC}").strip()
    if not address:
        return

    print(f"{Colors.WHITE}[*] Querying global geolocation & mapping engines...{Colors.ENDC}")
    encoded_addr = urllib.parse.quote(address)
    try:
        url = f"https://nominatim.openstreetmap.org/search?q={encoded_addr}&format=json&addressdetails=1&limit=1"
        req = urllib.request.Request(url, headers={'User-Agent': 'Enterprise-OSINT-Suite-v6'})
        with urllib.request.urlopen(req, timeout=5) as response:
            results = json.loads(response.read().decode())
            if results:
                loc = results[0]
                details = loc.get('address', {})
                lat, lon = loc.get('lat'), loc.get('lon')
                print(f"""{Colors.WHITE}
===========================================================================
 [📍] ADDRESS REPORT
===========================================================================
 [+] AUTOMATED FINDINGS:
   • Official Display   : {loc.get('display_name')}
   • Location Type      : {loc.get('type', 'Unknown').capitalize()} ({loc.get('class', 'N/A')})
   • Country / Code     : {details.get('country', 'Unknown')} ({details.get('country_code', '').upper()})
   • State / Region     : {details.get('state', 'N/A')}
   • City / Town        : {details.get('city') or details.get('town') or details.get('village', 'Unknown')}
   • Suburb / Street    : {details.get('suburb', '')} {details.get('road', '')} {details.get('house_number', '')}
   • Postal Code        : {details.get('postcode', 'Not Found')}
   • Exact Coordinates  : Lat: {lat} | Lon: {lon}

 [🔗] SATELLITE & MAPPING LOOKUP LINKS:
   • Google Maps Pin    : https://www.google.com/maps/search/?api=1&query={lat},{lon}
   • Google Earth Web   : https://earth.google.com/web/@{lat},{lon},500a,1000d,35y,0h,0t,0r
   • OpenStreetMap View : https://www.openstreetmap.org/?mlat={lat}&mlon={lon}&zoom=17
   • Bing Maps Aerial   : https://www.bing.com/maps?cp={lat}~{lon}&lvl=17&style=h
===========================================================================
{Colors.ENDC}""")
            else:
                print(f"""{Colors.WHITE}
[-] Exact coordinates not returned. Use these direct lookup links:
   • Google Maps Search : https://www.google.com/maps/search/?api=1&query={encoded_addr}
   • Bing Maps Search   : https://www.bing.com/maps?q={encoded_addr}
{Colors.ENDC}""")
    except Exception as e:
        print(f"{Colors.WHITE}[-] Query error ({e}). Fallback search links:")
        print(f"   • Google Maps : https://www.google.com/maps/search/?api=1&query={encoded_addr}\n{Colors.ENDC}")

# --- 4. DNS OSINT ---
def run_dns_recon():
    domain = input(f"\n{Colors.WHITE}[?] Enter the target domain (e.g., example.com): {Colors.ENDC}").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    if not domain:
        return

    print(f"{Colors.WHITE}[*] Scanning DNS records, IP mappings, and web headers for: {domain}...{Colors.ENDC}")
    try:
        ip = socket.gethostbyname(domain)
        infos = socket.getaddrinfo(domain, None)
        all_ips = set([i[4][0] for i in infos])

        common_subs = ["www", "mail", "ftp", "api", "dev", "staging", "admin", "portal", "vpn", "blog"]
        found_subs = []
        for sub in common_subs:
            sub_domain = f"{sub}.{domain}"
            try:
                sub_ip = socket.gethostbyname(sub_domain)
                found_subs.append(f"{sub_domain} ({sub_ip})")
            except Exception:
                pass

        server_tech = "Hidden / Not Disclosed"
        powered_by = "None"
        http_status = "Unreachable"
        for proto in ["https", "http"]:
            try:
                req = urllib.request.Request(f"{proto}://{domain}", headers={'User-Agent': 'Mozilla/5.0'})
                with urllib.request.urlopen(req, timeout=4) as resp:
                    server_tech = resp.headers.get('Server', 'Hidden / Not Disclosed')
                    powered_by = resp.headers.get('X-Powered-By', 'None')
                    http_status = f"{resp.status} {resp.reason} ({proto.upper()})"
                    break
            except Exception:
                continue

        subs_display = "\n     - ".join(found_subs) if found_subs else "None discovered in quick check"

        print(f"""{Colors.WHITE}
===========================================================================
 [🌐] DNS REPORT: {domain}
===========================================================================
 [+] AUTOMATED FINDINGS:
   • Primary IP Address : {ip}
   • All Resolved IPs   : {', '.join(all_ips)}
   • HTTP Status        : {http_status}
   • Web Server Software: {server_tech}
   • Discovered Subdomains:
     - {subs_display}

 [🔗] WHOIS, SSL & SUBDOMAIN PORTALS:
   • ICANN Whois Lookup : https://lookup.icann.org/en/lookup?name={domain}
   • SecurityTrails DNS : https://securitytrails.com/domain/{domain}/dns
   • crt.sh SSL Logs    : https://crt.sh/?q=%25.{domain}
   • BuiltWith Tech     : https://builtwith.com/{domain}
   • Wayback Machine    : https://web.archive.org/web/*/{domain}
===========================================================================
{Colors.ENDC}""")
    except Exception as e:
        print(f"{Colors.WHITE}[-] DNS resolution failed ({e}). Use these external portals:")
        print(f"   • ICANN Whois : https://lookup.icann.org/en/lookup?name={domain}")
        print(f"   • crt.sh SSL  : https://crt.sh/?q={domain}\n{Colors.ENDC}")

# --- 5. Email OSINT ---
def run_email_osint():
    email = input(f"\n{Colors.WHITE}[?] Enter the email address to investigate: {Colors.ENDC}").strip()
    if "@" not in email:
        print(f"{Colors.WHITE}[-] Invalid email format.{Colors.ENDC}")
        return
    user, domain = email.split("@", 1)

    email_hash = hashlib.md5(email.lower().encode('utf-8')).hexdigest()
    gravatar_url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"
    has_gravatar = "Not Found"
    try:
        req = urllib.request.Request(gravatar_url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=4) as resp:
            if resp.status == 200:
                has_gravatar = f"ACTIVE PROFILE -> https://en.gravatar.com/{email_hash}"
    except Exception:
        pass

    domain_ip = "Unresolved"
    try:
        domain_ip = socket.gethostbyname(domain)
    except Exception:
        pass

    encoded_email = urllib.parse.quote(f'"{email}"')
    print(f"""{Colors.WHITE}
===========================================================================
 [📧] EMAIL REPORT: {email}
===========================================================================
 [+] AUTOMATED FINDINGS:
   • Username Prefix    : {user}
   • Mail Domain        : {domain} (Server IP: {domain_ip})
   • Gravatar Profile   : {has_gravatar}
   • Email MD5 Hash     : {email_hash}

 [🔗] BREACH DATABASES & SOCIAL DISCOVERY PORTALS:
   • Have I Been Pwned  : https://haveibeenpwned.com/account/{urllib.parse.quote(email)}
   • Epieos Email Intel : https://epieos.com/?q={urllib.parse.quote(email)}
   • Hunter.io Domain   : https://hunter.io/search/{domain}
   • Google Exact Dork  : https://www.google.com/search?q={encoded_email}
===========================================================================
{Colors.ENDC}""")

# --- 6. MAC Address ---
def run_mac_osint():
    mac = input(f"\n{Colors.WHITE}[?] Enter the MAC address (e.g., 00:11:22:33:44:55): {Colors.ENDC}").strip()
    if not mac:
        return
    print(f"{Colors.WHITE}[*] Querying IEEE OUI hardware vendor database...{Colors.ENDC}")
    clean_mac = re.sub(r'[^a-fA-F0-9]', '', mac).upper()
    oui_prefix = clean_mac[:6] if len(clean_mac) >= 6 else clean_mac

    vendor = "Not found in primary API"
    try:
        url = f"https://api.macvendors.com/{urllib.parse.quote(mac)}"
        req = urllib.request.Request(url, headers={'User-Agent': 'OSINT-Suite'})
        with urllib.request.urlopen(req, timeout=5) as resp:
            vendor = resp.read().decode('utf-8')
    except Exception:
        pass

    print(f"""{Colors.WHITE}
===========================================================================
 [💻] MAC REPORT: {mac}
===========================================================================
 [+] AUTOMATED FINDINGS:
   • Normalized MAC     : {clean_mac}
   • OUI Prefix (24-bit): {oui_prefix}
   • Hardware Vendor    : {vendor}

 [🔗] FALLBACK OUI LOOKUPS:
   • MACLookup App      : https://maclookup.app/search/result?mac={urllib.parse.quote(mac)}
   • Wireshark OUI Tool : https://www.wireshark.org/tools/oui-lookup.html
===========================================================================
{Colors.ENDC}""")

# --- 7. Phone OSINT ---
def run_phone_osint():
    phone = input(f"\n{Colors.WHITE}[?] Enter the phone number with country code (e.g., +905551234567): {Colors.ENDC}").strip()
    if not phone:
        return

    clean_num = re.sub(r'\D', '', phone)
    country_info = "International / Unknown"
    operator = "Unknown / Global Carrier"

    country_codes = {
        "1": "USA / Canada (+1)",
        "44": "United Kingdom (+44)",
        "49": "Germany (+49)",
        "33": "France (+33)",
        "90": "Turkey (+90)",
        "7": "Russia / Kazakhstan (+7)"
    }

    for code, name in sorted(country_codes.items(), key=lambda x: -len(x[0])):
        if clean_num.startswith(code):
            country_info = name
            break

    if clean_num.startswith("90") and len(clean_num) >= 12:
        prefix = clean_num[2:5]
        if prefix in ["501", "505", "506", "507", "551", "552", "553", "554", "555", "559"]:
            operator = "Türk Telekom"
        elif prefix in ["530", "531", "532", "533", "534", "535", "536", "537", "538", "539"]:
            operator = "Turkcell"
        elif prefix in ["540", "541", "542", "543", "544", "545", "546", "547", "548", "549"]:
            operator = "Vodafone"

    print(f"""{Colors.WHITE}
===========================================================================
 [📞] PHONE REPORT
===========================================================================
 [+] AUTOMATED FINDINGS:
   • Raw Input          : {phone}
   • E.164 Clean Format : +{clean_num}
   • Country / Region   : {country_info}
   • Estimated Carrier  : {operator}

 [🔗] MESSENGER & CALLER ID PORTALS:
   • WhatsApp Direct    : https://wa.me/{clean_num}
   • Telegram Direct    : https://t.me/+{clean_num}
   • Truecaller Search  : https://www.truecaller.com/search/global/{clean_num}
   • Sync.me Lookup     : https://sync.me/search/?number={clean_num}
===========================================================================
{Colors.ENDC}""")

# --- MAIN MENU ---
def main():
    print(Colors.WHITE + BANNER + Colors.ENDC)
    print(Colors.WHITE + Colors.BOLD + f"" + Colors.ENDC + "\n")

    while True:
        print(Colors.WHITE + "" + Colors.ENDC)
        print(f"{Colors.WHITE} [1] IP")
        print(" [2] Username OSINT")
        print(" [3] Address OSINT")
        print(" [4] DNS OSINT")
        print(" [5] Email OSINT")
        print(" [6] MAC Address")
        print(" [7] Phone OSINT")
        print(f" [8] Exit{Colors.ENDC}")

        choice = input(Colors.WHITE + Colors.BOLD + "\nSelect Module (1-8): " + Colors.ENDC).strip()

        if choice == "1": run_ip_osint()
        elif choice == "2": run_username_osint()
        elif choice == "3": run_address_osint()
        elif choice == "4": run_dns_recon()
        elif choice == "5": run_email_osint()
        elif choice == "6": run_mac_osint()
        elif choice == "7": run_phone_osint()
        elif choice == "8" or choice.lower() in ["exit", "quit"]:
            print(f"{Colors.WHITE}[!] Exiting console. Stay safe!{Colors.ENDC}")
            break
        else:
            print(f":")

if __name__ == '__main__':
    main()
