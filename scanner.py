import socket
import nmap

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        print(f"[+] Your Local IP: {local_ip}")
        return local_ip
    except:
        print("[!] Unable to get local IP")
        return None

def get_network_range(ip):
    parts = ip.split('.')
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

def scan_nearby_devices(network_range):
    print(f"[+] Scanning live hosts in: {network_range} ...")
    scanner = nmap.PortScanner()
    try:
        scanner.scan(hosts=network_range, arguments='-sn')
    except Exception as e:
        print(f"[!] Error during network scan: {e}")
        return []

    live_hosts = []
    for host in scanner.all_hosts():
        if scanner[host].state() == "up":
            live_hosts.append(host)

    return live_hosts

def deep_scan(host):
    scanner = nmap.PortScanner()
    print(f"\n[+] Deep scanning: {host} ...")

    try:
        scanner.scan(hosts=host, arguments='-sS -sV -O -T4')
    except Exception as e:
        print(f"[!] Error during deep scan of {host}: {e}")
        return

    if host not in scanner.all_hosts():
        print(f"[!] No results for {host}")
        return

    print(f"\n[+] Results for {host}:")

    if 'status' in scanner[host]:
        print(f"    Status: {scanner[host]['status']['state']}")

    hostname = scanner[host].hostname()
    print(f"    Hostname: {hostname if hostname else 'Unknown'}")

    if 'addresses' in scanner[host] and 'mac' in scanner[host]['addresses']:
        mac = scanner[host]['addresses']['mac']
        vendor = scanner[host]['vendor'].get(mac, 'Unknown')
        print(f"    MAC Address: {mac}")
        print(f"    Brand: {vendor}")
    else:
        print("    MAC Address / Brand: Not available")

    if 'osmatch' in scanner[host] and scanner[host]['osmatch']:
        os_name = scanner[host]['osmatch'][0]['name']
        print(f"    OS Guess: {os_name}")
    else:
        os_name = "Unknown"
        print("    OS Guess: Not available")

    if 'Android' in os_name:
        device_type = 'Phone/Tablet'
    elif 'Windows' in os_name:
        device_type = 'Windows PC'
    elif 'Linux' in os_name:
        device_type = 'Linux/IoT'
    elif 'iOS' in os_name:
        device_type = 'iPhone/iPad'
    else:
        device_type = 'Unknown'

    print(f"    Device Type: {device_type}")

    if 'tcp' in scanner[host]:
        print("    Open Ports:")
        for port in scanner[host]['tcp']:
            port_data = scanner[host]['tcp'][port]
            product = port_data.get('product', '')
            version = port_data.get('version', '')
            print(f"      - {port}/{port_data['name']} : {port_data['state']} {product} {version}")

    else:
        print("    No open ports found")

if __name__ == "__main__":
    local_ip = get_local_ip()

    if not local_ip:
        exit()

    network_range = get_network_range(local_ip)
    live_hosts = scan_nearby_devices(network_range)

    if not live_hosts:
        print("[!] No devices found")
    else:
        print(f"\n[+] {len(live_hosts)} device(s) found")

        for host in live_hosts:
            if host != local_ip:
                deep_scan(host)