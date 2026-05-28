import subprocess
import collections
import time

SCAN_THRESHOLD = 10
TIME_WINDOW = 10

connection_history = collections.defaultdict(list)


def block_attacking_ip(ip_address):

    # Ignore invalid addresses only
    if ip_address == "0.0.0.0":
        return False

    print(f"\n[!] AUTO BLOCKING ATTACKER IP: {ip_address}")

    rule_name = f"AUTO_BLOCK_{ip_address}"

    cmd = (
        f'netsh advfirewall firewall add rule '
        f'name="{rule_name}" dir=in action=block remoteip={ip_address}'
    )

    try:

        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True
        )

        if result.returncode == 0:
            print(f"[+] Firewall rule created for {ip_address}")
            return True
        else:
            print(f"[-] Firewall block failed: {result.stderr}")
            return False

    except Exception as e:
        print(f"[-] Firewall error: {e}")
        return False


def inspect_packet_for_threats(packet_meta, cursor, conn):

    src_ip = packet_meta.get("src_ip")
    dst_port = packet_meta.get("dst_port")

    if not src_ip or dst_port is None:
        return

    current_time = time.time()

    # Remove old entries
    connection_history[src_ip] = [
        item for item in connection_history[src_ip]
        if current_time - item[0] <= TIME_WINDOW
    ]

    # Add new port hit
    connection_history[src_ip].append((current_time, dst_port))

    unique_ports = set(
        item[1] for item in connection_history[src_ip]
    )

    print(
        f"[*] {src_ip} touched "
        f"{len(unique_ports)} unique ports"
    )

    # DETECT PORT SCAN
    if len(unique_ports) >= SCAN_THRESHOLD:

        cursor.execute("""
            SELECT COUNT(*)
            FROM alerts
            WHERE src_ip = ?
            AND alert_type = 'Port Scanning Activity'
            AND timestamp > datetime('now', '-5 minute')
        """, (src_ip,))

        already_exists = cursor.fetchone()[0]

        if already_exists == 0:

            alert_type = "Port Scanning Activity"

            description = (
                f"Detected scan against "
                f"{len(unique_ports)} ports "
                f"within {TIME_WINDOW} seconds."
            )

            cursor.execute("""
                INSERT INTO alerts
                (alert_type, src_ip, description)
                VALUES (?, ?, ?)
            """, (
                alert_type,
                src_ip,
                description
            ))

            conn.commit()

            print(
                f"\n[!!!] SECURITY ALERT GENERATED "
                f"FROM {src_ip}\n"
            )

            block_attacking_ip(src_ip)