import socket
import time
import threading

# CHANGE THIS TO YOUR LOCAL IP
# Example:
# 192.168.1.5

TARGET_HOST = "192.168.29.239"

# Aggressive scan range
PORTS_TO_SCAN = list(range(1, 200))

THREAD_COUNT = 20


def scan_port(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1)

        s.connect((TARGET_HOST, port))

        # Send some data to generate more traffic
        try:
            s.send(b"TEST_TRAFFIC")
        except:
            pass

        s.close()

    except:
        pass


def worker(port_chunk):
    for port in port_chunk:
        scan_port(port)
        time.sleep(0.01)


print(f"\n[!] Launching external threat simulation against {TARGET_HOST}\n")

chunk_size = len(PORTS_TO_SCAN) // THREAD_COUNT

threads = []

for i in range(THREAD_COUNT):

    start = i * chunk_size

    if i == THREAD_COUNT - 1:
        end = len(PORTS_TO_SCAN)
    else:
        end = (i + 1) * chunk_size

    t = threading.Thread(
        target=worker,
        args=(PORTS_TO_SCAN[start:end],)
    )

    threads.append(t)
    t.start()

for t in threads:
    t.join()

print("\n[+] External attack simulation complete.")
print("[+] Check dashboard alerts section.\n")