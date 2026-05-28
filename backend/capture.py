import queue
import sqlite3
import threading

from scapy.all import sniff

from backend.parser import parse_raw_packet
from backend.detection import inspect_packet_for_threats

from database.db_setup import DB_PATH

packet_queue = queue.Queue(maxsize=10000)


def packet_callback(packet):

    try:
        packet_queue.put_nowait(packet)

    except queue.Full:
        pass


def database_writer_worker():

    conn = sqlite3.connect(DB_PATH)

    cursor = conn.cursor()

    print("[+] Database worker running")

    while True:

        packet = packet_queue.get()

        if packet is None:
            break

        meta = parse_raw_packet(packet)

        if meta:

            try:

                print(meta)

                cursor.execute("""
                    INSERT INTO packets
                    (protocol, src_ip, dst_ip, length)
                    VALUES (?, ?, ?, ?)
                """, (
                    meta["protocol"],
                    meta["src_ip"],
                    meta["dst_ip"],
                    meta["length"]
                ))

                inspect_packet_for_threats(
                    meta,
                    cursor,
                    conn
                )

                conn.commit()

            except sqlite3.Error as e:
                print(f"[-] DB ERROR: {e}")

        packet_queue.task_done()

    conn.close()


def start_sniffing(interface_name="Wi-Fi"):

    db_thread = threading.Thread(
        target=database_writer_worker,
        daemon=True
    )

    db_thread.start()

    print(f"\n[+] SNIFFING STARTED ON: {interface_name}\n")

    sniff(
        iface=interface_name,
        prn=packet_callback,
        store=0
    )