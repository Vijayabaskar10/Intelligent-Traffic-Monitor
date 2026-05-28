from flask import Flask, render_template, jsonify, send_file
import threading
import sqlite3
import os
import datetime
import socket
import io

# ReportLab visualization compilation matrix
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from backend.capture import start_sniffing
from database.db_setup import DB_PATH

app = Flask(__name__, 
            template_folder=os.path.join(os.path.dirname(__file__), '../frontend/templates'),
            static_folder=os.path.join(os.path.dirname(__file__), '../frontend/static'))

dns_cache = {}

def query_db(query, args=(), one=False):
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(query, args)
        rv = cursor.fetchall()
        conn.close()
        return (rv[0] if rv else None) if one else rv
    except sqlite3.Error as e:
        print(f"[-] Database lookup fault: {e}")
        return []

def resolve_ip_to_domain(ip):
    if ip in dns_cache:
        return dns_cache[ip]
    if ip.startswith("192.168.") or ip == "127.0.0.1":
        dns_cache[ip] = "Local LAN Endpoint"
        return dns_cache[ip]
    try:
        domain, _, _ = socket.gethostbyaddr(ip)
        dns_cache[ip] = domain
    except (socket.herror, socket.gaierror, socket.timeout):
        dns_cache[ip] = "External Cloud Provider"
    return dns_cache[ip]

@app.route('/')
def dashboard_home():
    return render_template('index.html')

@app.route('/api/stats')
def get_stats():
    total_pkts = query_db("SELECT COUNT(*) as cnt FROM packets", one=True)
    proto_dist = query_db("SELECT protocol, COUNT(*) as cnt FROM packets GROUP BY protocol")
    top_talkers = query_db("SELECT src_ip, COUNT(*) as cnt, SUM(length) as volume FROM packets GROUP BY src_ip ORDER BY cnt DESC LIMIT 5")
    
    time_series = query_db("""
        SELECT strftime('%H:%M:%S', timestamp, 'localtime') as sec, COUNT(*) as cnt 
        FROM packets WHERE timestamp > datetime('now', '-1 minute') GROUP BY sec ORDER BY sec DESC LIMIT 15
    """)

    processed_talkers = []
    for r in top_talkers:
        ip_addr = r["src_ip"]
        processed_talkers.append({
            "ip": ip_addr,
            "domain": resolve_ip_to_domain(ip_addr),
            "count": r["cnt"],
            "volume": r["volume"]
        })

    return jsonify({
        "total_packets": total_pkts["cnt"] if total_pkts else 0,
        "protocols": {row["protocol"]: row["cnt"] for row in proto_dist},
        "top_talkers": processed_talkers,
        "timeline": [{"time": r["sec"], "count": r["cnt"]} for r in reversed(time_series)]
    })

@app.route('/api/alerts')
def get_alerts():
    recent_alerts = query_db("""
        SELECT strftime('%H:%M:%S', timestamp, 'localtime') as timestamp, alert_type, src_ip, description 
        FROM alerts ORDER BY id DESC LIMIT 10
    """)
    return jsonify([dict(row) for row in recent_alerts])

@app.route('/api/report')
def generate_pdf_report():
    total_pkts = query_db("SELECT COUNT(*) as cnt FROM packets", one=True)
    alerts = query_db("SELECT strftime('%H:%M:%S', timestamp, 'localtime') as ts, alert_type, src_ip, description FROM alerts ORDER BY id DESC LIMIT 25")
    
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    story = []
    
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle('DocTitle', parent=styles['Heading1'], fontSize=24, textColor=colors.HexColor("#0f172a"), spaceAfter=6)
    meta_style = ParagraphStyle('DocMeta', parent=styles['Normal'], fontSize=10, textColor=colors.HexColor("#64748b"), spaceAfter=20)
    h2_style = ParagraphStyle('SectionHeader', parent=styles['Heading2'], fontSize=14, textColor=colors.HexColor("#1e3a8a"), spaceBefore=15, spaceAfter=10)
    body_style = ParagraphStyle('MainBody', parent=styles['Normal'], fontSize=11, textColor=colors.HexColor("#334155"), spaceAfter=8)

    story.append(Paragraph("NETWORK SECURITY AUDIT REPORT", title_style))
    curr_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    story.append(Paragraph(f"Audit Cycle Reference Window: {curr_time} | Status: SYSTEM DEFENSES ACTIVE", meta_style))
    story.append(Spacer(1, 10))
    
    story.append(Paragraph("Executive Summary Narrative", h2_style))
    summary = f"The Intelligent Security Monitor intercepted and audited a total traffic footprint of <b>{total_pkts['cnt'] if total_pkts else 0} processed network frames</b>. Signature engines are scanning connections across logical and interface boundaries."
    story.append(Paragraph(summary, body_style))
    story.append(Spacer(1, 10))
    
    story.append(Paragraph("Logged System Threat Records", h2_style))
    table_matrix = [["Timestamp", "Alert Classification", "Source Host IP", "Incident Narrative Context"]]
    
    for alert in alerts:
        table_matrix.append([alert["ts"], alert["alert_type"], alert["src_ip"], alert["description"]])
        
    if len(table_matrix) == 1:
        table_matrix.append(["-", "No Alerts Generated", "-", "All endpoints matching normal operational behavior profiles."])
        
    report_table = Table(table_matrix, colWidths=[65, 115, 90, 240])
    report_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1e3a8a")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 6),
        ('BACKGROUND', (0,1), (-1,-1), colors.HexColor("#f8fafc")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    
    story.append(report_table)
    doc.build(story)
    buffer.seek(0)
    
    return send_file(buffer, as_attachment=True, download_name="Network_Security_Audit.pdf", mimetype="application/pdf")

if __name__ == "__main__":
    # Fire up packet sniffer loop as a secondary parallel daemon channel thread
    capture_thread = threading.Thread(target=start_sniffing, args=(None,), daemon=True)
    capture_thread.start()
    
    # Initialize Flask primary web application instance
    app.run(host="0.0.0.0", port=5000, debug=False)