"""
Wrapper simples para executar nmap.
Usa python-nmap (se instalada) e guarda resultados básicos.
Alternativa: usar subprocess para controlar parâmetros do nmap.
"""

import nmap  # python-nmap
from config import Config

def run_nmap_scan(target, options=None):
    """
    Executa nmap e retorna lista de portas e raw output.
    - target: ip ou hostname
    - options: string com opções (por ex: "-sS -sV -Pn")
    """
    nm = nmap.PortScanner()
    opts = options if options else Config.NMAP_SCAN_OPTS
    # aqui usamos -oX - implicitamente via biblioteca; a lib lida com parsing
    # Nota: chamar nmap pode exigir privilégios (ex: -sS pode precisar de root)
    nm.scan(hosts=target, arguments=opts)
    results = []
    raw = ""  # vamos montar um resumo simples
    # nm.all_hosts() provavelmente terá 1 host (target)
    for host in nm.all_hosts():
        host_state = nm[host].get('status', {}).get('state', '')
        raw += f"Host: {host} ({host_state})\n"
        tcp = nm[host].get('tcp', {})
        for portnum, portinfo in tcp.items():
            port_entry = {
                "port": portnum,
                "protocol": "tcp",
                "state": portinfo.get("state"),
                "service": portinfo.get("name"),
                "product": portinfo.get("product"),
                "version": portinfo.get("version"),
                "extrainfo": portinfo.get("extrainfo")
            }
            raw += f"Port {portnum}/{port_entry['protocol']}: {port_entry['state']} {port_entry['service']} {port_entry.get('product','')}\n"
            results.append(port_entry)
    return results, raw