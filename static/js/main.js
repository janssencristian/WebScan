// main.js - funções utilitárias do frontend

function startScan(targetId) {
  if (!confirm("Executar scan no target? Verifique que você tem permissão para isso.")) return;
  // Chama a API de scan
  fetch('/api/scan', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({target_id: targetId})
  }).then(r => r.json()).then(resp => {
    if (resp.scan_id) {
      alert('Scan iniciado (id: ' + resp.scan_id + '). Atualize a página de Scans para ver o status.');
      window.location = '/scans';
    } else {
      alert('Erro: ' + JSON.stringify(resp));
    }
  }).catch(e => alert('Falha ao iniciar scan: ' + e));
}