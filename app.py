from flask import Flask, request, jsonify, render_template, redirect, url_for, flash
from config import Config
from models import db, User, Target, ScanJob, Port, Vulnerability
from nmap_runner import run_nmap_scan
from datetime import datetime

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    db.init_app(app)

    # Inicializa o DB;
    with app.app_context():
        db.create_all()
    return app

app = create_app()

# ---------------------
# Rotas de página (views)
# ---------------------
@app.route('/')
def index():
    # página principal com lista de targets e botões para criar scans
    targets = Target.query.order_by(Target.created_at.desc()).all()
    return render_template("index.html", targets=targets, now=datetime.now())

@app.route('/targets')
def targets_list():
    targets = Target.query.order_by(Target.created_at.desc()).all()
    return render_template("target_list.html", targets=targets, now=datetime.now())

@app.route('/targets/new')
def target_form():
    return render_template("target_form.html", target=None, now=datetime.now())

@app.route('/scans')
def scans_list_view():
    scans = ScanJob.query.order_by(ScanJob.started_at.desc()).all()
    return render_template("scan_list.html", scans=scans, now=datetime.now())

@app.route('/scans/<int:scan_id>')
def scan_result_view(scan_id):
    scan = ScanJob.query.get_or_404(scan_id)
    return render_template("scan_result.html", scan=scan, now=datetime.now())

@app.route('/target/<int:target_id>/edit', methods=['GET', 'POST'])
def edit_target(target_id):
    """Editar um target existente."""
    target = Target.query.get_or_404(target_id)

    if request.method == 'POST':
        target.ip_or_hostname = request.form['ip_or_hostname']
        target.description = request.form['description']
        db.session.commit()
        flash('Target atualizado com sucesso!', 'success')
        return redirect(url_for('targets_list', target_id=target.id))

    return render_template('edit_target.html', target=target, now=datetime.now())

@app.route('/target/<int:target_id>/delete', methods=['POST'])
def delete_target(target_id):
    """Excluir um target e seus scans associados."""
    target = Target.query.get_or_404(target_id)
    ScanJob.query.filter_by(target_id=target.id).delete()  # remove scans do target
    db.session.delete(target)
    db.session.commit()
    flash('Target excluído com sucesso!', 'danger')
    return redirect(url_for('targets_list', now=datetime.now()))

# ---------------------
# API REST (CRUD para entidades)
# ---------------------

# -- Users CRUD
@app.route('/api/users', methods=['GET'])
def api_get_users():
    users = User.query.all()
    return jsonify([u.as_dict() for u in users]), 200

@app.route('/api/users', methods=['POST'])
def api_create_user():
    data = request.json
    if not data or 'name' not in data or 'email' not in data:
        return jsonify({"error": "name and email required"}), 400
    u = User(name=data['name'], email=data['email'])
    db.session.add(u)
    db.session.commit()
    return jsonify(u.as_dict()), 201

@app.route('/api/users/<int:user_id>', methods=['PUT'])
def api_update_user(user_id):
    u = User.query.get_or_404(user_id)
    data = request.json
    u.name = data.get('name', u.name)
    u.email = data.get('email', u.email)
    db.session.commit()
    return jsonify(u.as_dict()), 200

@app.route('/api/users/<int:user_id>', methods=['DELETE'])
def api_delete_user(user_id):
    u = User.query.get_or_404(user_id)
    db.session.delete(u)
    db.session.commit()
    return jsonify({"deleted": user_id}), 200

# -- Targets CRUD
@app.route('/api/targets', methods=['GET'])
def api_get_targets():
    t = Target.query.all()
    return jsonify([i.as_dict() for i in t]), 200

@app.route('/api/targets', methods=['POST'])
def api_create_target():
    data = request.json
    if not data or 'ip_or_hostname' not in data:
        return jsonify({"error": "ip_or_hostname is required"}), 400
    target = Target(ip_or_hostname=data['ip_or_hostname'], description=data.get('description'))
    db.session.add(target)
    db.session.commit()
    return jsonify(target.as_dict()), 201

@app.route('/api/targets/<int:target_id>', methods=['PUT'])
def api_update_target(target_id):
    target = Target.query.get_or_404(target_id)
    data = request.json
    target.ip_or_hostname = data.get('ip_or_hostname', target.ip_or_hostname)
    target.description = data.get('description', target.description)
    db.session.commit()
    return jsonify(target.as_dict()), 200

@app.route('/api/targets/<int:target_id>', methods=['DELETE'])
def api_delete_target(target_id):
    target = Target.query.get_or_404(target_id)
    db.session.delete(target)
    db.session.commit()
    return jsonify({"deleted": target_id}), 200

# -- Scan creation endpoint (inicia um scan e salva resultados)
@app.route('/api/scan', methods=['POST'])
def api_create_scan():
    data = request.json
    if not data or 'target_id' not in data:
        return jsonify({"error": "target_id is required"}), 400
    target = Target.query.get_or_404(data['target_id'])
    # Cria ScanJob
    scan = ScanJob(target_id=target.id, status="RUNNING", started_at=datetime.utcnow())
    db.session.add(scan)
    db.session.commit()  # commit para obter scan.id
    try:
        # Executa nmap (Síncrono) — em produção, execute em background/queue
        ports_list, raw = run_nmap_scan(target.ip_or_hostname, options=data.get('options'))
        scan.raw_output = raw
        scan.status = "DONE"
        scan.finished_at = datetime.utcnow()
        # persiste portas
        for p in ports_list:
            port_model = Port(
                scan_job_id=scan.id,
                port=int(p.get('port')),
                protocol=p.get('protocol', 'tcp'),
                state=p.get('state'),
                service=p.get('service') or "",
                extra_info=f"{p.get('product','')} {p.get('version','')} {p.get('extrainfo','')}"
            )
            db.session.add(port_model)
        db.session.commit()
    except Exception as ex:
        scan.status = "FAILED"
        scan.raw_output = f"Error: {str(ex)}"
        scan.finished_at = datetime.utcnow()
        db.session.commit()
        return jsonify({"error": "Scan failed", "details": str(ex)}), 500

    return jsonify({"scan_id": scan.id, "status": scan.status}), 201

# -- obter resultado do scan via API
@app.route('/api/scan/<int:scan_id>', methods=['GET'])
def api_get_scan(scan_id):
    scan = ScanJob.query.get_or_404(scan_id)
    ports = [p.as_dict() for p in scan.ports]
    vulns = [v.as_dict() for v in scan.vulnerabilities]
    payload = scan.as_dict()
    payload['ports'] = ports
    payload['vulnerabilities'] = vulns
    return jsonify(payload), 200

# -- Vulnerabilities CRUD (manual add/edit/delete)
@app.route('/api/vulns', methods=['POST'])
def api_create_vuln():
    data = request.json
    if not data or 'title' not in data:
        return jsonify({"error": "title required"}), 400
    v = Vulnerability(scan_job_id=data.get('scan_job_id'), port_id=data.get('port_id'),
                      title=data['title'], severity=data.get('severity','LOW'), note=data.get('note'))
    db.session.add(v)
    db.session.commit()
    return jsonify(v.as_dict()), 201

@app.route('/api/vulns/<int:vid>', methods=['PUT'])
def api_update_vuln(vid):
    v = Vulnerability.query.get_or_404(vid)
    data = request.json
    v.title = data.get('title', v.title)
    v.severity = data.get('severity', v.severity)
    v.note = data.get('note', v.note)
    db.session.commit()
    return jsonify(v.as_dict()), 200

@app.route('/api/vulns/<int:vid>', methods=['DELETE'])
def api_delete_vuln(vid):
    v = Vulnerability.query.get_or_404(vid)
    db.session.delete(v)
    db.session.commit()
    return jsonify({"deleted": vid}), 200

# ---------------------
# Rotas úteis JSON para frontend
# ---------------------
@app.route('/api/targets/<int:target_id>/scans', methods=['GET'])
def api_get_target_scans(target_id):
    t = Target.query.get_or_404(target_id)
    scans = [s.as_dict() for s in t.scan_jobs]
    return jsonify(scans), 200

# ---------------------
# Execução
# ---------------------
if __name__ == "__main__":
    # modo debug para desenvolvimento; em produção usar Gunicorn/uwsgi
    app.run(host="0.0.0.0", port=5000, debug=True)