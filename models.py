from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

# === Entidades/Modelos ===

class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(200), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # representação útil para debug
    def as_dict(self):
        return {"id": self.id, "name": self.name, "email": self.email, "created_at": self.created_at.isoformat()}

class Target(db.Model):
    __tablename__ = "targets"
    id = db.Column(db.Integer, primary_key=True)
    ip_or_hostname = db.Column(db.String(200), nullable=False, unique=True)
    description = db.Column(db.String(500))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    scan_jobs = db.relationship("ScanJob", backref="target", cascade="all, delete-orphan")

    def as_dict(self):
        return {"id": self.id, "ip_or_hostname": self.ip_or_hostname, "description": self.description, "created_at": self.created_at.isoformat()}

class ScanJob(db.Model):
    __tablename__ = "scan_jobs"
    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=False)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    finished_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(50), default="PENDING")  # PENDING, RUNNING, DONE, FAILED
    raw_output = db.Column(db.Text)  # armazena saída crua do nmap (opcional)
    ports = db.relationship("Port", backref="scan_job", cascade="all, delete-orphan")
    vulnerabilities = db.relationship("Vulnerability", backref="scan_job", cascade="all, delete-orphan")

    def as_dict(self):
        return {
            "id": self.id,
            "target_id": self.target_id,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "status": self.status
        }

class Port(db.Model):
    __tablename__ = "ports"
    id = db.Column(db.Integer, primary_key=True)
    scan_job_id = db.Column(db.Integer, db.ForeignKey("scan_jobs.id"), nullable=False)
    port = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), default="tcp")
    state = db.Column(db.String(50))
    service = db.Column(db.String(200))
    extra_info = db.Column(db.String(500))

    def as_dict(self):
        return {"id": self.id, "port": self.port, "protocol": self.protocol, "state": self.state, "service": self.service, "extra_info": self.extra_info}

class Vulnerability(db.Model):
    __tablename__ = "vulnerabilities"
    id = db.Column(db.Integer, primary_key=True)
    scan_job_id = db.Column(db.Integer, db.ForeignKey("scan_jobs.id"))
    port_id = db.Column(db.Integer, db.ForeignKey("ports.id"), nullable=True)
    title = db.Column(db.String(300), nullable=False)
    severity = db.Column(db.String(50), default="LOW")  # LOW, MEDIUM, HIGH, CRITICAL
    note = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def as_dict(self):
        return {"id": self.id, "title": self.title, "severity": self.severity, "note": self.note}