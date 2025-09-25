import os
import uuid
import bcrypt
import sqlite3
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

# Inicialização do SQLAlchemy (vai ser usado em app.py)
db = SQLAlchemy()


# ============================
# Modelo de Usuário
# ============================
class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    tenant_id = db.Column(db.String(36), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __init__(self, username, email, password):
        self.username = username
        self.email = email
        self.password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        self.tenant_id = str(uuid.uuid4())
        self._create_tenant_resources()

    # ============================
    # Métodos de Tenant
    # ============================
    def _create_tenant_resources(self):
        """Cria pastas e banco de dados isolado para o tenant"""
        tenant_folder = f"backend/tenants/{self.tenant_id}"
        os.makedirs(tenant_folder, exist_ok=True)
        os.makedirs(f"{tenant_folder}/uploads", exist_ok=True)
        os.makedirs(f"{tenant_folder}/data", exist_ok=True)
        os.makedirs(f"{tenant_folder}/temp", exist_ok=True)
        self._create_tenant_database(tenant_folder)

    def _create_tenant_database(self, tenant_folder):
        db_path = f"{tenant_folder}/tenant.db"
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()

        # Tabela de produtos
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS produtos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                categoria TEXT,
                preco REAL,
                descricao TEXT,
                estoque INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Tabela de categorias
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS categorias (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL UNIQUE,
                descricao TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Tabela de vendas
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vendas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                produto_id INTEGER,
                quantidade INTEGER,
                valor_total REAL,
                data_venda TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (produto_id) REFERENCES produtos (id)
            )
        ''')

        # Tabela de configurações
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS configuracoes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chave TEXT NOT NULL UNIQUE,
                valor TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        conn.commit()
        conn.close()

    # ============================
    # Métodos auxiliares
    # ============================
    def check_password(self, password):
        return bcrypt.checkpw(password.encode("utf-8"), self.password_hash.encode("utf-8"))

    def get_tenant_db_path(self):
        return f"backend/tenants/{self.tenant_id}/tenant.db"

    def get_tenant_folder(self):
        return f"backend/tenants/{self.tenant_id}"

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "tenant_id": self.tenant_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
