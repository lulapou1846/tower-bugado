from flask import Flask, request, jsonify, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
import bcrypt
import jwt
import uuid
import os
from datetime import datetime, timedelta
from functools import wraps
import sqlite3

app = Flask(__name__, static_folder='../dist', static_url_path='')
CORS(app)

# ============================
# Configurações
# ============================
app.config['SECRET_KEY'] = 'tower-secret-key-2024'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///main.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ============================
# Modelo de Usuário
# ============================
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    full_name = db.Column(db.String(200), nullable=True)
    profile_picture = db.Column(db.String(255), nullable=True)
    password_hash = db.Column(db.String(128), nullable=False)
    tenant_id = db.Column(db.String(36), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __init__(self, username, email, password):
        self.username = username
        self.email = email
        self.password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        self.tenant_id = str(uuid.uuid4())
        self._create_tenant_resources()

    def _create_tenant_resources(self):
        tenant_folder = f"tenants/{self.tenant_id}"
        os.makedirs(tenant_folder, exist_ok=True)
        os.makedirs(f"{tenant_folder}/uploads", exist_ok=True)
        os.makedirs(f"{tenant_folder}/data", exist_ok=True)
        os.makedirs(f"{tenant_folder}/temp", exist_ok=True)
        self._create_tenant_database()

    def _create_tenant_database(self):
        db_path = f"tenants/{self.tenant_id}/tenant.db"
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()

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

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS categorias (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL UNIQUE,
                descricao TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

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

    def check_password(self, password):
        return bcrypt.checkpw(password.encode('utf-8'), self.password_hash.encode('utf-8'))

    def get_tenant_db_path(self):
        return f"tenants/{self.tenant_id}/tenant.db"

    def get_tenant_folder(self):
        return f"tenants/{self.tenant_id}"

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'full_name': self.full_name,
            'profile_picture': self.profile_picture,
            'tenant_id': self.tenant_id,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


# ============================
# Decorador de Autenticação
# ============================
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({'success': False, 'message': 'Token é obrigatório'}), 401

        try:
            if token.startswith('Bearer '):
                token = token[7:]
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            current_user = User.query.filter_by(id=data['user_id']).first()
            if not current_user:
                return jsonify({'success': False, 'message': 'Token inválido'}), 401
        except jwt.ExpiredSignatureError:
            return jsonify({'success': False, 'message': 'Token expirado'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'success': False, 'message': 'Token inválido'}), 401

        return f(current_user, *args, **kwargs)
    return decorated


# ============================
# Funções auxiliares para tenants
# ============================
def execute_tenant_query(tenant_id, query, params=None, fetch=False):
    db_path = f"tenants/{tenant_id}/tenant.db"
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    try:
        if params:
            cursor.execute(query, params)
        else:
            cursor.execute(query)

        if fetch:
            result = [dict(row) for row in cursor.fetchall()]
        else:
            result = cursor.rowcount

        conn.commit()
        return result
    except Exception as e:
        conn.rollback()
        raise e
    finally:
        conn.close()


# ============================
# Rotas de Autenticação
# ============================
@app.route('/api/auth/register', methods=['POST'])
def register():
    try:
        data = request.get_json(force=True)
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')

        if not username or not email or not password:
            return jsonify({'success': False, 'message': 'Todos os campos são obrigatórios'}), 400

        if len(password) < 6:
            return jsonify({'success': False, 'message': 'Senha deve ter pelo menos 6 caracteres'}), 400

        if User.query.filter_by(username=username).first():
            return jsonify({'success': False, 'message': 'Nome de usuário já existe'}), 400

        if User.query.filter_by(email=email).first():
            return jsonify({'success': False, 'message': 'Email já está em uso'}), 400

        user = User(username=username, email=email, password=password)
        db.session.add(user)
        db.session.commit()

        token = jwt.encode({
            'user_id': user.id,
            'tenant_id': user.tenant_id,
            'exp': datetime.utcnow() + timedelta(days=30)
        }, app.config['SECRET_KEY'], algorithm='HS256')

        return jsonify({
            'success': True,
            'message': 'Usuário criado com sucesso',
            'token': token,
            'user': user.to_dict()
        }), 201

    except Exception as e:
        return jsonify({'success': False, 'message': f'Erro interno: {str(e)}'}), 500


@app.route('/api/auth/login', methods=['POST'])
def login():
    try:
        data = request.get_json(force=True)
        username_or_email = data.get('username')
        password = data.get('password')

        if not username_or_email or not password:
            return jsonify({'success': False, 'message': 'Username/email e senha são obrigatórios'}), 400

        user = User.query.filter(
            (User.username == username_or_email) |
            (User.email == username_or_email)
        ).first()

        if not user or not user.check_password(password):
            return jsonify({'success': False, 'message': 'Credenciais inválidas'}), 401

        token = jwt.encode({
            'user_id': user.id,
            'tenant_id': user.tenant_id,
            'exp': datetime.utcnow() + timedelta(days=30)
        }, app.config['SECRET_KEY'], algorithm='HS256')

        return jsonify({
            'success': True,
            'message': 'Login realizado com sucesso',
            'token': token,
            'tenant_id': user.tenant_id,
            'user': user.to_dict()
        }), 200

    except Exception as e:
        return jsonify({'success': False, 'message': f'Erro interno: {str(e)}'}), 500


@app.route('/api/auth/profile', methods=['GET'])
@token_required
def get_profile(current_user):
    return jsonify({'success': True, 'user': current_user.to_dict()}), 200


@app.route('/api/auth/profile', methods=['PUT'])
@token_required
def update_profile(current_user):
    try:
        data = request.get_json(force=True)
        
        # Atualizar campos permitidos
        if 'full_name' in data:
            current_user.full_name = data['full_name']
        
        if 'username' in data and data['username'] != current_user.username:
            # Verificar se o novo username já existe
            existing_user = User.query.filter_by(username=data['username']).first()
            if existing_user:
                return jsonify({'success': False, 'message': 'Nome de usuário já existe'}), 400
            current_user.username = data['username']
        
        if 'email' in data and data['email'] != current_user.email:
            # Verificar se o novo email já existe
            existing_user = User.query.filter_by(email=data['email']).first()
            if existing_user:
                return jsonify({'success': False, 'message': 'Email já está em uso'}), 400
            current_user.email = data['email']
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Perfil atualizado com sucesso',
            'user': current_user.to_dict()
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Erro interno: {str(e)}'}), 500


@app.route('/api/auth/upload-profile-picture', methods=['POST'])
@token_required
def upload_profile_picture(current_user):
    try:
        if 'file' not in request.files:
            return jsonify({'success': False, 'message': 'Nenhum arquivo enviado'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'success': False, 'message': 'Nenhum arquivo selecionado'}), 400
        
        # Verificar se é uma imagem
        allowed_extensions = {'png', 'jpg', 'jpeg', 'gif'}
        if not ('.' in file.filename and file.filename.rsplit('.', 1)[1].lower() in allowed_extensions):
            return jsonify({'success': False, 'message': 'Formato de arquivo não permitido. Use PNG, JPG, JPEG ou GIF'}), 400
        
        # Criar diretório de uploads se não existir
        upload_dir = f"tenants/{current_user.tenant_id}/uploads"
        os.makedirs(upload_dir, exist_ok=True)
        
        # Gerar nome único para o arquivo
        file_extension = file.filename.rsplit('.', 1)[1].lower()
        filename = f"profile_{current_user.id}_{uuid.uuid4().hex[:8]}.{file_extension}"
        file_path = os.path.join(upload_dir, filename)
        
        # Salvar arquivo
        file.save(file_path)
        
        # Atualizar caminho da foto no banco de dados
        current_user.profile_picture = f"/uploads/{current_user.tenant_id}/{filename}"
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Foto de perfil atualizada com sucesso',
            'profile_picture': current_user.profile_picture,
            'user': current_user.to_dict()
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Erro interno: {str(e)}'}), 500


@app.route('/uploads/<tenant_id>/<filename>')
def serve_uploaded_file(tenant_id, filename):
    """Servir arquivos de upload"""
    try:
        upload_dir = f"tenants/{tenant_id}/uploads"
        return send_from_directory(upload_dir, filename)
    except Exception as e:
        return jsonify({'success': False, 'message': 'Arquivo não encontrado'}), 404


# ============================
# Rotas específicas do Tenant
# ============================
@app.route('/api/tenant/produtos', methods=['GET'])
@token_required
def get_produtos(current_user):
    try:
        produtos = execute_tenant_query(
            current_user.tenant_id,
            "SELECT * FROM produtos ORDER BY created_at DESC",
            fetch=True
        )
        return jsonify({'success': True, 'produtos': produtos}), 200
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/tenant/produtos', methods=['POST'])
@token_required
def create_produto(current_user):
    try:
        data = request.get_json(force=True)
        nome = data.get('nome')
        categoria = data.get('categoria', '')
        preco = data.get('preco', 0)
        descricao = data.get('descricao', '')
        estoque = data.get('estoque', 0)

        if not nome:
            return jsonify({'success': False, 'message': 'Nome do produto é obrigatório'}), 400

        execute_tenant_query(
            current_user.tenant_id,
            "INSERT INTO produtos (nome, categoria, preco, descricao, estoque) VALUES (?, ?, ?, ?, ?)",
            (nome, categoria, preco, descricao, estoque)
        )

        return jsonify({'success': True, 'message': 'Produto criado com sucesso'}), 201
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/tenant/categorias', methods=['GET'])
@token_required
def get_categorias(current_user):
    try:
        categorias = execute_tenant_query(
            current_user.tenant_id,
            "SELECT * FROM categorias ORDER BY nome",
            fetch=True
        )
        return jsonify({'success': True, 'categorias': categorias}), 200
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/tenant/categorias', methods=['POST'])
@token_required
def create_categoria(current_user):
    try:
        data = request.get_json(force=True)
        nome = data.get('nome')
        descricao = data.get('descricao', '')

        if not nome:
            return jsonify({'success': False, 'message': 'Nome da categoria é obrigatório'}), 400

        execute_tenant_query(
            current_user.tenant_id,
            "INSERT INTO categorias (nome, descricao) VALUES (?, ?)",
            (nome, descricao)
        )

        return jsonify({'success': True, 'message': 'Categoria criada com sucesso'}), 201
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/tenant/vendas', methods=['GET'])
@token_required
def get_vendas(current_user):
    try:
        vendas = execute_tenant_query(
            current_user.tenant_id,
            """SELECT v.*, p.nome as produto_nome 
               FROM vendas v 
               LEFT JOIN produtos p ON v.produto_id = p.id 
               ORDER BY v.data_venda DESC""",
            fetch=True
        )
        return jsonify({'success': True, 'vendas': vendas}), 200
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/tenant/vendas', methods=['POST'])
@token_required
def create_venda(current_user):
    try:
        data = request.get_json(force=True)
        produto_id = data.get('produto_id')
        quantidade = data.get('quantidade', 1)
        valor_total = data.get('valor_total')

        if not produto_id or not valor_total:
            return jsonify({'success': False, 'message': 'Produto e valor total são obrigatórios'}), 400

        execute_tenant_query(
            current_user.tenant_id,
            "INSERT INTO vendas (produto_id, quantidade, valor_total) VALUES (?, ?, ?)",
            (produto_id, quantidade, valor_total)
        )

        return jsonify({'success': True, 'message': 'Venda registrada com sucesso'}), 201
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/tenant/estatisticas', methods=['GET'])
@token_required
def get_estatisticas(current_user):
    try:
        total_produtos = execute_tenant_query(
            current_user.tenant_id,
            "SELECT COUNT(*) as count FROM produtos",
            fetch=True
        )[0]['count']

        total_vendas = execute_tenant_query(
            current_user.tenant_id,
            "SELECT COUNT(*) as count FROM vendas",
            fetch=True
        )[0]['count']

        receita_result = execute_tenant_query(
            current_user.tenant_id,
            "SELECT SUM(valor_total) as total FROM vendas",
            fetch=True
        )
        receita_total = receita_result[0]['total'] or 0

        return jsonify({
            'success': True,
            'total_produtos': total_produtos,
            'total_vendas': total_vendas,
            'receita_total': receita_total
        }), 200
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


# ============================
# Rota para servir o frontend
# ============================
@app.route('/')
def serve_frontend():
    return send_from_directory(app.static_folder, 'index.html')

@app.route('/<path:path>')
def serve_static(path):
    if os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    else:
        return send_from_directory(app.static_folder, 'index.html')


# ============================
# Tratamento global de erros
# ============================
@app.errorhandler(404)
def not_found(e):
    return jsonify({'success': False, 'message': 'Rota não encontrada'}), 404

@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({'success': False, 'message': 'Método não permitido'}), 405

@app.errorhandler(500)
def internal_error(e):
    return jsonify({'success': False, 'message': 'Erro interno no servidor'}), 500


# ============================
# Inicialização
# ============================
if __name__ == '__main__':
    os.makedirs('tenants', exist_ok=True)  # garante pasta principal
    with app.app_context():
        db.create_all()  # cria o banco main.db com a tabela de usuários
    app.run(host='0.0.0.0', port=5000, debug=True)
