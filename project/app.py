from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime
from functools import wraps
import os
import hashlib
import PyPDF2
import docx
import difflib
import secrets
import time

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(16)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///securedoc.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['REFERENCE_FOLDER'] = 'reference_docs'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['REFERENCE_FOLDER'], exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)  # Designer, Review Manager, CEO, Admin
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    file_path = db.Column(db.String(500), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    mime_type = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(50), default='pending_verification')  # pending_verification, awaiting_approval, approved, rejected
    uploaded_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    reviewed_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    approved_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    approved_at = db.Column(db.DateTime, nullable=True)
    similarity_score = db.Column(db.Float, default=0.0)
    is_flagged = db.Column(db.Boolean, default=False)
    text_content = db.Column(db.Text, nullable=True)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    action = db.Column(db.String(100), nullable=False)
    target_type = db.Column(db.String(50), nullable=False)  # document, user, system
    target_id = db.Column(db.Integer, nullable=True)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class SecurityAlert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    alert_type = db.Column(db.String(50), nullable=False)  # similarity_high, network_bypass
    severity = db.Column(db.String(20), default='medium')  # low, medium, high, critical
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    document_id = db.Column(db.Integer, db.ForeignKey('document.id'), nullable=True)
    similarity_score = db.Column(db.Float, nullable=True)
    is_resolved = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)
    resolved_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)

class SystemConfig(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False)
    value = db.Column(db.String(500), nullable=False)
    description = db.Column(db.Text, nullable=True)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Role-based access control decorator
def role_required(roles):
    def decorator(f):
        @wraps(f)
        @login_required
        def decorated_function(*args, **kwargs):
            if current_user.role not in roles:
                flash('Access denied. Insufficient permissions.', 'error')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

from datetime import datetime, timedelta

def delete_old_resolved_alerts():
    cutoff_date = datetime.utcnow() - timedelta(days=30)
    old_alerts = SecurityAlert.query.filter(
        SecurityAlert.is_resolved == True,
        SecurityAlert.resolved_at < cutoff_date
    ).all()
    for alert in old_alerts:
        db.session.delete(alert)
    db.session.commit()

from datetime import datetime, timedelta

def delete_old_audit_logs():
    cutoff_date = datetime.utcnow() - timedelta(days=30)  # change 30 to your preferred days
    old_logs = AuditLog.query.filter(AuditLog.timestamp < cutoff_date).all()
    for log in old_logs:
        db.session.delete(log)
    db.session.commit()

# Utility functions
def allowed_file(filename):
    ALLOWED_EXTENSIONS = {'pdf', 'docx'}
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_file_hash(filepath):
    hash_sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_sha256.update(chunk)
    return hash_sha256.hexdigest()

def extract_text_from_pdf(filepath):
    try:
        text = ""
        with open(filepath, 'rb') as file:
            pdf_reader = PyPDF2.PdfReader(file)
            for page in pdf_reader.pages:
                text += page.extract_text() or ""
        return text
    except Exception as e:
        print(f"Error extracting text from PDF: {e}")
        return ""

def extract_text_from_docx(filepath):
    try:
        doc = docx.Document(filepath)
        text = ""
        for paragraph in doc.paragraphs:
            text += paragraph.text + "\n"
        return text
    except Exception as e:
        print(f"Error extracting text from DOCX: {e}")
        return ""

def calculate_similarity(text1, text2):
    try:
        similarity = difflib.SequenceMatcher(None, text1.lower(), text2.lower()).ratio()
        return similarity * 100  # percentage
    except Exception as e:
        print(f"Error calculating similarity: {e}")
        return 0.0

def check_similarity_against_references(document_text):
    max_similarity = 0.0
    matched_reference = None
    
    reference_dir = app.config['REFERENCE_FOLDER']
    
    if not os.path.exists(reference_dir):
        return max_similarity, matched_reference
    
    for filename in os.listdir(reference_dir):
        if filename.lower().endswith(('.pdf', '.docx', '.txt')):
            ref_path = os.path.join(reference_dir, filename)
            
            if filename.lower().endswith('.pdf'):
                ref_text = extract_text_from_pdf(ref_path)
            elif filename.lower().endswith('.docx'):
                ref_text = extract_text_from_docx(ref_path)
            else:
                try:
                    with open(ref_path, 'r') as f:
                        ref_text = f.read()
                except:
                    ref_text = ""
            
            if ref_text:
                similarity = calculate_similarity(document_text, ref_text)
                if similarity > max_similarity:
                    max_similarity = similarity
                    matched_reference = filename
    
    return max_similarity, matched_reference

def create_security_alert(alert_type, title, description, document_id=None, similarity_score=None, severity='medium'):
    alert = SecurityAlert(
        alert_type=alert_type,
        title=title,
        description=description,
        document_id=document_id,
        similarity_score=similarity_score,
        severity=severity
    )
    db.session.add(alert)
    db.session.commit()

def log_action(action, target_type, target_id=None, details=None):
    if current_user.is_authenticated:
        audit = AuditLog(
            user_id=current_user.id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
            ip_address=request.remote_addr
        )
        db.session.add(audit)
        db.session.commit()

# Routes
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        role = request.form['role']

        if User.query.filter_by(username=username).first():
            flash('Username already exists', 'error')
            return redirect(url_for('register'))

        new_user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password),
            role=role
        )
        db.session.add(new_user)
        db.session.commit()
        flash('User created successfully! You can now login.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            log_action('user_login', 'user', user.id)
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    log_action('user_logout', 'user', current_user.id)
    logout_user()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    if current_user.role == 'Designer':
        documents = Document.query.filter_by(uploaded_by=current_user.id).order_by(Document.uploaded_at.desc()).all()
        return render_template('designer_dashboard.html', documents=documents)
    
    elif current_user.role == 'Review Manager':
        pending_docs = Document.query.filter_by(status='pending_verification').order_by(Document.uploaded_at.desc()).all()
        reviewed_docs = Document.query.filter_by(reviewed_by=current_user.id).order_by(Document.reviewed_at.desc()).all()
        return render_template('rm_dashboard.html', pending_docs=pending_docs, reviewed_docs=reviewed_docs)
    
    elif current_user.role == 'CEO':
        awaiting_docs = Document.query.filter_by(status='awaiting_approval').order_by(Document.reviewed_at.desc()).all()
        approved_docs = Document.query.filter_by(approved_by=current_user.id).order_by(Document.approved_at.desc()).all()
        return render_template('ceo_dashboard.html', awaiting_docs=awaiting_docs, approved_docs=approved_docs)
    
    elif current_user.role == 'Admin':
        total_docs = Document.query.count()
        pending_docs = Document.query.filter_by(status='pending_verification').count()
        flagged_docs = Document.query.filter_by(is_flagged=True).count()
        active_alerts = SecurityAlert.query.filter_by(is_resolved=False).count()
        
        recent_docs = Document.query.order_by(Document.uploaded_at.desc()).limit(10).all()
        recent_alerts = SecurityAlert.query.order_by(SecurityAlert.created_at.desc()).limit(5).all()
        recent_audit = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(10).all()
        
        return render_template('admin_dashboard.html',
                               total_docs=total_docs,
                               pending_docs=pending_docs,
                               flagged_docs=flagged_docs,
                               active_alerts=active_alerts,
                               recent_docs=recent_docs,
                               recent_alerts=recent_alerts,
                               recent_audit=recent_audit)
    
    return render_template('dashboard.html')

@app.route('/upload', methods=['GET', 'POST'])
@role_required(['Designer'])
def upload_document():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected', 'error')
            return redirect(request.url)
        
        file = request.files['file']
        if file.filename == '':
            flash('No file selected', 'error')
            return redirect(request.url)
        
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_')
            unique_filename = timestamp + filename
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
            file.save(filepath)
            
            file_hash = get_file_hash(filepath)
            file_size = os.path.getsize(filepath)
            
            if filename.lower().endswith('.pdf'):
                text_content = extract_text_from_pdf(filepath)
                mime_type = 'application/pdf'
            else:
                text_content = extract_text_from_docx(filepath)
                mime_type = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
            
            similarity_score, matched_reference = check_similarity_against_references(text_content)
            
            threshold_config = SystemConfig.query.filter_by(key='similarity_threshold').first()
            threshold = float(threshold_config.value) if threshold_config else 75.0
            
            is_flagged = similarity_score > threshold
            
            document = Document(
                filename=unique_filename,
                original_filename=filename,
                file_path=filepath,
                file_hash=file_hash,
                file_size=file_size,
                mime_type=mime_type,
                uploaded_by=current_user.id,
                text_content=text_content,
                similarity_score=similarity_score,
                is_flagged=is_flagged
            )
            
            db.session.add(document)
            db.session.commit()
            
            if is_flagged:
                create_security_alert(
                    'similarity_high',
                    f'High Similarity Detected: {filename}',
                    f'Document "{filename}" shows {similarity_score:.2f}% similarity to reference document "{matched_reference}". This may indicate potential document spoofing.',
                    document.id,
                    similarity_score,
                    'high' if similarity_score > 90 else 'medium'
                )
            
            log_action('document_upload', 'document', document.id, f'Uploaded: {filename}, Similarity: {similarity_score:.2f}%')
            
            if is_flagged:
                flash(f'Document uploaded successfully. WARNING: High similarity ({similarity_score:.2f}%) detected!', 'warning')
            else:
                flash('Document uploaded successfully', 'success')
            
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid file type. Only PDF and DOCX files are allowed.', 'error')
    
    return render_template('upload.html')

@app.route('/review/<int:doc_id>')
@role_required(['Review Manager'])
def review_document(doc_id):
    document = Document.query.get_or_404(doc_id)
    if document.status != 'pending_verification':
        flash('Document is not available for review', 'error')
        return redirect(url_for('dashboard'))
    
    uploader = User.query.get(document.uploaded_by)
    return render_template('review_document.html', document=document, uploader=uploader)

@app.route('/verify/<int:doc_id>')
@role_required(['Review Manager'])
def verify_document(doc_id):
    document = Document.query.get_or_404(doc_id)
    if document.status != 'pending_verification':
        flash('Document is not available for verification', 'error')
        return redirect(url_for('dashboard'))
    
    document.status = 'awaiting_approval'
    document.reviewed_by = current_user.id
    document.reviewed_at = datetime.utcnow()
    
    db.session.commit()
    log_action('document_verified', 'document', doc_id)
    
    flash('Document verified and moved to awaiting final approval', 'success')
    return redirect(url_for('dashboard'))

@app.route('/approve/<int:doc_id>')
@role_required(['CEO'])
def approve_document(doc_id):
    document = Document.query.get_or_404(doc_id)
    if document.status != 'awaiting_approval':
        flash('Document is not available for approval', 'error')
        return redirect(url_for('dashboard'))
    
    document.status = 'approved'
    document.approved_by = current_user.id
    document.approved_at = datetime.utcnow()
    
    db.session.commit()
    log_action('document_approved', 'document', doc_id)
    
    flash('Document approved successfully', 'success')
    return redirect(url_for('dashboard'))

@app.route('/reject/<int:doc_id>')
@role_required(['CEO'])
def reject_document(doc_id):
    document = Document.query.get_or_404(doc_id)
    if document.status != 'awaiting_approval':
        flash('Document is not available for rejection', 'error')
        return redirect(url_for('dashboard'))
    
    document.status = 'rejected'
    document.approved_by = current_user.id
    document.approved_at = datetime.utcnow()
    
    db.session.commit()
    log_action('document_rejected', 'document', doc_id)
    
    flash('Document rejected', 'info')
    return redirect(url_for('dashboard'))

@app.route('/admin/alerts')
@role_required(['Admin'])
def admin_alerts():
    alerts = SecurityAlert.query.order_by(SecurityAlert.created_at.desc()).all()
    return render_template('admin_alerts.html', alerts=alerts)

@app.route('/admin/audit')
@role_required(['Admin'])
def admin_audit():
    page = request.args.get('page', 1, type=int)
    audit_logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).paginate(
        page=page, per_page=50, error_out=False)
    return render_template('admin_audit.html', audit_logs=audit_logs)

@app.route('/admin/documents')
@role_required(['Admin'])
def admin_documents():
    documents = Document.query.order_by(Document.uploaded_at.desc()).all()
    return render_template('admin_documents.html', documents=documents)

@app.route('/admin/settings')
@role_required(['Admin'])
def admin_settings():
    configs = SystemConfig.query.all()
    return render_template('admin_settings.html', configs=configs)

@app.route('/admin/update_threshold', methods=['POST'])
@role_required(['Admin'])
def update_threshold():
    threshold = float(request.form['threshold'])
    config = SystemConfig.query.filter_by(key='similarity_threshold').first()
    
    if config:
        config.value = str(threshold)
    else:
        config = SystemConfig(
            key='similarity_threshold',
            value=str(threshold),
            description='Similarity threshold for document spoof detection'
        )
        db.session.add(config)
    
    db.session.commit()
    log_action('threshold_updated', 'system', None, f'New threshold: {threshold}%')
    
    flash(f'Similarity threshold updated to {threshold}%', 'success')
    return redirect(url_for('admin_settings'))

@app.route('/admin/simulate_bypass')
@role_required(['Admin'])
def simulate_network_bypass():
    time.sleep(2)
    create_security_alert(
        'network_bypass',
        '⚠ Possible Network Bypass / Interception Detected',
        'Simulated detection of potential MITM attack or document interception. This is a demonstration of the security monitoring system.',
        severity='critical'
    )
    log_action('network_bypass_simulated', 'system', None, 'Simulated network bypass detection triggered')
    return jsonify({
        'success': True,
        'message': 'Network bypass simulation completed. Check security alerts for details.'
    })

@app.route('/resolve_alert/<int:alert_id>')
@role_required(['Admin'])
def resolve_alert(alert_id):
    alert = SecurityAlert.query.get_or_404(alert_id)
    alert.is_resolved = True
    alert.resolved_by = current_user.id
    alert.resolved_at = datetime.utcnow()
    
    db.session.commit()
    log_action('alert_resolved', 'alert', alert_id)
    
    flash('Security alert resolved', 'success')
    return redirect(url_for('admin_alerts'))

@app.route('/api/stats')
@role_required(['Admin'])
def api_stats():
    stats = {
        'total_documents': Document.query.count(),
        'pending_verification': Document.query.filter_by(status='pending_verification').count(),
        'awaiting_approval': Document.query.filter_by(status='awaiting_approval').count(),
        'approved': Document.query.filter_by(status='approved').count(),
        'rejected': Document.query.filter_by(status='rejected').count(),
        'flagged_documents': Document.query.filter_by(is_flagged=True).count(),
        'active_alerts': SecurityAlert.query.filter_by(is_resolved=False).count(),
        'total_users': User.query.count()
    }
    return jsonify(stats)

# MITM simulation route
@app.route('/simulate_mitm')
@login_required
def simulate_mitm():
    allowed_roles = ['Admin', 'CEO', 'Review Manager', 'Designer']
    if current_user.role not in allowed_roles:
        flash('Access denied. Insufficient permissions.', 'error')
        return redirect(url_for('dashboard'))
    return render_template('mitm_demo.html')

def create_default_users():
    users = [
        {'username': 'designer1', 'email': 'designer@securedoc.com', 'password': 'designer123', 'role': 'Designer'},
        {'username': 'reviewer1', 'email': 'reviewer@securedoc.com', 'password': 'reviewer123', 'role': 'Review Manager'},
        {'username': 'ceo1', 'email': 'ceo@securedoc.com', 'password': 'ceo123', 'role': 'CEO'},
        {'username': 'admin1', 'email': 'admin@securedoc.com', 'password': 'admin123', 'role': 'Admin'}
    ]
    for user_data in users:
        if not User.query.filter_by(username=user_data['username']).first():
            user = User(
                username=user_data['username'],
                email=user_data['email'],
                password_hash=generate_password_hash(user_data['password']),
                role=user_data['role']
            )
            db.session.add(user)
    if not SystemConfig.query.filter_by(key='similarity_threshold').first():
        config = SystemConfig(
            key='similarity_threshold',
            value='75.0',
            description='Similarity threshold for document spoof detection'
        )
        db.session.add(config)
    db.session.commit()

def create_reference_document():
    reference_content = """
    CONFIDENTIAL LEGAL DOCUMENT
    
    This is a protected reference document used for security comparison.
    It contains sensitive legal information that should not be replicated
    or spoofed in any uploaded documents.
    
    Any document showing high similarity to this reference may indicate
    potential security threats or unauthorized document duplication.
    
    Document Classification: CONFIDENTIAL
    Security Level: HIGH
    Reference ID: REF-001-SECURE
    """
    ref_path = os.path.join(app.config['REFERENCE_FOLDER'], 'secret.txt')
    if not os.path.exists(ref_path):
        with open(ref_path, 'w') as f:
            f.write(reference_content)

def start_app(app):
    app.run(debug=True, host='0.0.0.0', port=5000)

if __name__ == "__main__":
    start_app(app)




