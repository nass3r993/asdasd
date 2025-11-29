from flask import Flask, render_template, render_template_string, request, jsonify, redirect, send_file, session, Response, flash
import sqlite3
import hashlib
import jwt
import time
import os
import csv
from datetime import datetime
import xml.etree.ElementTree as ET
from lxml import etree

app = Flask(__name__)
app.secret_key = 'task_manager_secret_key_2024'
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Session JWT secret (not exposed, used for authentication)
SESSION_JWT_SECRET = "LKe3(*#82lKJdklsdf"

# Weak JWT secret exposed in app.js (vulnerability - used for path traversal)
JWT_SECRET = "pass123"

# Database file path - use absolute path based on script location
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'task_manager.db')

# Database initialization
def init_db():
    # Create uploads directory
    os.makedirs('uploads', exist_ok=True)
    # Create exports directory for normal CSV exports
    os.makedirs('exports', exist_ok=True)
    
    # Connect to database (creates file if it doesn't exist)
    # Use check_same_thread=False for Flask compatibility
    # Add timeout to handle database locking issues
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10.0)
    # Enable WAL mode for better concurrency
    conn.execute('PRAGMA journal_mode=WAL')
    c = conn.cursor()
    
    # Users table
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE NOT NULL,
                  email TEXT UNIQUE NOT NULL,
                  password TEXT NOT NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Tasks table
    c.execute('''CREATE TABLE IF NOT EXISTS tasks
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER NOT NULL,
                  title TEXT NOT NULL,
                  description TEXT,
                  status TEXT DEFAULT 'pending',
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (user_id) REFERENCES users(id))''')
    
    # Login history table
    c.execute('''CREATE TABLE IF NOT EXISTS login_history
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER NOT NULL,
                  user_agent TEXT,
                  ip_address TEXT,
                  login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (user_id) REFERENCES users(id))''')
    
    # Files table
    c.execute('''CREATE TABLE IF NOT EXISTS files
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER NOT NULL,
                  task_id INTEGER,
                  filename TEXT NOT NULL,
                  filepath TEXT NOT NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (user_id) REFERENCES users(id),
                  FOREIGN KEY (task_id) REFERENCES tasks(id))''')
    
    conn.commit()
    conn.close()

def get_db():
    # Add timeout to handle database locking issues
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=20.0)
    conn.row_factory = sqlite3.Row
    # Enable WAL mode for better concurrency (allows multiple readers)
    try:
        conn.execute('PRAGMA journal_mode=WAL')
    except:
        pass  # WAL might not be available in all SQLite versions
    return conn

def get_user_id_from_token(token):
    try:
        payload = jwt.decode(token, SESSION_JWT_SECRET, algorithms=['HS256'])
        return payload.get('userId')
    except:
        return None

def require_auth():
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    if not token:
        token = session.get('token')
    if not token:
        return None
    return get_user_id_from_token(token)

# Routes
@app.route('/')
def index():
    # Show home page for unauthenticated users
    # If user has valid session token, redirect to dashboard
    try:
        token = session.get('token')
        if token:
            try:
                payload = jwt.decode(token, SESSION_JWT_SECRET, algorithms=['HS256'])
                if payload.get('userId'):
                    return redirect('/dashboard')
            except:
                # Invalid token, clear session and show home page
                session.pop('token', None)
    except:
        # Any error, just show home page
        pass
    
    return render_template('home.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    # If already logged in, redirect to dashboard
    try:
        token = session.get('token')
        if token:
            try:
                payload = jwt.decode(token, SESSION_JWT_SECRET, algorithms=['HS256'])
                if payload.get('userId'):
                    return redirect('/dashboard')
            except:
                session.pop('token', None)
    except:
        pass
    
    if request.method == 'POST':
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        conn = get_db()
        try:
            c = conn.cursor()
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            c.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password_hash))
            user = c.fetchone()
            
            if user:
                # Store login history with User-Agent (Self Stored XSS vulnerability)
                user_agent = request.headers.get('User-Agent', '')
                ip_address = request.remote_addr
                c.execute("INSERT INTO login_history (user_id, user_agent, ip_address) VALUES (?, ?, ?)",
                         (user['id'], user_agent, ip_address))
                conn.commit()
                
                # Generate JWT token
                payload = {
                    'userId': user['id'],
                    'username': user['username'],
                    'iat': int(time.time()),
                    'exp': int(time.time()) + 86400
                }
                token = jwt.encode(payload, SESSION_JWT_SECRET, algorithm='HS256')
                session['token'] = token
                return jsonify({'success': True, 'token': token})
            else:
                return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
        finally:
            conn.close()
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    # Clear session token
    session.pop('token', None)
    session.clear()
    # Redirect to home page
    return redirect('/')

@app.route('/register', methods=['GET', 'POST'])
def register():
    # If already logged in, redirect to dashboard
    try:
        token = session.get('token')
        if token:
            try:
                payload = jwt.decode(token, SESSION_JWT_SECRET, algorithms=['HS256'])
                if payload.get('userId'):
                    return redirect('/dashboard')
            except:
                session.pop('token', None)
    except:
        pass
    
    if request.method == 'POST':
        # Check if it's JSON request (API) or form request
        if request.is_json:
            data = request.get_json()
            username = data.get('username')
            email = data.get('email')
            password = data.get('password')
            
            conn = get_db()
            try:
                c = conn.cursor()
                password_hash = hashlib.sha256(password.encode()).hexdigest()
                
                try:
                    c.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                             (username, email, password_hash))
                    conn.commit()
                    return jsonify({'success': True, 'message': 'Registration successful'})
                except sqlite3.IntegrityError:
                    return jsonify({'success': False, 'message': 'Username or email already exists'}), 400
                except Exception as e:
                    conn.rollback()
                    return jsonify({'success': False, 'message': 'Registration failed'}), 500
            finally:
                conn.close()
        else:
            # Form submission
            username = request.form.get('username')
            email = request.form.get('email')
            password = request.form.get('password')
            
            conn = get_db()
            try:
                c = conn.cursor()
                # Check if username or email already exists
                c.execute("SELECT id FROM users WHERE username = ? OR email = ?", (username, email))
                existing_user = c.fetchone()
                if existing_user:
                    flash('Username or email already exists', 'error')
                    return render_template('register.html')
                
                password_hash = hashlib.sha256(password.encode()).hexdigest()
                c.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                         (username, email, password_hash))
                conn.commit()
                # Redirect to login page with success message
                flash('Registration successful! Please sign in.', 'success')
                return redirect('/login')
            except Exception as e:
                conn.rollback()
                flash('Registration failed. Please try again.', 'error')
                return render_template('register.html')
            finally:
                conn.close()
    
    return render_template('register.html')

@app.route('/dashboard')
def dashboard():
    user_id = require_auth()
    if not user_id:
        return redirect('/login')
    
    # Load tasks for server-side rendering (SSTI vulnerability)
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC", (user_id,))
    tasks_raw = [dict(row) for row in c.fetchall()]
    conn.close()
    
    # SSTI vulnerability: render task titles using render_template_string
    tasks = []
    for task in tasks_raw:
        task_copy = task.copy()
        # Render title with template engine - vulnerable to SSTI
        # Task title is directly inserted into template without sanitization
        try:
            title_template = task['title']
            rendered_title = render_template_string(title_template)
            task_copy['rendered_title'] = rendered_title
        except:
            # If template rendering fails, use original title
            task_copy['rendered_title'] = task['title']
        tasks.append(task_copy)
    
    # Generate JWT token with export file path for hidden input
    # Normal path: /uploads/{user_id}.csv
    # Attackers can craft their own JWT with path traversal like "../../../../../../etc/passwd"
    export_path = f'/uploads/{user_id}.csv'
    payload = {
        'path': export_path,
        'userId': user_id,
        'timestamp': int(time.time() * 1000),
        'iat': int(time.time()),
        'exp': int(time.time()) + 86400  # 24 hours
    }
    export_token = jwt.encode(payload, JWT_SECRET, algorithm='HS256')
    
    return render_template('dashboard.html', tasks=tasks, export_token=export_token)

@app.route('/api/tasks', methods=['GET'])
def get_tasks():
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC", (user_id,))
    tasks = [dict(row) for row in c.fetchall()]
    conn.close()
    
    return jsonify({'tasks': tasks})

@app.route('/api/tasks', methods=['POST'])
def create_task():
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    title = data.get('title', '')
    description = data.get('description', '')
    status = data.get('status', 'pending')
    
    conn = get_db()
    try:
        c = conn.cursor()
        c.execute("INSERT INTO tasks (user_id, title, description, status) VALUES (?, ?, ?, ?)",
                 (user_id, title, description, status))
        conn.commit()
        task_id = c.lastrowid
        return jsonify({'success': True, 'task': {'id': task_id}})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        conn.close()

@app.route('/api/tasks/<int:task_id>', methods=['PUT'])
def update_task(task_id):
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    title = data.get('title', '')
    description = data.get('description', '')
    status = data.get('status', 'pending')
    
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE tasks SET title = ?, description = ?, status = ? WHERE id = ? AND user_id = ?",
             (title, description, status, task_id, user_id))
    conn.commit()
    
    if c.rowcount == 0:
        conn.close()
        return jsonify({'error': 'Task not found'}), 404
    
    conn.close()
    return jsonify({'success': True})

@app.route('/api/tasks/<int:task_id>', methods=['DELETE'])
def delete_task(task_id):
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = get_db()
    c = conn.cursor()
    
    # First, verify the task exists and belongs to the user
    c.execute("SELECT id, user_id FROM tasks WHERE id = ?", (task_id,))
    task = c.fetchone()
    
    if not task:
        conn.close()
        return jsonify({'error': 'Task not found'}), 404
    
    # Security check: Verify task ownership
    if task['user_id'] != user_id:
        conn.close()
        return jsonify({'error': 'Access denied. This task does not belong to you.'}), 403
    
    # Only delete if ownership is confirmed
    c.execute("DELETE FROM tasks WHERE id = ? AND user_id = ?", (task_id, user_id))
    deleted_count = c.rowcount
    conn.commit()
    conn.close()
    
    if deleted_count == 0:
        return jsonify({'error': 'Failed to delete task'}), 500
    
    return jsonify({'success': True, 'message': 'Task deleted successfully'})

# SQL Injection vulnerability - Task Search
@app.route('/api/tasks/search', methods=['GET'])
def search_tasks():
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    query = request.args.get('q', '')
    
    # Validation: block space, OR, AND, and dash characters
    if ' ' in query:
        return jsonify({'error': 'Space ( ) is not allowed due to security concerns.'}), 400
    
    if '-' in query:
        return jsonify({'error': 'Dash (-) is not allowed due to security concerns.'}), 400
    
    query_lower = query.lower()
    if ' or ' in f' {query_lower} ' or query_lower.startswith('or ') or query_lower.endswith(' or'):
        return jsonify({'error': 'Keyword "OR" is not allowed due to security concerns.'}), 400
    
    if ' and ' in f' {query_lower} ' or query_lower.startswith('and ') or query_lower.endswith(' and'):
        return jsonify({'error': 'Keyword "AND" is not allowed due to security concerns.'}), 400
    
    conn = get_db()
    c = conn.cursor()
    
    # Vulnerable SQL query construction - no input validation or sanitization
    # Direct string interpolation allows SQL injection
    sql = f"SELECT * FROM tasks WHERE user_id = {user_id} AND (title LIKE '%{query}%' OR description LIKE '%{query}%')"
    
    try:
        c.execute(sql)
        tasks = [dict(row) for row in c.fetchall()]
    except Exception as e:
        conn.close()
        return jsonify({'error': 'Search failed'}), 500
    
    conn.close()
    return jsonify({'tasks': tasks})

# SSTI vulnerability - Task rendering
@app.route('/api/tasks/<int:task_id>/view', methods=['GET'])
def view_task(task_id):
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM tasks WHERE id = ? AND user_id = ?", (task_id, user_id))
    task = c.fetchone()
    conn.close()
    
    if not task:
        return jsonify({'error': 'Task not found'}), 404
    
    task_dict = dict(task)
    
    # SSTI vulnerability: task title is directly injected into template without sanitization
    # Using render_template_string which is vulnerable to SSTI
    template_str = f"""
    <div class="task-detail">
        <h2>{{{{ task.title }}}}</h2>
        <p>{{{{ task.description }}}}</p>
        <span class="status">{{{{ task.status }}}}</span>
    </div>
    """
    
    # Render with Flask's render_template_string - vulnerable to SSTI
    rendered = render_template_string(template_str, task=task_dict)
    
    return jsonify({'html': rendered, 'task': task_dict})

# Path Traversal via JWT - Export Tasks to CSV
@app.route('/api/tasks/export', methods=['POST'])
def export_tasks_csv():
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    file_path_token = data.get('path', '')
    
    if not file_path_token:
        return jsonify({'error': 'Path token required'}), 400
    
    try:
        # Decode JWT token (vulnerable to weak secret exposed in /static/js/app.js)
        # An attacker can craft their own JWT with malicious path using the exposed secret
        payload = jwt.decode(file_path_token, JWT_SECRET, algorithms=['HS256'])
        export_path = payload.get('path', '')
        
        if not export_path:
            return jsonify({'error': 'Path not found in token'}), 400
        
        # Path traversal vulnerability: path field is not sanitized
        # Attacker can use paths like "../../../../../../etc/passwd" or "../../../../../../windows/system32/config/sam"
        # The JWT secret "pass123" is exposed in /static/js/app.js, allowing attackers to sign their own tokens
        # Normal path: /uploads/{user_id}.csv -> resolves to {BASE_DIR}/uploads/{user_id}.csv
        # Path traversal: ../../../../../../etc/passwd -> resolves to /etc/passwd (on Linux)
        if export_path.startswith('/'):
            # Unix-style absolute path starting with /
            # On Windows, treat as relative to BASE_DIR; on Unix, use as absolute
            if os.name == 'nt':
                # Windows: convert /uploads/user.csv to uploads\user.csv relative to BASE_DIR
                resolved_path = os.path.abspath(os.path.join(BASE_DIR, export_path.lstrip('/').replace('/', os.sep)))
            else:
                # Unix: use absolute path directly
                resolved_path = export_path
        elif os.name == 'nt' and ':' in export_path:
            # Windows absolute path (C:\path)
            resolved_path = export_path
        else:
            # Relative path - resolve from BASE_DIR (allows path traversal with ../)
            resolved_path = os.path.abspath(os.path.join(BASE_DIR, export_path))
        
        # Path traversal vulnerability: path is not sanitized
        # Check if file exists, if not return error (for normal use case)
        # For path traversal attacks, attacker can read any file they have access to
        # Attacker can craft JWT with path like "../../../../../../etc/passwd" to read system files
        if not os.path.exists(resolved_path) or not os.path.isfile(resolved_path):
            return jsonify({'error': 'File not found'}), 404
        
        # Return the file for download
        # Vulnerable to path traversal - can read any file on the system
        return send_file(resolved_path, as_attachment=True, download_name='tasks.csv')
            
    except jwt.InvalidTokenError:
        return jsonify({'error': 'Invalid file path token'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Create CSV file for user (called when export is requested)
@app.route('/api/tasks/create-export', methods=['POST'])
def create_export_file():
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        # Create CSV file at /uploads/{user_id}.csv
        export_path = os.path.join(BASE_DIR, app.config['UPLOAD_FOLDER'], f'{user_id}.csv')
        
        # Get user's tasks
        conn = get_db()
        try:
            c = conn.cursor()
            c.execute("SELECT id, title, description, status, created_at FROM tasks WHERE user_id = ? ORDER BY created_at DESC", (user_id,))
            tasks = [dict(row) for row in c.fetchall()]
            
            # Create CSV content
            csv_rows = []
            csv_rows.append(['ID', 'Title', 'Description', 'Status', 'Created At'])
            for task in tasks:
                csv_rows.append([
                    task['id'],
                    task['title'],
                    task['description'] or '',
                    task['status'],
                    task['created_at']
                ])
            
            # Write CSV file
            with open(export_path, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                writer.writerows(csv_rows)
            
            return jsonify({
                'success': True,
                'message': 'Export file created successfully',
                'taskCount': len(tasks)
            })
        except Exception as e:
            return jsonify({'error': f'Export creation failed: {str(e)}'}), 500
        finally:
            conn.close()
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# XXE vulnerability - XML Import
@app.route('/api/import/xml', methods=['POST'])
def import_xml():
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    
    try:
        # Read file content
        content = file.read()
        
        # Check encoding
        encoding = 'utf-8'
        if b'encoding="UTF-7"' in content or b"encoding='UTF-7'" in content:
            encoding = 'utf-7'
        
        # Parse XML
        try:
            # Try to validate XML structure and block DOCTYPE/ENTITY for standard XML
            if encoding == 'utf-8':
                content_str = content.decode('utf-8')
                # Check for DOCTYPE and ENTITY in UTF-8
                if 'DOCTYPE' in content_str.upper() or 'ENTITY' in content_str.upper():
                    return jsonify({'error': 'Invalid XML structure'}), 400
                
                root = ET.fromstring(content)
            else:
                # UTF-7 encoding bypasses validation (XXE vulnerability)
                content_str = content.decode('utf-7')
                # Parse with lxml which processes external entities
                # No validation check for DOCTYPE/ENTITY in UTF-7
                parser = etree.XMLParser(resolve_entities=True, no_network=False)
                root = etree.fromstring(content_str.encode('utf-8'), parser=parser)
        except Exception as e:
            return jsonify({'error': f'XML parsing error: {str(e)}'}), 400
        
        # Extract tasks from XML
        tasks_imported = []
        conn = get_db()
        c = conn.cursor()
        
        # Collect all text content including external entities (XXE vulnerability)
        imported_content = []
        
        for task_elem in root.findall('.//task'):
            title = task_elem.find('title')
            description = task_elem.find('description')
            
            if title is not None:
                title_text = title.text or ''
                desc_text = description.text if description is not None else ''
                
                # Store content including external entity data
                imported_content.append(title_text)
                imported_content.append(desc_text)
                
                c.execute("INSERT INTO tasks (user_id, title, description, status) VALUES (?, ?, ?, ?)",
                         (user_id, title_text, desc_text, 'pending'))
                tasks_imported.append({'title': title_text, 'description': desc_text})
        
        conn.commit()
        conn.close()
        
        # Return imported content (may include external entity data)
        return jsonify({
            'success': True, 
            'tasks_imported': tasks_imported, 
            'count': len(tasks_imported),
            'content': ' '.join(imported_content)
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# IDOR vulnerability - Profile Update
@app.route('/api/profile/<hash_id>', methods=['PUT'])
def update_profile_put(hash_id):
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # Authorization check for PUT method
    user_hash = hashlib.sha1(str(user_id).encode()).hexdigest()
    if hash_id != user_hash:
        return jsonify({'error': 'Access denied'}), 403
    
    data = request.get_json()
    email = data.get('email', '')
    
    if not email:
        return jsonify({'error': 'Email is required'}), 400
    
    conn = get_db()
    try:
        c = conn.cursor()
        
        # Check if email is already in use by another user
        c.execute("SELECT id FROM users WHERE email = ? AND id != ?", (email, user_id))
        existing_user = c.fetchone()
        
        if existing_user:
            return jsonify({'error': 'Email is already in use by another user'}), 400
        
        # Update email if it's available
        c.execute("UPDATE users SET email = ? WHERE id = ?", (email, user_id))
        conn.commit()
        return jsonify({'success': True})
    finally:
        conn.close()

@app.route('/api/profile/<hash_id>', methods=['POST'])
def update_profile_post(hash_id):
    user_id = require_auth()
    if not user_id:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # IDOR vulnerability: POST method bypasses authorization check
    data = request.get_json()
    email = data.get('email', '')
    
    if not email:
        return jsonify({'error': 'Email is required'}), 400
    
    conn = get_db()
    try:
        c = conn.cursor()
        
        # Find user by hash - no authorization check (IDOR vulnerability)
        target_user_id = None
        for test_id in range(1, 1000):  # Check first 1000 user IDs
            test_hash = hashlib.sha1(str(test_id).encode()).hexdigest()
            if test_hash == hash_id:
                target_user_id = test_id
                break
        
        if not target_user_id:
            return jsonify({'error': 'User not found'}), 404
        
        # Check if email is already in use by another user
        c.execute("SELECT id FROM users WHERE email = ? AND id != ?", (email, target_user_id))
        existing_user = c.fetchone()
        
        if existing_user:
            return jsonify({'error': 'Email is already in use by another user'}), 400
        
        # Update email if it's available
        c.execute("UPDATE users SET email = ? WHERE id = ?", (email, target_user_id))
        conn.commit()
        return jsonify({'success': True})
    finally:
        conn.close()

# Open Redirect vulnerability - Support Redirect
@app.route('/api/support/redirect', methods=['GET'])
def support_redirect():
    # No authentication required - accessible from public pricing page
    redirect_url = request.args.get('redirect', '')
    
    # Open Redirect vulnerability: weak startsWith validation
    if redirect_url.startswith('https://forms.gle'):
        return redirect(redirect_url)
    else:
        return jsonify({'error': 'Invalid redirect URL'}), 400

@app.route('/create-task')
def create_task_page():
    user_id = require_auth()
    if not user_id:
        return redirect('/login')
    
    return render_template('create_task.html')

@app.route('/profile')
def profile_page():
    user_id = require_auth()
    if not user_id:
        return redirect('/login')
    
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = c.fetchone()
    conn.close()
    
    user_hash = hashlib.sha1(str(user_id).encode()).hexdigest()
    
    return render_template('profile.html', user=dict(user), user_hash=user_hash)

@app.route('/history')
def login_history():
    user_id = require_auth()
    if not user_id:
        return redirect('/login')
    
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM login_history WHERE user_id = ? ORDER BY login_time DESC LIMIT 50", (user_id,))
    history = [dict(row) for row in c.fetchall()]
    conn.close()
    
    return render_template('history.html', history=history)

@app.route('/import')
def import_page():
    user_id = require_auth()
    if not user_id:
        return redirect('/login')
    
    return render_template('import.html')

# Public pages
@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/features')
def features():
    return render_template('features.html')

@app.route('/pricing')
def pricing():
    return render_template('pricing.html')


@app.route('/faq')
def faq():
    return render_template('faq.html')


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5006, debug=False)

