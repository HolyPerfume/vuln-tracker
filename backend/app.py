from flask import Flask, jsonify, request, Response
import io, csv
import sqlite3
from datetime import datetime
import os
import json
import uuid
from werkzeug.utils import secure_filename
from flask_cors import CORS


app = Flask(__name__)
CORS(app)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)
STORAGE_DIR = os.path.join(PROJECT_ROOT, "storage")
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024

DB_NAME = os.path.join(STORAGE_DIR, "database", "projects.db")
vul_DB = os.path.join(STORAGE_DIR, "database", "vul.db")
UPLOAD_FOLDER = os.path.join(STORAGE_DIR, "uploads")
vul_UPLOAD_FOLDER = os.path.join(STORAGE_DIR, "vul_uploads")

os.makedirs(os.path.join(STORAGE_DIR, "database"), exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(vul_UPLOAD_FOLDER, exist_ok=True)




def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            upload_date TEXT NOT NULL,
            filename TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def init_vul_db():
    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    # Migrate: add public_id column if missing
    cursor.execute("PRAGMA table_info(vul_projects)")
    columns = [row[1] for row in cursor.fetchall()]
    if "public_id" not in columns:
        cursor.execute("DROP TABLE IF EXISTS vul_projects")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vul_projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            public_id TEXT UNIQUE NOT NULL,
            name TEXT,
            file_path TEXT,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()


init_vul_db()

@app.route("/upload", methods=["POST"])
def upload_file():
    # FIX: guard order — check file exists before accessing request.files["file"]
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file provided"}), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({"success": False, "error": "No file selected"}), 400

    if file.content_length and file.content_length > 1 * 1024 * 1024:
        return jsonify({"error": "File too large (max 1MB for parser/compare)"}), 400

    if not file.filename.lower().endswith(".json"):
        return jsonify({"success": False, "error": "Only .json files allowed"}), 400

    try:
        json.load(file)
        file.seek(0)
    except Exception:
        return jsonify({"success": False, "error": "Invalid JSON format"}), 400

    original_filename = secure_filename(file.filename)
    unique_filename = f"{uuid.uuid4()}_{original_filename}"
    file_path = os.path.join(UPLOAD_FOLDER, unique_filename)
    file.save(file_path)

    project_name = request.form.get("project_name", original_filename)
    upload_date = datetime.utcnow().isoformat()

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO projects (name, upload_date, filename) VALUES (?, ?, ?)",
        (project_name, upload_date, unique_filename)
    )
    conn.commit()
    conn.close()

    return jsonify({"success": True})

@app.route("/projects")
def get_projects():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, upload_date, filename FROM projects")
    rows = cursor.fetchall()
    valid_projects = []
    for row in rows:
        project_id, name, upload_date, filename = row
        file_path = os.path.join(UPLOAD_FOLDER, filename)
        if os.path.exists(file_path):
            valid_projects.append({"id": project_id, "name": name, "upload_date": upload_date})
        else:
            cursor.execute("DELETE FROM projects WHERE id=?", (project_id,))
    conn.commit()
    conn.close()
    return jsonify(valid_projects)

def flatten_component(component):
    fields = {}
    for key, value in component.items():
        if key == "properties":
            prop_names = [p["name"] for p in value if "name" in p]
            fields["properties.names"] = ", ".join(prop_names)
            continue
        if isinstance(value, dict):
            for k, v in value.items():
                fields[f"{key}.{k}"] = v
        elif isinstance(value, list):
            if key == "externalReferences":
                urls = [ref.get("url") for ref in value if "url" in ref]
                fields["externalReferences.url"] = ", ".join(urls)
            else:
                fields[key] = str(value)
        else:
            fields[key] = value
    return fields

@app.route("/project/<int:project_id>", methods=["GET"])
def load_project(project_id):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT filename FROM projects WHERE id=?", (project_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Project not found"}), 404
    file_path = os.path.join(UPLOAD_FOLDER, row[0])
    if not os.path.exists(file_path):
        return jsonify({"error": "File not found"}), 404
    with open(file_path, "r") as f:
        data = json.load(f)
    return jsonify(data)

@app.route("/compare", methods=["POST"])
def compare_projects():
    data = request.json
    id1 = data.get("id1")
    id2 = data.get("id2")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT filename FROM projects WHERE id=?", (id1,))
    row1 = cursor.fetchone()
    cursor.execute("SELECT filename FROM projects WHERE id=?", (id2,))
    row2 = cursor.fetchone()
    conn.close()
    if not row1 or not row2:
        return jsonify({"error": "Invalid project IDs"}), 400
    with open(os.path.join(UPLOAD_FOLDER, row1[0])) as f:
        json1 = json.load(f)
    with open(os.path.join(UPLOAD_FOLDER, row2[0])) as f:
        json2 = json.load(f)
    index1 = {c.get("name"): c for c in json1.get("components", [])}
    index2 = {c.get("name"): c for c in json2.get("components", [])}
    differences = []
    for name in set(index1.keys()).union(index2.keys()):
        comp1 = index1.get(name)
        comp2 = index2.get(name)
        if not comp1 or not comp2:
            differences.append({
                "component": name,
                "field": "missing",
                "file1": "Exists" if comp1 else "Missing",
                "file2": "Exists" if comp2 else "Missing"
            })
            continue
        flat1 = flatten_component(comp1)
        flat2 = flatten_component(comp2)
        for field in set(flat1.keys()).union(flat2.keys()):
            if flat1.get(field) != flat2.get(field):
                differences.append({
                    "component": name,
                    "field": field,
                    "file1": flat1.get(field),
                    "file2": flat2.get(field)
                })
    return jsonify(differences)

@app.route("/compare-vul", methods=["POST"])
def compare_vul():
    data = request.json
    id1 = data.get("id1")
    id2 = data.get("id2")
    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT file_path FROM vul_projects WHERE public_id=?", (id1,))
    row1 = cursor.fetchone()
    cursor.execute("SELECT file_path FROM vul_projects WHERE public_id=?", (id2,))
    row2 = cursor.fetchone()
    conn.close()
    if not row1 or not row2:
        return jsonify({"error": "Invalid project IDs"}), 400

    def extract_vulns(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        vulns = {}
        for result in data.get("Results", []):
            for v in result.get("Vulnerabilities", []) or []:
                key = (v.get("VulnerabilityID"), v.get("PkgName"))
                vulns[key] = {
                    "id":        v.get("VulnerabilityID"),
                    "package":   v.get("PkgName"),
                    "installed": v.get("InstalledVersion"),
                    "fixed":     v.get("FixedVersion"),
                    "status":    v.get("Status"),
                    "severity":  v.get("Severity") or "UNKNOWN",
                    "title":       v.get("Title") or "",
                    "description": v.get("Description") or "",
                }
        return vulns

    index1 = extract_vulns(row1[0])
    index2 = extract_vulns(row2[0])
    differences = []

    for key in set(index1) | set(index2):
        v1 = index1.get(key)
        v2 = index2.get(key)
        if not v1:
            differences.append({**v2, "change_type": "new"})
            continue
        if not v2:
            differences.append({**v1, "change_type": "resolved"})
            continue
        changed_fields = [
            f for f in ("severity", "status", "fixed", "installed")
            if v1.get(f) != v2.get(f)
        ]
        if changed_fields:
            differences.append({
                **v2,
                "change_type": "changed",
                "changed_fields": changed_fields,
                "file1_values": {f: v1.get(f) for f in changed_fields},
                "file2_values": {f: v2.get(f) for f in changed_fields}
            })

    return jsonify(differences)

@app.route("/vulnerabilities/<string:project_id>", methods=["GET"])
def get_vulnerabilities(project_id):
    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT file_path FROM vul_projects WHERE public_id=?", (project_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Project not found"}), 404
    with open(row[0], "r", encoding="utf-8") as f:
        data = json.load(f)
    vulnerabilities = []
    for result in data.get("Results", []):
        for v in result.get("Vulnerabilities", []) or []:
            vulnerabilities.append({
                "id":        v.get("VulnerabilityID"),
                "package":   v.get("PkgName"),
                "installed": v.get("InstalledVersion"),
                "fixed":     v.get("FixedVersion"),
                "status":    v.get("Status"),
                "severity":  v.get("Severity") or "UNKNOWN",
                "title":       v.get("Title") or "",        
                "description": v.get("Description") or ""   
            })
    return jsonify(vulnerabilities)


@app.route("/upload-vul", methods=["POST"])
def upload_vul():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "Empty filename"}), 400
    if not file.filename.lower().endswith(".json"):
        return jsonify({"error": "Only JSON files allowed"}), 400
    file.seek(0, os.SEEK_END)
    size = file.tell()
    file.seek(0)
    if size > 5 * 1024 * 1024:
        return jsonify({"error": "File too large (max 5MB)"}), 400
    file_uuid = str(uuid.uuid4())
    filename = file_uuid + "_" + secure_filename(file.filename)
    filepath = os.path.join(vul_UPLOAD_FOLDER, filename)
    file.save(filepath)
    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO vul_projects (public_id, name, file_path) VALUES (?, ?, ?)",
        (file_uuid, file.filename, filepath)
    )
    conn.commit()
    conn.close()
    return jsonify({"message": "Uploaded successfully"})

@app.route("/vul-projects", methods=["GET"])
def get_vul_projects():

    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT public_id, name, file_path FROM vul_projects")
    rows = cursor.fetchall()
    valid_projects = []
    for row in rows:
        public_id, name, file_path = row
        if os.path.exists(file_path):
            valid_projects.append({"id": public_id, "name": name})
        else:
            cursor.execute("DELETE FROM vul_projects WHERE public_id=?", (public_id,))
    conn.commit()
    conn.close()
    return jsonify(valid_projects)

@app.route("/get-references", methods=["GET"])
def get_references():
    project_id = request.args.get("id")  
    fmt = request.args.get("format", "txt")  
    if not project_id:
        return jsonify({"error": "Missing project id"}), 400
    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT file_path FROM vul_projects WHERE public_id=?", (project_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Project not found"}), 404

    with open(row[0], "r", encoding="utf-8") as f:
        data = json.load(f)

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["CVE ID", "Package", "Severity", "Reference URL"])
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []) or []:
                for ref in vuln.get("References", []) or []:
                    if ref:
                        writer.writerow([
                            vuln.get("VulnerabilityID"), vuln.get("PkgName"),
                            vuln.get("Severity"), ref.strip()
                        ])
        return Response(output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=references.csv"})
    else:
        unique_refs = set()
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []) or []:
                for ref in vuln.get("References", []) or []:
                    if ref: unique_refs.add(ref.strip())
        output = io.StringIO()
        output.write(f"# References — {len(unique_refs)} unique URLs\n\n")
        for ref in sorted(unique_refs):
            output.write(ref + "\n")
        return Response(output.getvalue(), mimetype="text/plain",
                        headers={"Content-Disposition": "attachment; filename=references.txt"})


@app.route("/get-references/count", methods=["GET"])
def get_references_count():
    project_id = request.args.get("id")  # UUID string
    if not project_id:
        return jsonify({"error": "Missing id"}), 400
    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT file_path FROM vul_projects WHERE public_id=?", (project_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Not found"}), 404
    with open(row[0], "r", encoding="utf-8") as f:
        data = json.load(f)
    refs = set()
    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []) or []:
            for ref in vuln.get("References", []) or []:
                if ref: refs.add(ref.strip())
    return jsonify({"count": len(refs)})

@app.route("/vul-project/<string:project_id>", methods=["DELETE"])
def delete_vul_project(project_id):
    conn = sqlite3.connect(vul_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT file_path FROM vul_projects WHERE public_id=?", (project_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Project not found"}), 404
    filepath = row[0]
    cursor.execute("DELETE FROM vul_projects WHERE public_id=?", (project_id,))
    conn.commit()
    conn.close()
    if os.path.exists(filepath):
        os.remove(filepath)
    return jsonify({"status": "deleted"})

@app.route("/project/<int:project_id>", methods=["DELETE"])
def delete_project(project_id):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT filename FROM projects WHERE id=?", (project_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Project not found"}), 404
    filename = row[0]
    file_path = os.path.join(UPLOAD_FOLDER, filename)
    cursor.execute("DELETE FROM projects WHERE id=?", (project_id,))
    conn.commit()
    conn.close()
    if os.path.exists(file_path):
        os.remove(file_path)
    return jsonify({"status": "deleted"})

if __name__ == "__main__":
    init_db()
    app.run(debug=True)