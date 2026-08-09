import os
import hashlib
import shutil
import subprocess
import json
import queue
import threading
import uuid
from pathlib import Path
from flask import (
    Flask,
    request,
    jsonify,
    Response,
    stream_with_context,
    send_from_directory,
)
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

BASE_DIR = Path(__file__).parent
CONFIG_FILE = BASE_DIR / "config.json"
with open(CONFIG_FILE) as f:
    config = json.load(f)

GHIDRA_HEADLESS = config["ghidra_headless"]
PROJECTS_DIR = Path(config["ghidra_projects"])
TEMP_DIR = BASE_DIR / config.get("temp_folder", "temp")
TEMP_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR = BASE_DIR / config.get("cache_folder", "cache")
CACHE_DIR.mkdir(parents=True, exist_ok=True)
VTABLES_JSON = BASE_DIR / "brain" / "vtables.json"


def sha256_file(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


progress_queue = queue.Queue()


def progress_stream():
    @stream_with_context
    def generate():
        while True:
            try:
                msg = progress_queue.get(timeout=30)
                yield f"data: {msg}\n\n"
            except queue.Empty:
                yield f"data: heartbeat\n\n"

    return Response(generate(), mimetype="text/event-stream")


@app.route("/api/progress")
def progress():
    return progress_stream()


def push_progress(message):
    progress_queue.put(message)


current_analysis = {
    "functions": [],
    "strings": [],
    "vtables": [],
    "dataflows": [],
    "counts": {"functions": 0, "strings": 0, "vtables": 0, "dataflows": 0},
    "address_map": {},
}


def load_jsonl_from_cache(jsonl_path):
    functions, strings, vtables, dataflows = [], [], [], []
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            t = obj.get("type")
            if t == "function":
                functions.append(obj)
            elif t == "string":
                strings.append(obj)
            elif t == "vtable":
                vtables.append(obj)
            elif t == "data_flow":
                dataflows.append(obj)
    counts = {
        "functions": len(functions),
        "strings": len(strings),
        "vtables": len(vtables),
        "dataflows": len(dataflows),
    }
    current_analysis["functions"] = functions
    current_analysis["strings"] = strings
    current_analysis["vtables"] = vtables
    current_analysis["dataflows"] = dataflows
    current_analysis["counts"] = counts

    address_map = {}
    for func in functions:
        address_map[func["addr"]] = func["name"]
    for s in strings:
        content = s["content"]
        if len(content) > 40:
            content = content[:40] + "..."
        address_map[s["addr"]] = f'"{content}"'
    for vtable in vtables:
        address_map[vtable["addr"]] = vtable["name"]
    current_analysis["address_map"] = address_map

    return counts


def run_ghidra_analysis(uploaded_file_path):
    push_progress("Starting analysis...")
    file_hash = sha256_file(uploaded_file_path)
    original_name = os.path.basename(uploaded_file_path)

    cached_file = CACHE_DIR / f"{file_hash}.jsonl"
    if cached_file.exists() and cached_file.stat().st_size > 0:
        push_progress("Using cached analysis.")
        return str(cached_file)

    work_dir = TEMP_DIR / file_hash
    work_dir.mkdir(parents=True, exist_ok=True)
    temp_exe = work_dir / original_name
    shutil.copy2(uploaded_file_path, temp_exe)

    project_name = f"sfv_{file_hash[:12]}"
    PROJECTS_DIR.mkdir(parents=True, exist_ok=True)

    output_temp = CACHE_DIR / f"{file_hash}_temp.jsonl"
    output_final = CACHE_DIR / f"{file_hash}.jsonl"

    brain_dir = str(BASE_DIR / "brain")
    cmd = [
        GHIDRA_HEADLESS,
        str(PROJECTS_DIR),
        project_name,
        "-import",
        str(temp_exe),
        "-overwrite",
        "-scriptPath",
        str(BASE_DIR),
        "-postScript",
        str(BASE_DIR / "ExportSFV.java"),
        str(output_temp),
        brain_dir,
    ]
    if VTABLES_JSON.exists() and VTABLES_JSON.stat().st_size > 0:
        cmd.append(str(VTABLES_JSON))

    push_progress("Launching Ghidra...")
    process = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=str(BASE_DIR),
    )

    output_lines = []

    def read_output():
        for line in iter(process.stdout.readline, ""):
            if line:
                line = line.strip()
                output_lines.append(line)
                push_progress(line)
                print(f"[Ghidra] {line}")

    reader_thread = threading.Thread(target=read_output)
    reader_thread.start()

    try:
        return_code = process.wait(timeout=600)
    except subprocess.TimeoutExpired:
        process.kill()
        push_progress("ERROR: Ghidra analysis timed out (>10 min).")
        raise RuntimeError("Analysis timed out.")

    reader_thread.join(timeout=2)

    # Save permanent binary copy for on‑demand decompilation
    saved_exe = CACHE_DIR / f"{file_hash}_original.exe"
    try:
        shutil.copy2(str(temp_exe), str(saved_exe))
    except Exception:
        saved_exe = temp_exe

    try:
        temp_exe.unlink()
    except Exception:
        pass

    full_log = "\n".join(output_lines)

    if return_code != 0:
        push_progress(f"ERROR: Ghidra exited with code {return_code}.")
        push_progress(f"Last log:\n{full_log}")
        raise RuntimeError(
            f"Ghidra analysis failed (exit code {return_code}).\n\nFull log:\n{full_log}"
        )

    if not output_temp.exists() or output_temp.stat().st_size == 0:
        push_progress("ERROR: No output file produced.")
        raise RuntimeError("Analysis produced no data.")

    shutil.move(str(output_temp), str(output_final))

    # Store metadata for decompilation
    current_analysis["project_name"] = project_name
    current_analysis["binary_path"] = str(saved_exe)

    meta = {
        "project_name": project_name,
        "binary_path": str(saved_exe),
    }
    meta_path = CACHE_DIR / f"{file_hash}_meta.json"
    with open(meta_path, "w") as mf:
        json.dump(meta, mf)

    push_progress("Analysis complete. File cached.")
    return str(output_final)


@app.route("/")
def index():
    return send_from_directory(str(BASE_DIR), "index.html")


@app.route("/api/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded."}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"success": False, "error": "Empty filename."}), 400

    upload_path = TEMP_DIR / file.filename
    file.save(str(upload_path))

    file_hash = sha256_file(str(upload_path))

    try:
        cache_path = run_ghidra_analysis(str(upload_path))
        counts = load_jsonl_from_cache(cache_path)
        push_progress(
            f"Done: {counts['functions']} functions, {counts['strings']} strings, "
            f"{counts['vtables']} vtables, {counts['dataflows']} data‑flows."
        )
        return jsonify(
            {
                "success": True,
                "hash": os.path.basename(cache_path).replace(".jsonl", ""),
                "counts": counts,
                "message": (
                    f"Functions: {counts['functions']}, Strings: {counts['strings']}, "
                    f"Vtables: {counts['vtables']}, Data‑flows: {counts['dataflows']}"
                ),
            }
        )
    except Exception as e:
        push_progress(f"ERROR: {str(e)}")
        return jsonify({"success": False, "error": str(e)}), 500
    finally:
        try:
            upload_path.unlink()
        except Exception:
            pass


@app.route("/api/decompile/<addr>")
def decompile_function(addr):
    binary_path = current_analysis.get("binary_path")
    if not binary_path or not os.path.exists(binary_path):
        return (
            jsonify({"error": "Original binary not found. Please re‑upload the file."}),
            500,
        )

    temp_project = f"sfv_decomp_{uuid.uuid4().hex[:8]}"
    out_file = CACHE_DIR / f"decomp_{addr.replace('0x', '')}.txt"

    cmd = [
        GHIDRA_HEADLESS,
        str(PROJECTS_DIR),
        temp_project,
        "-import",
        binary_path,
        "-noanalysis",
        "-scriptPath",
        str(BASE_DIR),
        "-postScript",
        str(BASE_DIR / "DecompileOne.java"),
        addr,
        str(out_file),
    ]

    try:
        subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=45,
            cwd=str(BASE_DIR),
        )
        if out_file.exists():
            content = out_file.read_text(encoding="utf-8").strip()
            out_file.unlink()
            if content.startswith("ERROR:"):
                return jsonify({"error": content}), 500
            return jsonify({"c_code": content})
        else:
            return jsonify({"error": "Decompilation produced no output file."}), 500
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Decompilation timed out (45s)."}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        try:
            proj_dir = PROJECTS_DIR / temp_project
            if proj_dir.exists():
                shutil.rmtree(proj_dir, ignore_errors=True)
        except:
            pass


@app.route("/api/load", methods=["POST"])
def load_cache():
    data = request.get_json()
    if not data or "hash" not in data:
        return jsonify({"success": False, "error": "Missing 'hash' parameter."}), 400
    file_hash = data["hash"]
    cache_path = CACHE_DIR / f"{file_hash}.jsonl"
    if not cache_path.exists():
        return jsonify({"success": False, "error": "Cache file not found."}), 404
    try:
        counts = load_jsonl_from_cache(str(cache_path))
        return jsonify({"success": True, "counts": counts})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/functions")
def get_functions():
    return jsonify(current_analysis["functions"])


@app.route("/api/strings")
def get_strings():
    return jsonify(current_analysis["strings"])


@app.route("/api/vtables")
def get_vtables():
    return jsonify(current_analysis["vtables"])


@app.route("/api/dataflows")
def get_dataflows():
    return jsonify(current_analysis["dataflows"])


@app.route("/api/function/<addr>")
def get_function_detail(addr):
    for func in current_analysis["functions"]:
        if func.get("addr") == addr:
            return jsonify(func)
    return jsonify({"error": "Function not found"}), 404


@app.route("/api/addressmap")
def get_address_map():
    return jsonify(current_analysis.get("address_map", {}))


if __name__ == "__main__":
    PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    app.run(debug=True, threaded=True)
