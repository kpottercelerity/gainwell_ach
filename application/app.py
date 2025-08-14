import os
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from dotenv import load_dotenv
import openai
import pandas as pd
import json
from werkzeug.utils import secure_filename
import uuid
import logging
import requests
from azure.storage.blob import BlobServiceClient, ContainerClient
from azure.core.exceptions import ResourceNotFoundError
import random
from deep_translator import GoogleTranslator
import fitz  # PyMuPDF
import re
import datetime
import time
from sqlalchemy.sql import text
from typing import Annotated
from typing_extensions import TypedDict
from langgraph.graph import StateGraph, START, END
from langgraph.graph.message import add_messages
from langchain_anthropic import ChatAnthropic

import anthropic

import time
import anthropic

################################################################
# App Set Up
################################################################
# Load environment variables from .env file
load_dotenv()

# Set OpenAI API key
OPENAI_API_KEY = os.environ.get('OPENAI_API_KEY')

# Setup Flask app
app = Flask(__name__)

# Configure logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

##########################################################################################################
# Database Set Up
##########################################################################################################
# Setup database
db_username = os.getenv("DB_USERNAME")
db_password = os.getenv("DB_PASSWORD")
database_name = "agentassistdatabase"
server = "agentassistserver.database.windows.net"
connection_string = f"mssql+pyodbc://{db_username}:{db_password}@{server}/{database_name}?driver=ODBC+Driver+18+for+SQL+Server&Connect Timeout=30"

app.config['SQLALCHEMY_DATABASE_URI'] = connection_string
db = SQLAlchemy(app)

##################################################################################################################################
##################################################################################################################################
# SQL Bot Langchain
##################################################################################################################################
##################################################################################################################################
from typing import Annotated
from typing_extensions import TypedDict
from langgraph.graph import StateGraph, START, END
from langgraph.graph.message import add_messages
import os
import re
from sqlalchemy.sql import text
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy

# Set Anthropic API Key
# Expect Anthropic API key to be provided via environment (never hardcode or print)
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
if not ANTHROPIC_API_KEY:
    raise RuntimeError("Missing ANTHROPIC_API_KEY in environment.")

# Print the API key for debugging (remove in production)
print("ANTHROPIC_API_KEY:", os.getenv("ANTHROPIC_API_KEY"))

# Define the State structure
class State(TypedDict):
    messages: Annotated[list, add_messages]

# Initialize the Language Model
from langchain_anthropic import ChatAnthropic
llm = ChatAnthropic(model="claude-3-5-sonnet-20240620")

####################################################################################################################################################
# Code Review Bot
####################################################################################################################################################
# File Upload Configuration
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'py'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Ensure the upload folder exists
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

def allowed_file(filename):
    """Check if uploaded file is a valid Python file."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

####################################################################################################################################################
# Coder module functions
####################################################################################################################################################
@app.route('/upload_code', methods=['POST'])
def upload_code():
    """Handle Python code file uploads."""
    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400

    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        return jsonify({'message': 'File uploaded successfully', 'file_path': file_path}), 200

    return jsonify({'error': 'Invalid file type. Only .py files allowed'}), 400

@app.route('/compile_code', methods=['POST'])
def compile_code():
    """Read and return the content of the uploaded Python file."""
    data = request.get_json()
    file_path = data.get('file_path')

    if not file_path or not os.path.exists(file_path):
        return jsonify({'error': 'File not found'}), 404

    try:
        with open(file_path, 'r') as file:
            code_content = file.read()
        return jsonify({'filename': os.path.basename(file_path), 'code': code_content}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    
@app.route('/review_code', methods=['POST'])
def review_code():
    """Review uploaded or generated code using OWASP security principles and AI."""
    data = request.get_json()
    code_content = data.get('code_content')

    if not code_content:
        return jsonify({'error': 'No code provided for security review.'}), 400

    try:
        # Detect programming language (basic heuristic)
        if "import " in code_content or "def " in code_content:
            language = "Python"
        elif "const " in code_content or "require(" in code_content:
            language = "JavaScript"
        else:
            language = "Unknown"

        security_issues = []

        # Security Checks for Python
        if language == "Python":
            if re.search(r'SECRET_KEY\s*=\s*[\'"]\w+', code_content):
                security_issues.append("🚨 **Hardcoded SECRET_KEY detected.** Use environment variables instead.")
            if re.search(r'execute\(["\']SELECT .* FROM', code_content, re.IGNORECASE):
                security_issues.append("⚠️ **Possible SQL Injection risk** – Use ORM instead of raw queries.")
            if "request.form[" in code_content and "validate_on_submit" not in code_content:
                security_issues.append("⚠️ **Input validation missing** – Ensure all form inputs are validated.")

        # Security Checks for JavaScript (Node.js)
        elif language == "JavaScript":
            if "jwt.sign" in code_content and "process.env." not in code_content:
                security_issues.append("🚨 **Hardcoded JWT secret detected.** Store secret keys in environment variables.")
            if "eval(" in code_content:
                security_issues.append("⚠️ **Use of eval() detected.** Avoid using `eval()` due to security risks.")
            if "app.use(express.json())" not in code_content:
                security_issues.append("⚠️ **Missing body-parser middleware.** Ensure request body parsing is properly configured.")

        # AI-Powered Code Review Prompt
        ai_prompt = f"""
        You are a {language} security expert. Analyze the following code for security vulnerabilities based on OWASP guidelines:

        ```{language.lower()}
        {code_content}
        ```

        Identify:
        - Authentication and access control issues.
        - SQL injection, XSS, and other security flaws.
        - Best practices for encryption and logging.

        Provide recommendations with OWASP compliance insights.
        """

        ai_response = llm.invoke([{"role": "system", "content": f"You are a {language} security expert."},
                                  {"role": "user", "content": ai_prompt}])

        return jsonify({
            'language': language,
            'security_review': security_issues if security_issues else ["✅ No major security risks detected."],
            'ai_review': ai_response.content.strip()
        }), 200

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/generate_code', methods=['POST'])
def generate_code():
    """Handles code generation with additional user context."""
    data = request.get_json()
    prompt = data.get("prompt", "").strip()

    if not prompt:
        return jsonify({"error": "No prompt provided"}), 400

    anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
    client = anthropic.Anthropic(api_key=anthropic_api_key)

    try:
        response = client.messages.create(
            model="claude-3-opus-20240229",
            max_tokens=512,  # Adjusted for performance
            system="You are an AI coding assistant generating secure, optimized code.",
            messages=[{"role": "user", "content": prompt}]  # ✅ Uses full prompt with additional context
        )
        return jsonify({"response": response.content[0].text.strip()})

    except anthropic.AnthropicError:
        return jsonify({"error": "API Error. Try again later."}), 503

    
@app.route('/run_security_check', methods=['POST'])
def run_security_check():
    """Runs a security check on the provided code."""
    data = request.get_json()
    code_content = data.get("code", "").strip()

    if not code_content:
        return jsonify({"error": "No code provided"}), 400

    security_findings = []

    # Check for eval usage (JavaScript security risk)
    for line in code_content.split("\n"):
        if "eval(" in line:
            security_findings.append({
                "code_snippet": line.strip(),
                "issue": "⚠️ **Use of eval() detected.** Avoid using `eval()` due to security risks."
            })

    # Check for hardcoded JWT secret
    for line in code_content.split("\n"):
        if "jwt.sign" in line and "process.env." not in line:
            security_findings.append({
                "code_snippet": line.strip(),
                "issue": "🚨 **Hardcoded JWT secret detected.** Store secrets in environment variables."
            })

    # Check for exec() usage
    for line in code_content.split("\n"):
        if "exec(" in line:
            security_findings.append({
                "code_snippet": line.strip(),
                "issue": "⚠️ **Potential code execution vulnerability detected (exec()).** Use safe alternatives."
            })

    # If no issues found, return a success message
    if not security_findings:
        security_findings.append({
            "code_snippet": "✅ No major security risks detected.",
            "issue": "Your code passed basic security checks."
        })

    # 🔥 AI-Powered Code Review (only if needed)
    if len(security_findings) > 1:
        anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
        client = anthropic.Anthropic(api_key=anthropic_api_key)

        try:
            ai_response = client.messages.create(
                model="claude-3-opus-20240229",
                max_tokens=512,
                system="You are a security expert reviewing the following code.",
                messages=[{"role": "user", "content": f"Review the following code for security vulnerabilities:\n\n{code_content}"}]
            )
            security_findings.append({
                "code_snippet": "🔍 AI Review Summary",
                "issue": ai_response.content[0].text.strip()
            })

        except anthropic.AnthropicError:
            security_findings.append({
                "code_snippet": "⚠️ AI Review Failed",
                "issue": "The AI security review could not be completed. Try again later."
            })

    return jsonify({"security_review": security_findings})

@app.route('/recommend_updates', methods=['POST'])
def recommend_updates():
    """Provides recommended improvements for the code while keeping the original logic intact."""
    data = request.get_json()
    code_content = data.get("code", "").strip()
    detected_issues = data.get("detected_issues", [])

    if not code_content or not detected_issues:
        return jsonify({"error": "No code or detected issues provided"}), 400

    anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
    client = anthropic.Anthropic(api_key=anthropic_api_key)

    updated_code = code_content
    corrected_snippets = []

    for issue in detected_issues:
        issue_description = issue.get("issue", "")
        detected_snippet = issue.get("code_snippet", "")

        if not detected_snippet:
            continue

        # AI prompt to fix only the detected issue
        fix_prompt = f"""
        You are a security expert reviewing code. The following code snippet contains a specific security vulnerability. 
        Your task is to **apply the correct fix ONLY to the affected snippet**, without modifying any unrelated code.

        **Original Code Snippet:**
        ```{detected_snippet}```

        **Detected Issue:**
        {issue_description}

        **Instructions:**
        - Modify only the provided code snippet to correct the security issue.
        - Do not change or restructure unrelated code.
        - Maintain the original programming language and style.
        - Return ONLY the corrected code snippet. No explanations.

        **Provide the corrected snippet below:**
        """

        try:
            response = client.messages.create(
                model="claude-3-opus-20240229",
                max_tokens=512,
                system="You are an AI coding assistant specializing in security fixes.",
                messages=[{"role": "user", "content": fix_prompt}]
            )

            corrected_snippet = response.content[0].text.strip()

            if corrected_snippet:
                corrected_snippets.append({
                    "issue": issue_description,
                    "original_code": detected_snippet,
                    "corrected_code": corrected_snippet
                })
                # Replace the snippet in the full code
                updated_code = updated_code.replace(detected_snippet, corrected_snippet)

        except anthropic.AnthropicError:
            return jsonify({"error": "AI processing error. Try again later."}), 503

    return jsonify({
        "recommendations": corrected_snippets,
        "corrected_code": updated_code
    }), 200
    
####################################################################################################################################################
# Architect module functions
####################################################################################################################################################    
@app.route('/generate_prd', methods=['POST'])
def generate_prd():
    """Handles PRD generation using Anthropic's Claude model."""
    if 'files' not in request.files:
        return jsonify({"error": "No files uploaded"}), 400

    transcript_content = ""
    uploaded_files = request.files.getlist("files")
    reference_content = ""

    # Handle reference or template files
    if 'reference_files' in request.files:
        reference_files = request.files.getlist("reference_files")
        for file in reference_files:
            try:
                ref_data = file.read().decode("utf-8").strip()
                if ref_data:
                    reference_content += ref_data + "\n"
            except Exception:
                continue

    if not uploaded_files:
        return jsonify({"error": "No files provided"}), 400

    try:
        for file in uploaded_files:
            if file.filename.endswith(('.txt', '.csv', '.doc', '.xlsx')):
                try:
                    file_data = file.read().decode("utf-8").strip()
                    if file_data:
                        transcript_content += file_data + "\n"
                except Exception:
                    continue

        if not transcript_content.strip():
            return jsonify({"error": "Uploaded files are empty or unreadable."}), 400

        anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
        client = anthropic.Anthropic(api_key=anthropic_api_key)

        prompt = f"""
        Generate a detailed Product Requirement Document (PRD) based on the following materials:
        - Conversation Transcripts
        - Reference Templates or Vision Documents (if provided)

        Transcript Content:
        {transcript_content}

        Reference Material:
        {reference_content if reference_content else 'None'}
        """

        response = client.messages.create(
            model="claude-3-opus-20240229",
            max_tokens=2048,
            system="You are an AI assistant skilled in generating structured business documents.",
            messages=[{"role": "user", "content": prompt}]
        )

        generated_prd = response.content[0].text.strip()
        return jsonify({"prd_content": generated_prd})

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/upload_prd', methods=['POST'])
def upload_prd():
    """Handles PRD file uploads and returns its content."""
    if 'prd_file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['prd_file']

    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    file.save(file_path)

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            prd_content = f.read()
        return jsonify({"prd_content": prd_content})

    except Exception as e:
        return jsonify({"error": f"Error reading file: {str(e)}"}), 500
    
@app.route('/generate_backlog', methods=['POST'])
def generate_backlog():
    """Handles backlog generation from PRD content."""
    data = request.get_json()
    prd_text = data.get('prd_text', '').strip()

    if not prd_text:
        return jsonify({"error": "No PRD content provided"}), 400

    try:
        prompt = f"""
        Convert the following PRD into a structured backlog table. Use `|` as the column separator.
        
        **Table Format (with headers):**
        Epic/User Stories | Description | T-Shirt Size | Priority | MVP

        **Example Output Format:**
        User Registration | As a new user, I want to register, so that I can access the platform. | Medium | High | Yes
        Secure Login | As a user, I want secure authentication, so that my data is protected. | Small | High | Yes
        
        PRD:
        {prd_text}
        """

        anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
        client = anthropic.Anthropic(api_key=anthropic_api_key)

        response = client.messages.create(
            model="claude-3-opus-20240229",
            max_tokens=2048,
            system="You are an AI assistant that generates structured product backlogs. Always return structured output with `|` separators.",
            messages=[{"role": "user", "content": prompt}]
        )

        generated_backlog = response.content[0].text.strip()

        # Validate response: Ensure it follows table format
        if "|" not in generated_backlog:
            return jsonify({"error": "AI response not in expected table format"}), 500

        return jsonify({"backlog": generated_backlog})

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Store API Key securely in an environment variable
CODEALIKE_API_KEY = os.getenv("vivek.somani/90c3e5b3-e3ba-480e-b8c7-7a546d1164bf")

@app.route('/fetch_codealike_data', methods=['GET'])
def fetch_codealike_data():
    """Fetch Codealike productivity data from their API securely."""
    if not CODEALIKE_API_KEY:
        return jsonify({"error": "API key is missing"}), 500

    url = "https://api.codealike.com/v2/user/activities"
    headers = {"Authorization": f"Bearer {CODEALIKE_API_KEY}", "Accept": "application/json"}

    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()  # Raise error for bad responses (e.g., 401, 403)
        return jsonify(response.json())  # Forward the data to the frontend
    except requests.exceptions.RequestException as e:
        return jsonify({"error": str(e)}), 500
    
@app.route("/generate_ai_suggestions", methods=["POST"])
def generate_ai_suggestions():
    """Generate tailored suggestions to improve the PRD content using Claude."""
    data = request.get_json()
    prd_text = data.get("prd_text", "").strip()

    if not prd_text:
        return jsonify({"error": "No PRD content provided."}), 400

    try:
        anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
        client = anthropic.Anthropic(api_key=anthropic_api_key)

        prompt = f"""
Review the following Product Requirement Document (PRD) and suggest exactly 5 improvements to make it more actionable, clear, and aligned with agile practices.

DO NOT include introductory phrases or context.

Only return a list of 5 bullet-point suggestions. Each one should be:
- Concise (1 sentence)
- Specific
- Helpful to a product manager or engineering team

PRD:
\"\"\"
{prd_text}
\"\"\"
"""

        response = client.messages.create(
            model="claude-3-opus-20240229",
            max_tokens=512,
            system="You are a senior product strategist focused on clarity and delivery-readiness of PRDs.",
            messages=[{"role": "user", "content": prompt}]
        )

        raw_output = response.content[0].text.strip()

        # Extract clean bullet points
        suggestions = [line.lstrip("-•1234567890. ").strip()
                       for line in raw_output.split("\n")
                       if line.strip() and not line.lower().startswith("here")]

        return jsonify({"suggestions": suggestions})

    except Exception as e:
        return jsonify({"error": f"AI suggestion generation failed: {str(e)}"}), 500

####################################################################################################################################################
# Homepage
####################################################################################################################################################    
@app.route('/code_review_bot/')
def landing():
    return render_template('code_review_bot/index/landing.html')

####################################################################################################################################################
# Product owner UI routes
####################################################################################################################################################    
# Architect
@app.route('/code_review_bot/product_owner_generate_prd')
def product_owner_generate_prd():
    return render_template('code_review_bot/product_owner/architect/generate_prd.html')

@app.route('/code_review_bot/product_owner_backlog')
def product_owner_backlog():
    return render_template('code_review_bot/product_owner/architect/backlog.html')

# Coder
@app.route('/code_review_bot/product_owner_generate_code')
def product_owner_generate_code():
    return render_template('code_review_bot/product_owner/coder/generate_code.html')

@app.route('/code_review_bot/product_owner_security_check')
def product_owner_security_check():
    return render_template('code_review_bot/product_owner/coder/security_check.html')

@app.route('/code_review_bot/product_owner_security_check_direct')
def product_owner_security_check_direct():
    return render_template('code_review_bot/product_owner/coder/security_check_direct.html')

# Monitor
@app.route('/code_review_bot/product_owner_threat_tracker')
def product_owner_threat_tracker():
    return render_template('code_review_bot/product_owner/monitor/threat_tracker.html')

@app.route('/code_review_bot/product_owner_assessment_tool')
def product_owner_assessment_tool():
    return render_template('code_review_bot/product_owner/monitor/assessment_tool.html')

# Projects
@app.route('/code_review_bot/product_owner_projects')
def product_owner_projects():
    return render_template('code_review_bot/product_owner/projects/projects.html')

@app.route('/code_review_bot/product_owner_project_details.html')
def product_owner_project_details():
    project_name = request.args.get('name', 'Unknown Project')
    return render_template('code_review_bot/product_owner/projects/project_details.html', project_name=project_name)

# Custom pages
@app.route('/code_review_bot/product_owner_product_strategy')
def product_owner_product_strategy():
    return render_template('code_review_bot/product_owner/custom_pages/product_strategy.html')

@app.route('/code_review_bot/product_owner_backlog_management')
def product_owner_backlog_management():
    return render_template('code_review_bot/product_owner/custom_pages/backlog_management.html')

@app.route('/code_review_bot/product_owner_release_planning')
def product_owner_release_planning():
    return render_template('code_review_bot/product_owner/custom_pages/release_planning.html')

####################################################################################################################################################
# Enterprise_architect UI routes
####################################################################################################################################################    
# Architect
@app.route('/code_review_bot/enterprise_architect_generate_prd')
def enterprise_architect_generate_prd():
    return render_template('code_review_bot/enterprise_architect/architect/generate_prd.html')

@app.route('/code_review_bot/enterprise_architect_backlog')
def enterprise_architect_backlog():
    return render_template('code_review_bot/enterprise_architect/architect/backlog.html')

# Coder
@app.route('/code_review_bot/enterprise_architect_generate_code')
def enterprise_architect_generate_code():
    return render_template('code_review_bot/enterprise_architect/coder/generate_code.html')

@app.route('/code_review_bot/enterprise_architect_security_check')
def enterprise_architect_security_check():
    return render_template('code_review_bot/enterprise_architect/coder/security_check.html')

@app.route('/code_review_bot/enterprise_architect_security_check_direct')
def enterprise_architect_security_check_direct():
    return render_template('code_review_bot/enterprise_architect/coder/security_check_direct.html')

# Monitor
@app.route('/code_review_bot/enterprise_architect_threat_tracker')
def enterprise_architect_threat_tracker():
    return render_template('code_review_bot/enterprise_architect/monitor/threat_tracker.html')

@app.route('/code_review_bot/enterprise_architect_assessment_tool')
def enterprise_architect_assessment_tool():
    return render_template('code_review_bot/enterprise_architect/monitor/assessment_tool.html')

# Projects
@app.route('/code_review_bot/enterprise_architect_projects')
def enterprise_architect_projects():
    return render_template('code_review_bot/enterprise_architect/projects/projects.html')

@app.route('/code_review_bot/enterprise_architect_project_details.html')
def enterprise_architect_project_details():
    project_name = request.args.get('name', 'Unknown Project')
    return render_template('code_review_bot/enterprise_architect/projects/project_details.html', project_name=project_name)

# Custom pages
@app.route('/code_review_bot/enterprise_architect_enterprise_architecture')
def enterprise_architect_enterprise_architecture():
    return render_template('code_review_bot/enterprise_architect/custom_pages/enterprise_architecture.html')

@app.route('/code_review_bot/enterprise_architect_enterprise_settings')
def enterprise_architect_enterprise_settings():
    return render_template('code_review_bot/enterprise_architect/custom_pages/enterprise_settings.html')

@app.route('/code_review_bot/enterprise_architect_security_compliance')
def enterprise_architect_security_compliance():
    return render_template('code_review_bot/enterprise_architect/custom_pages/security_compliance.html')

####################################################################################################################################################
# Project architect UI routes
####################################################################################################################################################    
# Architect
@app.route('/code_review_bot/project_architect_generate_prd')
def project_architect_generate_prd():
    return render_template('code_review_bot/project_architect/architect/generate_prd.html')

@app.route('/code_review_bot/project_architect_backlog')
def project_architect_backlog():
    return render_template('code_review_bot/project_architect/architect/backlog.html')

# Coder
@app.route('/code_review_bot/project_architect_generate_code')
def project_architect_generate_code():
    return render_template('code_review_bot/project_architect/coder/generate_code.html')

@app.route('/code_review_bot/project_architect_security_check')
def project_architect_security_check():
    return render_template('code_review_bot/project_architect/coder/security_check.html')

@app.route('/code_review_bot/project_architect_security_check_direct')
def project_architect_security_check_direct():
    return render_template('code_review_bot/project_architect/coder/security_check_direct.html')

# Monitor
@app.route('/code_review_bot/project_architect_threat_tracker')
def project_architect_threat_tracker():
    return render_template('code_review_bot/project_architect/monitor/threat_tracker.html')

@app.route('/code_review_bot/project_architect_assessment_tool')
def project_architect_assessment_tool():
    return render_template('code_review_bot/project_architect/monitor/assessment_tool.html')

# Projects
@app.route('/code_review_bot/project_architect_projects')
def project_architect_projects():
    return render_template('code_review_bot/project_architect/projects/projects.html')

@app.route('/code_review_bot/project_architect_project_details.html')
def project_architect_project_details():
    project_name = request.args.get('name', 'Unknown Project')
    return render_template('code_review_bot/project_architect/projects/project_details.html', project_name=project_name)

# Custom pages
@app.route('/code_review_bot/project_architect_deployment_pipelines')
def project_architect_deployment_pipelines():
    return render_template('code_review_bot/project_architect/custom_pages/deployment_pipelines.html')

@app.route('/code_review_bot/project_architect_system_design')
def project_architect_system_design():
    return render_template('code_review_bot/project_architect/custom_pages/system_design.html')

@app.route('/code_review_bot/project_architect_performance_optimization')
def project_architect_performance_optimization():
    return render_template('code_review_bot/project_architect/custom_pages/performance_optimization.html')

####################################################################################################################################################
# UX Researcher/BA UI routes
####################################################################################################################################################    
# Architect
@app.route('/code_review_bot/ux_researcher_ba_generate_prd')
def ux_researcher_ba_generate_prd():
    return render_template('code_review_bot/ux_researcher_ba/architect/generate_prd.html')

@app.route('/code_review_bot/ux_researcher_ba_backlog')
def ux_researcher_ba_backlog():
    return render_template('code_review_bot/ux_researcher_ba/architect/backlog.html')

# Coder
@app.route('/code_review_bot/ux_researcher_ba_generate_code')
def ux_researcher_ba_generate_code():
    return render_template('code_review_bot/ux_researcher_ba/coder/generate_code.html')

@app.route('/code_review_bot/ux_researcher_ba_security_check')
def ux_researcher_ba_security_check():
    return render_template('code_review_bot/ux_researcher_ba/coder/security_check.html')

@app.route('/code_review_bot/ux_researcher_ba_security_check_direct')
def ux_researcher_ba_security_check_direct():
    return render_template('code_review_bot/ux_researcher_ba/coder/security_check_direct.html')

# Monitor
@app.route('/code_review_bot/ux_researcher_ba_threat_tracker')
def ux_researcher_ba_threat_tracker():
    return render_template('code_review_bot/ux_researcher_ba/monitor/threat_tracker.html')

@app.route('/code_review_bot/ux_researcher_ba_assessment_tool')
def ux_researcher_ba_assessment_tool():
    return render_template('code_review_bot/ux_researcher_ba/monitor/assessment_tool.html')

# Projects
@app.route('/code_review_bot/ux_researcher_ba_projects')
def ux_researcher_ba_projects():
    return render_template('code_review_bot/ux_researcher_ba/projects/projects.html')

@app.route('/code_review_bot/ux_researcher_ba_project_details.html')
def ux_researcher_ba_project_details():
    project_name = request.args.get('name', 'Unknown Project')
    return render_template('code_review_bot/ux_researcher_ba/projects/project_details.html', project_name=project_name)

# Custom pages
@app.route('/code_review_bot/ux_researcher_ba_user_research')
def ux_researcher_ba_user_research():
    return render_template('code_review_bot/ux_researcher_ba/custom_pages/user_research.html')

@app.route('/code_review_bot/ux_researcher_ba_data_analysis')
def ux_researcher_ba_data_analysis():
    return render_template('code_review_bot/ux_researcher_ba/custom_pages/data_analysis.html')

@app.route('/code_review_bot/ux_researcher_ba_a_b_testing')
def ux_researcher_ba_a_b_testing():
    return render_template('code_review_bot/ux_researcher_ba/custom_pages/a_b_testing.html')



# @app.route('/code_review_bot')
# def code_review_bot():
#     """Render the Code Review Bot UI."""
#     return render_template('code_review_bot/coder/code_review.html')

# @app.route('/code_review_bot/security_check')
# def security_check():
#     return render_template('code_review_bot/coder/security_check.html')

# @app.route('/code_review_bot/security_check_direct')
# def security_check_direct():
#     return render_template('code_review_bot/coder/security_check_direct.html')


    
    
# @app.route('/code_review_bot/member_portal')
# def member_portal():
#     return render_template('code_review_bot/member_portal.html')

# @app.route('/code_review_bot/monitor')
# def monitor():
#     return render_template('code_review_bot/monitor.html')

# @app.route('/code_review_bot/enterprise_settings')
# def enterprise_settings():
#     return render_template('code_review_bot/enterprise_settings.html')

# @app.route('/code_review_bot/productivity_zone')
# def productivity_zone():
#     return render_template('code_review_bot/productivity_zone.html')





# # Notifications Route
# @app.route('/code_review_bot/notifications', methods=['GET'])
# def get_notifications():
#     """Fetch recent notifications."""
#     notifications = [
#         {"message": "New project assigned: AI Review"},
#         {"message": "System update scheduled for tomorrow"},
#         {"message": "Your review request has been approved"},
#     ]
#     return jsonify(notifications), 200

# # Help Page Route
# @app.route('/code_review_bot/help')
# def help_page():
#     """Render the Help Page."""
#     return render_template('code_review_bot/help.html')


# ####################################################################################################################################################
# # Projects
# ####################################################################################################################################################    
# @app.route('/code_review_bot/projects')
# def projects():
#     return render_template('code_review_bot/projects/projects.html')

# @app.route('/code_review_bot/project_details.html')
# def project_details():
#     project_name = request.args.get('name', 'Unknown Project')
#     return render_template('code_review_bot/projects/project_details.html', project_name=project_name)

# ####################################################################################################################################################
# # Monitor
# ####################################################################################################################################################    
# @app.route('/code_review_bot/threat_tracker')
# def threat_tracker():
#     return render_template('code_review_bot/monitor/threat_tracker.html')

# @app.route('/code_review_bot/assessment_tool')
# def assessment_tool():
#     return render_template('code_review_bot/monitor/assessment_tool.html')

if __name__ == '__main__':
    app.logger.setLevel(logging.DEBUG)
    app.run(debug=True, host="0.0.0.0", port=8000)
