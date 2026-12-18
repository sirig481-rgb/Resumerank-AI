# ResumeRank AI — AI-Based Resume Ranking & Candidate Filtering Platform

A full-stack **Python Flask + Boto3** web application that automates resume parsing, technical skill extraction, AI candidate ranking, interactive filtering, upload history tracking, and recruiter notifications using **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM**, and **Amazon EC2**.

## Folder Structure

- `app.py` — Complete Flask backend, AI resume scoring engine, JWT/bcrypt authentication, chatbot API, and Boto3 AWS integrations.
- `templates/` — All responsive HTML, CSS, and JavaScript frontend files (no separate `static/` folder):
  - `index.html` — Landing page, problem statement, objectives, and AWS architecture overview
  - `auth.html` — Recruiter login, registration, and 1-click demo login
  - `dashboard.html` — Resume uploader, ranked candidate leaderboard, multi-filter bar, job role creator, SNS manager, upload history, AWS diagnostics, and AI Recruiter Chatbot
  - `candidate_detail.html` — Candidate 100-point score breakdown, skill-gap analysis, and resume text preview
- `iam-policy.json` — Least-privilege IAM policy for EC2/IAM setup.
- `requirements.txt` — Python dependencies.
- `.env.example` — Environment configuration template.
- `DOCUMENTATION.md` — Full project documentation, manual DynamoDB AWS Console setup steps, SNS/IAM instructions, and EC2 deployment guide.

## Quick Start

1. **Install dependencies**:
   ```bash
   python -m venv venv
   # Windows: .\venv\Scripts\Activate.ps1
   # Linux/macOS: source venv/bin/activate
   pip install -r requirements.txt
   ```
2. **Configure environment**:
   ```bash
   cp .env.example .env
   ```
   Create the 4 DynamoDB tables (`ResumeRank_Users`, `ResumeRank_Jobs`, `ResumeRank_Candidates`, `ResumeRank_UploadHistory`) manually in the AWS Console using the steps in [DOCUMENTATION.md](./DOCUMENTATION.md), or set `LOCAL_DEMO_MODE=true` for offline evaluation.
3. **Run the application**:
   ```bash
   python app.py
   ```
4. Visit `http://127.0.0.1:5000`, click **Get Started / Demo Login**, and click **Load Sample Resumes** to explore the platform immediately.
