# AI-Based Resume Ranking and Candidate Filtering Platform

## 1. Project Overview

The **AI-Based Resume Ranking and Candidate Filtering Platform** (`ResumeRank AI`) is a cloud-ready web application built with **Python Flask**, **Boto3**, and responsive **HTML/CSS/JavaScript** templates. It automates resume parsing, skill extraction, candidate scoring, filtering, upload audit tracking, and recruiter notifications using **Amazon Web Services (AWS)**:

- **Amazon DynamoDB** — Persistent NoSQL storage for users, job roles, ranked candidate profiles, and upload history.
- **Amazon SNS** — Real-time email notifications when high-scoring candidates are uploaded or shortlisted.
- **AWS IAM** — Least-privilege access control via IAM Policies, IAM Roles (EC2 Instance Profiles), and STS identity verification, paired with `bcrypt` password hashing and `JWT` authentication.
- **Amazon EC2** — Production web hosting with Gunicorn WSGI and a `/health` endpoint for instance/load-balancer monitoring.

---

## 2. Problem Statement

Recruiters frequently receive hundreds or thousands of resumes for technical openings. Screening resumes manually is slow, repetitive, inconsistent, and prone to human oversight. Many legacy hiring workflows also lack:
1. Automated extraction of skills, education, and experience from `.pdf`, `.docx`, and `.txt` resumes.
2. Transparent, objective candidate ranking against role-specific requirements.
3. Centralized, searchable candidate records and upload audit history.
4. Instant recruiter notifications for top-matching applicants and an interactive assistant to compare candidates quickly.

This platform solves these challenges by providing an end-to-end automated screening dashboard backed by AWS.

---

## 3. Detailed Objectives & Targeted Skills

| # | Objective | Implementation in Platform | Targeted Skills |
|---|-----------|---------------------------|-----------------|
| 1 | **Identify AWS Services in the Platform** | Integrates DynamoDB, SNS, IAM, and EC2 through Boto3 with a live AWS Diagnostics tab. | Cloud Architecture Principles, AWS Global Infrastructure, Problem Solving |
| 2 | **Explain the Resume Processing Flow** | Traces upload -> text extraction -> AI skill scoring -> DynamoDB persistence -> SNS alert -> Dashboard/Chatbot. | AWS Services, Networking Fundamentals, Compute, Storage & Database Services |
| 3 | **Implement Secure Authentication & Access** | `bcrypt` salted password hashing, HS256 `JWT` tokens (HTTP-only cookie + Bearer), and AWS IAM least-privilege policies. | AWS IAM, AWS Security Best Practices, Cloud Computing Concepts |
| 4 | **Analyze Resumes for Candidate Insights** | Boundary-aware skill taxonomy, experience/degree extraction, 100-point score breakdown, and skill-gap analysis. | Cloud Cost Management, Critical Thinking, Continuous Learning |
| 5 | **Evaluate Performance, Security & Reliability** | `/health` endpoint, DynamoDB pagination/error handling, graceful local JSON fallback, and IAM STS validation. | System Testing, Access Control Auditing, Reliability Engineering |
| 6 | **Build and Deploy on AWS** | Complete Flask + HTML/CSS/JS application ready for local testing and Amazon EC2 production deployment. | Full-Stack Python/Web Development, Gunicorn, EC2 Deployment |

---

## 4. System Architecture

```mermaid
flowchart LR
    U["Recruiter Browser (HTML/CSS/JS in templates/)"] -->|HTTPS / JWT Auth| EC2["Amazon EC2 (Gunicorn + Flask app.py)"]
    EC2 -->|Boto3 STS Check| IAM["AWS IAM Role / Instance Profile"]
    EC2 -->|Boto3 CRUD| DDB["Amazon DynamoDB (4 Tables)"]
    EC2 -->|Boto3 Publish/Subscribe| SNS["Amazon SNS (Recruiter Alerts)"]
```

### Folder Structure
All HTML, CSS, and JavaScript live inside `templates/` (with **no** `static/` folder), and all Python backend code lives inside `app.py`:

```text
resume/
├── app.py                   # Complete Flask backend, AI parser/ranker, & Boto3 AWS integrations
├── requirements.txt         # Python dependencies
├── .env.example             # Sample environment variables
├── iam-policy.json          # Least-privilege AWS IAM policy
├── README.md                # Quickstart guide
├── DOCUMENTATION.md         # Full documentation & AWS setup manual
└── templates/
    ├── index.html           # Landing page & architecture overview
    ├── auth.html            # Recruiter registration, login, & 1-click demo login
    ├── dashboard.html       # Upload, ranking leaderboard, filters, job roles, SNS, & AI Chatbot
    └── candidate_detail.html# Score breakdown, skill gap analysis, & resume text viewer
```

---

## 5. DynamoDB Database Design & Manual AWS Console Setup

### Table Schema Overview

| Table Name | Partition Key | Type | Purpose & Key Attributes |
|---|---|---|---|
| `ResumeRank_Users` | `email` | String (`S`) | Recruiter accounts (`full_name`, `password_hash`, `role`, `created_at`) |
| `ResumeRank_Jobs` | `job_id` | String (`S`) | Target job openings (`title`, `department`, `min_experience`, `required_skills`, `preferred_skills`, `description`) |
| `ResumeRank_Candidates` | `candidate_id` | String (`S`) | Parsed candidate evaluations (`candidate_name`, `candidate_email`, `experience_years`, `education`, `extracted_skills`, `matched_skills`, `missing_skills`, `score`, `score_breakdown`, `rank_tier`, `status`, `job_id`, `ai_summary`, `uploaded_at`) |
| `ResumeRank_UploadHistory` | `upload_id` | String (`S`) | Resume screening audit log (`candidate_id`, `candidate_name`, `filename`, `job_id`, `job_title`, `score`, `sns_notified`, `timestamp`) |

### Step-by-Step: Create DynamoDB Tables Manually in AWS Console

1. Sign in to the **AWS Management Console** and select your target region (e.g., `us-east-1` — must match `AWS_REGION` in `.env`).
2. Open **Amazon DynamoDB** and click **Tables** -> **Create table**.
3. Create each of the 4 tables below using **On-demand** capacity mode (recommended for beginners/free-tier flexibility):
   - **Table 1**:
     - Table name: `ResumeRank_Users`
     - Partition key: `email` (`String`)
     - Leave Sort key empty -> Click **Create table**.
   - **Table 2**:
     - Table name: `ResumeRank_Jobs`
     - Partition key: `job_id` (`String`)
     - Leave Sort key empty -> Click **Create table**.
   - **Table 3**:
     - Table name: `ResumeRank_Candidates`
     - Partition key: `candidate_id` (`String`)
     - Leave Sort key empty -> Click **Create table**.
   - **Table 4**:
     - Table name: `ResumeRank_UploadHistory`
     - Partition key: `upload_id` (`String`)
     - Leave Sort key empty -> Click **Create table**.
4. Wait until all 4 tables show status **Active**.
5. In `app.py`, `boto3.resource("dynamodb", region_name=AWS_REGION)` connects directly to these tables using the `DataStore` class (`put_item`, `get_item`, `scan`, `update_item`, `delete_item`).

---

## 6. Amazon SNS Setup (Recruiter Alerts)

1. Open **Amazon SNS** in the AWS Console -> **Topics** -> **Create topic**.
2. Choose **Standard**, name it `ResumeRank-Alerts`, and click **Create topic**.
3. Copy the **Topic ARN** (e.g., `arn:aws:sns:us-east-1:123456789012:ResumeRank-Alerts`) and paste it into `.env` as `SNS_TOPIC_ARN`.
4. To receive alerts via email:
   - Either click **Create subscription** in the AWS Console (`Protocol: Email`, `Endpoint: your-email@example.com`), **or**
   - Subscribe directly from the Dashboard under **Upload History & Amazon SNS**.
5. Open the confirmation email from AWS and click **Confirm subscription**.
6. Now, whenever a candidate scores **75%+**, is marked **Shortlisted**, or when you click **SNS Alert**, `app.py` publishes an email notification via `sns_client.publish()`.

---

## 7. AWS IAM Setup (Least-Privilege Security)

Never hardcode AWS secret keys inside source code. Use an **IAM Role** on EC2 (or `aws configure` locally):

1. Open **AWS IAM** -> **Policies** -> **Create policy** -> **JSON**.
2. Paste the contents of [`iam-policy.json`](./iam-policy.json), which grants access strictly to the 4 `ResumeRank_*` DynamoDB tables, the `ResumeRank-Alerts` SNS topic, and `sts:GetCallerIdentity`.
3. Name the policy `ResumeRankAppPolicy` and create it.
4. Go to **IAM** -> **Roles** -> **Create role**:
   - Trusted entity: **AWS service** -> Use case: **EC2**.
   - Attach `ResumeRankAppPolicy`.
   - Name the role `ResumeRankEC2Role` and create it.
5. Attach `ResumeRankEC2Role` to your EC2 instance (Actions -> Security -> Modify IAM role).

---

## 8. Amazon EC2 Deployment Guide

1. **Launch EC2 Instance**:
   - AMI: **Ubuntu Server 24.04 LTS** or **Amazon Linux 2023** (`t2.micro` or `t3.micro`).
   - Security Group inbound rules:
     - `SSH` (Port `22`) from Your IP
     - `Custom TCP` (Port `5000`) or `HTTP` (Port `80`) from `0.0.0.0/0`
   - Advanced details -> **IAM instance profile**: select `ResumeRankEC2Role`.

2. **Install Dependencies on EC2**:
   ```bash
   sudo apt update && sudo apt install -y python3 python3-pip python3-venv
   # On Amazon Linux 2023 use: sudo dnf install -y python3 python3-pip
   cd /home/ubuntu/resume
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Configure Environment**:
   ```bash
   cp .env.example .env
   nano .env
   # Set JWT_SECRET_KEY, AWS_REGION, and SNS_TOPIC_ARN
   # Leave AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY blank so Boto3 uses the EC2 IAM Role!
   ```

4. **Run in Production with Gunicorn**:
   ```bash
   gunicorn -w 2 -b 0.0.0.0:5000 app:app
   ```
   Verify health at `http://<EC2-PUBLIC-IP>:5000/health`.

5. **Optional: Keep Running with `systemd`**:
   Create `/etc/systemd/system/resumerank.service`:
   ```ini
   [Unit]
   Description=ResumeRank AI Flask App
   After=network.target

   [Service]
   User=ubuntu
   WorkingDirectory=/home/ubuntu/resume
   EnvironmentFile=/home/ubuntu/resume/.env
   ExecStart=/home/ubuntu/resume/venv/bin/gunicorn -w 2 -b 0.0.0.0:5000 app:app
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```
   Enable and start:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now resumerank
   ```

---

## 9. Local Development Quickstart

```bash
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# macOS/Linux:
# source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
python app.py
```

Open `http://127.0.0.1:5000` in your browser.
- If AWS credentials are configured (`aws configure`) and the 4 DynamoDB tables exist, `app.py` automatically uses **Live AWS DynamoDB**.
- If you want to test offline before creating AWS resources, set `LOCAL_DEMO_MODE=true` in `.env` (or let the automatic fallback save to `local_db.json`).

---

## 10. Key API Endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | EC2 / ALB health check |
| `POST` | `/api/auth/register` | Public | Register recruiter (`bcrypt` + `JWT`) |
| `POST` | `/api/auth/login` | Public | Authenticate & receive `JWT` cookie/token |
| `POST` | `/api/auth/demo` | Public | One-click demo recruiter login |
| `GET` / `POST` | `/api/jobs` | JWT | List or create target job roles |
| `POST` | `/api/resumes/upload` | JWT | Parse `.pdf`/`.docx`/`.txt`/text, score candidate, save to DynamoDB & alert SNS |
| `POST` | `/api/resumes/seed-demo` | JWT | Load 5 sample candidate resumes |
| `GET` | `/api/candidates` | JWT | Ranked & filtered candidate list (`job_id`, `min_score`, `skill`, `status`, `search`) |
| `GET` / `PATCH` / `DELETE` | `/api/candidates/<id>` | JWT | Inspect breakdown, update status (+ SNS alert), or remove |
| `GET` | `/api/history` | JWT | Upload audit trail from `ResumeRank_UploadHistory` |
| `POST` | `/api/sns/notify` & `/api/sns/subscribe` | JWT | Trigger Amazon SNS alerts & subscribe emails |
| `POST` | `/api/chatbot` | JWT | Interactive AI recruiter assistant |
| `GET` | `/api/aws/status` | JWT | Inspect IAM caller identity, DynamoDB tables, SNS, & EC2 host |
