# PROJECT_DOCUMENTATION.md — Complete Project Documentation

**Project:** JobFit Analyzer (Automated Resume Parser)  
**Repository:** `Automated-Resume-Parser-`  
**Document Purpose:** Unified Business, Technical, and Engineering Reference grounded strictly in the repository source code, templates, configuration, assets, and Git history.

---

## Table of Contents

- **Part A — Project Understanding (Non-Technical & Business)**
  1. [Project Overview](#1-project-overview)
  2. [Problem Statement](#2-problem-statement)
  3. [Project Objectives](#3-project-objectives)
  4. [Proposed Solution](#4-proposed-solution)
  5. [Target Users and Stakeholders](#5-target-users-and-stakeholders)
  6. [Features and Functionalities](#6-features-and-functionalities)
  7. [Complete User Journey and Workflows](#7-complete-user-journey-and-workflows)
  8. [Real-World Use Cases](#8-real-world-use-cases)
- **Part B — Technical Understanding (Developers & Architects)**
  9. [Technology Stack](#9-technology-stack)
  10. [System Architecture](#10-system-architecture)
  11. [Project Directory Structure](#11-project-directory-structure)
  12. [Backend Implementation](#12-backend-implementation)
  13. [Frontend Implementation](#13-frontend-implementation)
  14. [Database Design](#14-database-design)
  15. [API and Route Documentation](#15-api-and-route-documentation)
  16. [Authentication and Authorization](#16-authentication-and-authorization)
  17. [Complete Data Flow](#17-complete-data-flow)
- **Part C — Technical Depth, Operations, and Maintenance (Advanced)**
  18. [Algorithms, Concepts, and Design Patterns](#18-algorithms-concepts-and-design-patterns)
  19. [Security, Testing, Deployment, and Configuration](#19-security-testing-deployment-and-configuration)
  20. [Limitations, Future Scope, and Troubleshooting](#20-limitations-future-scope-and-troubleshooting)
- **Supporting Reference Sections**
  - [Glossary](#glossary)
  - [Version History](#version-history)
  - [References](#references)
  - [Credits and Contributors](#credits-and-contributors)
  - [Documentation Completeness Checklist](#documentation-completeness-checklist)

---

# Part A — Project Understanding

## 1. Project Overview

| Attribute | Details |
| :--- | :--- |
| **Project Name** | **JobFit Analyzer** (repository title: **Automated Resume Parser**) |
| **Project Tagline** | *"Transform Your Hiring Process with Intelligence"* / *"AI-Powered Resume Parsing"* |
| **Category / Domain** | HR Tech / Recruitment Automation / Natural Language Processing (NLP) Web Application |
| **Current Status** | **Local Development / Academic & Prototype Stage** (runs via Flask built-in `debug=True` server; no production WSGI config, automated test suite, or container deployment files present) |

### One-Paragraph Summary
JobFit Analyzer is a web-based recruitment screening tool built with Python and Flask that automatically reads uploaded candidate resumes (`.pdf` and `.docx`), fetches a live job posting from a user-supplied URL, extracts key candidate attributes (name, contact details, skills, education, projects, and experience), measures how closely each candidate matches the job description using NLP text similarity and skill-overlap metrics, and displays interactive web cards along with downloadable/viewable pie and bar charts.

### Two-Level Explanation

#### Simple Explanation (For Non-Technical Readers)
Imagine a recruiter who receives dozens of resumes in PDF or Word format for a single open job posted on a website. Instead of opening every file one by one and manually comparing each applicant's skills and education against the job listing, the recruiter logs into JobFit Analyzer, pastes the link to the job posting, and uploads all the resumes at once. Within seconds, the tool reads every resume, pulls out each candidate's contact info, skills, education, projects, and work history, highlights which skills from the job posting are missing, scores each candidate on how well they fit the role, and creates easy-to-read visual pie charts and comparison bar charts.

#### Technical Explanation (For Developers)
JobFit Analyzer is a monolithic server-rendered Flask application (`app.py`) backed by a MySQL database (`DAML`) for user account persistence and a standalone NLP/parsing module (`resume_parser.py`). Uploaded binary streams (`FileStorage`) are parsed in memory using `PyMuPDF` (`fitz`) and `python-docx`. Structured fields are extracted via regular expressions and NLTK English stopword filtering. Target job descriptions are scraped synchronously via `requests` and `BeautifulSoup`. Candidate-to-job matching computes TF-IDF (`TfidfVectorizer`) cosine similarity across education and skill vectors alongside token-level precision, recall, and F1 scores. Results are held in server-side module-level Python lists and rendered through Jinja2 templates with Tailwind CSS, Alpine.js, and server-generated static PNG charts produced by Matplotlib (`Agg` backend).

### What the Project Actually Does & Why It Is Useful
- **Extracts structured candidate profiles** from unstructured PDF and Word resumes without manual copy-pasting.
- **Scrapes job descriptions directly from a URL**, eliminating the need to manually reformat job requirements.
- **Quantifies candidate-job fit** with separate scores for Skills Match, Education Match, Overall Match, Precision, Recall, and F1, plus a missing-skills list.
- **Visualizes comparisons** across multiple candidates using per-candidate pie charts and a multi-candidate grouped bar chart.
- **Manages access** via registered user accounts (bcrypt-hashed passwords in MySQL) and a separate Admin Portal.

---

## 2. Problem Statement

### What Problem Exists?
Recruiters, HR teams, and hiring managers routinely receive large batches of resumes in varied layouts and file formats (PDF and Word documents) for a single job requisition. Manually reading every resume, locating key qualifications, and cross-referencing them against job requirements is slow, repetitive, and inconsistent.

### Who Faces This Problem?
- **HR Teams & Talent Acquisition Specialists** screening high volumes of applicants for open roles.
- **Small and Medium Businesses (SMBs)** without expensive enterprise Applicant Tracking Systems (ATS).
- **Hiring Managers & Technical Leads** trying to shortlist candidates quickly based on specific skills and educational background.
- **Job Seekers / Career Coaches** (secondary) wishing to check how well a resume aligns with a posted job description.

### How the Problem Is Currently Handled
- Manual visual scanning of individual PDF/DOCX files side-by-side with a browser tab showing the job posting.
- Ad-hoc keyword searching (`Ctrl+F`) inside documents.
- Maintaining manual spreadsheets to track candidate contact details, education, and perceived fit.

### Shortcomings of Existing Approaches
- **Time-consuming:** Reviewing dozens of resumes manually delays shortlisting.
- **Human error and fatigue:** Reviewers easily overlook skills or contact details buried in dense formatting.
- **Subjectivity:** Without a numerical score or consistent skill-gap check, comparing Candidate A against Candidate B is inconsistent.
- **Lack of visual comparison:** Raw documents do not provide side-by-side score charts across a candidate pool.

### Why a New Solution Is Necessary
An automated, lightweight web tool bridges the gap between manual screening and complex enterprise ATS suites by centralizing resume extraction, objective TF-IDF similarity scoring, missing-skill identification, and visual comparison into a single multi-file upload workflow.

---

## 3. Project Objectives

### Primary Objectives
1. **Automate Resume Information Extraction:** Parse `.pdf` and `.docx` resumes automatically to extract Name, Email, Phone, Education, Skills, Projects, and Experience (`resume_parser.py`).
2. **Automate Job Description Retrieval:** Fetch job posting content directly from a provided URL (`get_job_description` in `resume_parser.py`).
3. **Quantify Candidate-to-Job Fit:** Compute objective similarity percentages (Skills, Education, Overall) and information-retrieval metrics (Precision, Recall, F1) for every uploaded resume.
4. **Identify Skill Gaps:** Surface skills present in the job description that are missing from a candidate's resume (`find_non_matching_skills`).
5. **Provide Visual Decision Support:** Generate pie charts per candidate and a grouped bar chart across all candidates (`app.py`).

### Secondary Objectives
1. **Provide Controlled Access:** Implement user signup, login, and session management backed by MySQL (`users` table) with bcrypt password hashing.
2. **Provide Administrative Oversight:** Offer an Admin Login and Dashboard (`/admin_login`, `/dashboard`) to inspect registered users in the database.
3. **Deliver a Modern Responsive UI:** Present analytics and candidate profiles using clean card layouts, responsive grids, and clear navigation (`templates/*.html`).

---

## 4. Proposed Solution

### Overall Approach
JobFit Analyzer implements a **synchronous request-parse-score-visualize pipeline** inside a Flask web server:
1. **Authentication Gate:** Public visitors land on a marketing/product introduction page (`/introduction`) and authenticate via `/signup` and `/login` (or `/admin_login` for administrators).
2. **Batch Input Form:** Authenticated users submit one Job Description URL and one or more resume files (`.pdf` or `.docx`) on `/`.
3. **In-Memory Document Processing:** Each uploaded file stream is read into memory (never written to `uploads/`), converted to plain text, and parsed using section-aware regular expressions and keyword rules.
4. **NLP Scoring Engine:** The parsed education and skills text are normalized (lowercased, stripped of non-word characters, and filtered against NLTK English stopwords) and compared to the scraped job description using `TfidfVectorizer` + cosine similarity plus set-based Precision/Recall/F1 calculations.
5. **Chart & View Rendering:** Matplotlib generates static PNG charts in `static/`, and Flask stores parsed results in memory so the user can browse `/candidate_details`, `/similarity_score`, `/visualization_graph`, and `/similarity_bar_chart`.

### Functional & Non-Functional Requirements (Observed / Implied by Implementation)

| Type | Requirement | Current Implementation Status |
| :--- | :--- | :--- |
| **Functional** | User registration with duplicate-email check and login/logout | Implemented (`/signup`, `/login`, `/logout`) |
| **Functional** | Multi-file upload supporting `.pdf` and `.docx` resumes | Implemented (`/` POST handler; unsupported extensions skipped) |
| **Functional** | Scrape job description from a user-provided HTTP/HTTPS URL | Implemented (`get_job_description`) |
| **Functional** | Extract contact info, skills, education, projects, experience | Implemented (`parse_resume`) |
| **Functional** | Compute Skills, Education, Overall scores + Precision/Recall/F1 | Implemented (`calculate_similarity`) |
| **Functional** | Display per-candidate pie charts and cross-candidate bar chart | Implemented (`/visualization_graph`, `/similarity_bar_chart`) |
| **Functional** | Admin portal to view registered users | Partially implemented (view works; Edit/Delete/Pending Reviews UI buttons are unimplemented stubs) |
| **Non-Functional** | Password confidentiality at rest | Implemented via `Flask-Bcrypt` for regular users; **not** implemented for hardcoded admin credentials |
| **Non-Functional** | Headless chart rendering on servers without a display | Implemented via `matplotlib.use('Agg')` |
| **Non-Functional** | Multi-user isolation & persistence of analysis results | **Not implemented** (uses module-level global lists and fixed chart filenames) |

### Business Rules Observed in Code
1. Only logged-in users (`session['loggedin']` present) may access the `/` upload page; unauthenticated requests to `/` redirect to `/introduction`.
2. Duplicate email registration is blocked in `/signup` by checking `SELECT * FROM users WHERE email = %s` prior to insert.
3. Uploaded files whose extension (split on `.`, lowercased) is not `pdf` or `docx` are silently skipped (`app.py` lines 146–148).
4. Each new analysis submission on `/` clears all previous global results (`resume_details`, `similarity_scores`, `pie_chart_images`, `non_matching_skills_list`) before processing the new batch.
5. `overall_score` is computed strictly as the unweighted arithmetic mean `(skills_similarity + education_similarity) / 2` expressed as a percentage (`0–100`).
6. Admin access to `/dashboard` requires `session['admin_loggedin'] == True`.

---

## 5. Target Users and Stakeholders

Only the roles **actually implemented in the codebase** are documented below (there is no separate "Operator" role in this application):

| Role | Identity / Session Flag | Responsibilities & Actual Permissions |
| :--- | :--- | :--- |
| **Guest / Unauthenticated Visitor** | No active session | Can view the product landing page (`/introduction`), access `/signup`, `/login`, and `/admin_login`. *(Note: Due to missing auth decorators, `/candidate_details`, `/similarity_score`, `/visualization_graph`, and `/similarity_bar_chart` are technically reachable without a session if global data exists in memory.)* |
| **Registered User (Recruiter / Job Seeker)** | `session['loggedin'] = True` (stored in MySQL `users` table) | Logs in via `/login`, accesses the main upload workspace (`/`), submits a Job Description URL and one or more resumes, and reviews parsed candidate cards, non-matching skills, similarity metrics, pie charts, and bar charts. |
| **Administrator** | `session['admin_loggedin'] = True` (validated against hardcoded `ADMIN_USERNAME` / `ADMIN_PASSWORD` in `app.py`) | Logs in via `/admin_login` to access `/dashboard`, views total registered user counts and the table of registered users (`id`, `username`, `email`), and can navigate to `/candidate_details`. |

---

## 6. Features and Functionalities

### Classification Summary
- **Core Features:** Multi-Resume Parsing (PDF & DOCX), Job Description URL Scraping, Candidate Details View.
- **AI / NLP & ML Features:** Text Preprocessing & Stopword Removal, TF-IDF Vectorization & Cosine Similarity Scoring, Precision/Recall/F1 Evaluation, Non-Matching Skills Detection.
- **Automated Features:** Automated Pie Chart & Bar Chart Generation (`matplotlib`).
- **Supporting Features:** Product Introduction Landing Page, User Registration (with duplicate-email modal), User Login/Logout.
- **Administrative Features:** Admin Login, Admin Dashboard (registered user listing).

### Detailed Feature Breakdown

| # | Feature Name | Category | Access | Input | Processing Performed | Output | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Product Landing Page (`/introduction`)** | Supporting | Guest / Any | HTTP GET | Renders static showcase template with features, demo GIF/video, testimonials, and CTA to `/login` | HTML page (`introduction.html`) | External CDN images/video |
| 2 | **User Registration (`/signup`)** | Supporting | Guest | `username`, `email`, `password` | Checks MySQL `users` for existing `email`; if unique, hashes password with bcrypt and inserts row | Duplicate-email popup OR redirect to `/login` with flash message | MySQL (`DAML.users`), `Flask-Bcrypt` |
| 3 | **User Login & Logout (`/login`, `/logout`)** | Supporting | Guest / Registered User | `email`, `password` | Queries `users` by `email`, verifies bcrypt hash, populates Flask cookie session; `/logout` clears session keys | Redirect to `/` (on login) or `/login` (on logout) | MySQL (`DAML.users`), `Flask-Bcrypt`, Flask `session` |
| 4 | **Multi-Format Resume Parsing (`parse_resume`)** | Core | Registered User | Uploaded `.pdf` / `.docx` files | Reads binary stream via `fitz` (PDF) or `python-docx` (DOCX); runs regex extractors for Name, Email, Phone, Education, Skills, Projects, Experience | List of candidate dictionaries (`resume_details`) | `PyMuPDF`, `python-docx`, `re`, `nltk` |
| 5 | **Job Description Scraping (`get_job_description`)** | Core | Registered User | `job_url` string | Sends HTTP GET request, parses HTML with BeautifulSoup, extracts `.jobDescriptionText` or falls back to all page text | Plain-text `job_description` string | `requests`, `beautifulsoup4`, network access |
| 6 | **TF-IDF Similarity & Metrics (`calculate_similarity`)** | AI / NLP | Registered User | `resume_details`, `job_description` | Preprocesses text, fits `TfidfVectorizer` for education & skills separately, computes cosine similarity (`0–100%`), averages into `overall_score`, computes token-set Precision, Recall, F1 | `similarity_scores` dict per candidate | `scikit-learn`, `nltk`, `re` |
| 7 | **Non-Matching Skills Detection (`find_non_matching_skills`)** | AI / NLP | Registered User | `resume_details['skills']`, `job_description` | Runs `extract_skills(job_description)` and takes set difference `job_skills - resume_skills` | Set of missing skills per candidate | `extract_skills`, `STOP_WORDS` |
| 8 | **Per-Candidate Pie Chart Generation (`/visualization_graph`)** | Automated | Registered User | `overall_score` per candidate | Plots `[overall_score, 100 - overall_score]` pie chart via `matplotlib.pyplot` and saves `static/similarity_pie_chart_<idx>.png` | PNG images rendered in `visualization_graph.html` | `matplotlib` (`Agg` backend), `static/` write access |
| 9 | **Cross-Candidate Bar Chart (`/similarity_bar_chart`)** | Automated | Registered User | `similarity_scores` list | Plots grouped bars (`Skills`, `Education`, `Overall Similarity`) across all candidates and saves `static/similarity_bar_chart.png` | PNG image rendered in `similarity_bar_chart.html` | `matplotlib`, `similarity_scores` in memory |
| 10 | **Candidate Details Dashboard (`/candidate_details`)** | Core | Registered User (also linked from Admin Dashboard) | In-memory `resume_details`, `non_matching_skills_list` | Iterates over candidates and renders parsed fields, skill tags, and missing skills | HTML page (`candidate_details.html`) | Global lists populated by `/` POST |
| 11 | **Similarity Score Analytics (`/similarity_score`)** | Core | Registered User | In-memory `resume_details`, `similarity_scores` | Renders primary match cards (Skills, Education, Overall) and secondary metric cards (Precision, Recall, F1) | HTML page (`similarity_score.html`) | Global lists populated by `/` POST |
| 12 | **Admin Login & Dashboard (`/admin_login`, `/dashboard`, `/logout_admin`)** | Administrative | Admin | `username`, `password` | Compares against `ADMIN_USERNAME`/`ADMIN_PASSWORD`, sets `session['admin_loggedin']`, queries `SELECT id, username, email FROM users` | `dashboard.html` with candidate count & table | MySQL (`DAML.users`), Flask `session` |

---

## 7. Complete User Journey and Workflows

### Workflow 1: New User Onboarding (Guest -> Registered User)
1. **Visit Application (`GET /`):** User hits the root URL. Flask checks `'loggedin' not in session` and redirects (`302`) to `/introduction`.
2. **Explore Landing Page (`GET /introduction`):** User reads features, demo media, and clicks **Get Started**, which navigates to `/login`.
3. **Create Account (`GET/POST /signup`):** User clicks **Sign Up**, fills in Full Name (`username`), Work Email (`email`), and Password (`password`), and submits the form.
4. **Duplicate Check & Persistence:** Backend checks `DAML.users` for the email.
   - If found: re-renders `signup.html` with `email_exists=True`, triggering a JavaScript popup modal (*"Email Already Registered"*).
   - If new: hashes password with bcrypt, inserts row into `users`, commits, flashes success, and redirects to `/login`.
5. **Authenticate (`POST /login`):** User enters `email` and `password`. Backend verifies hash, initializes session (`loggedin`, `username`, `email`, `user_id`), and redirects to `/`.

### Workflow 2: Resume Screening & Analytics (Registered User)
1. **Open Upload Workspace (`GET /`):** Authenticated user sees `index.html` (*JobFit Analyzer*).
2. **Provide Inputs (`POST /`):** User enters a `job_url` and selects one or more `.pdf` or `.docx` files via the file picker (`input#resumes` with `multiple required`). Client-side JS displays the count and filenames selected.
3. **Backend Batch Processing:**
   - Clears previous global results (`resume_details`, `similarity_scores`, `pie_chart_images`, `non_matching_skills_list`).
   - Calls `get_job_description(job_url)` to scrape target job text.
   - Loops through uploaded files, skips any non-`pdf`/non-`docx` files, parses each via `parse_resume`, computes scores via `calculate_similarity`, finds gaps via `find_non_matching_skills`, and saves `static/similarity_pie_chart_<idx>.png`.
4. **Review Candidate Profiles (`GET /candidate_details`):** Browser is redirected to `/candidate_details` showing each candidate's extracted contact info, education, skill tags, projects, experience, and missing skills.
5. **Explore Analytics via Top Navigation Bar:**
   - Click **Similarity Score** (`GET /similarity_score`) -> view Skills, Education, Overall, Precision, Recall, and F1 cards.
   - Click **Visualization Graph** (`GET /visualization_graph`) -> view Alpine.js tabbed container with generated pie charts.
   - Click **Similarity Bar Chart** (`GET /similarity_bar_chart`) -> backend plots `static/similarity_bar_chart.png` on demand and renders the grouped comparison chart.
   - Click **Home** (`GET /`) -> return to upload another batch.

### Workflow 3: Administrator Review (Admin)
1. **Navigate to Admin Portal (`GET /admin_login`):** Admin accesses `/admin_login` directly.
2. **Submit Credentials (`POST /admin_login`):** Enters admin username and password. Backend validates against `ADMIN_USERNAME` and `ADMIN_PASSWORD`.
   - On failure: flashes `'Invalid admin username or password'` with category `'danger'` and re-renders `admin_login.html`.
   - On success: sets `session['admin_loggedin'] = True` and redirects to `/dashboard`.
3. **Inspect Registered Users (`GET /dashboard`):** Backend queries `SELECT id, username, email FROM users` and renders `dashboard.html` showing Total Candidates, Active Applications, and the user table.
4. **Optional Cross-View / Logout:** Admin can click **Candidate Details** (`/candidate_details`) or **Logout** (note: `dashboard.html` currently points Logout to `/logout` rather than `/logout_admin`; see [Section 20](#20-limitations-future-scope-and-troubleshooting)).

---

## 8. Real-World Use Cases

| Use Case | Scenario | How JobFit Analyzer Helps | Practical Benefit |
| :--- | :--- | :--- | :--- |
| **1. Campus & Entry-Level Recruitment Drives** | University placement cells or startups receive 50+ student resumes in mixed PDF/DOCX formats for a single internship posting. | Batch upload parses all resumes against one job URL and plots a bar chart comparing candidates side by side. | Eliminates manual data entry of emails/phone numbers and speeds up shortlisting. |
| **2. Technical Screening by Non-Technical HR** | An HR generalist must shortlist backend/data candidates from an online job description without deep domain knowledge. | Extracts listed technical skills, highlights non-matching job skills, and outputs numerical Skills/Education match percentages. | Provides structured, repeatable screening criteria before forwarding candidates to engineering leads. |
| **3. Candidate Self-Assessment (Resume Tailoring)** | A job seeker wants to verify whether their resume covers the keywords in a target online job posting before applying. | Uploading their own resume against the live job URL reveals Overall Match %, Precision/Recall, and missing skills. | Helps applicants tailor resume wording and verify extractability by automated parsers. |
| **4. Multi-Candidate Comparison Meetings** | Hiring managers review 3–5 finalists together. | Pie charts (`/visualization_graph`) and the grouped bar chart (`/similarity_bar_chart`) give immediate visual summaries of Skills vs. Education balance. | Supports faster, data-backed hiring discussions. |

*Note on Measurable Impact:* Marketing copy in `introduction.html` and `signup.html` claims *"70% time reduction"* and *"99.9% accuracy"*; however, these are **unverified UI copy strings**, not measured benchmarks from this codebase. No formal benchmark or accuracy evaluation dataset exists in the repository.

---

# Part B — Technical Understanding

## 9. Technology Stack

> **Environment Note:** Versions listed under *Installed / Observed Version* reflect the exact packages inspected in the workspace's Python `3.14.4` environment and `requirements.txt` (`requirements.txt` itself does not pin version numbers).

### Categorized Technology Matrix

| Category | Technology | Installed / Observed Version | What It Is | Why Selected | Where Used in Project | Responsibility & Interactions |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Backend Language** | Python | `3.14.4` *(repo `__pycache__` also shows prior runs on 3.10, 3.12, 3.13)* | High-level interpreted language | Rich NLP, scraping, and web ecosystems | `app.py`, `resume_parser.py` | Executes all server routing, parsing, TF-IDF math, and plotting |
| **Backend Framework** | Flask | `3.1.3` (with `Werkzeug 3.1.8`, `Jinja2 3.1.6`, `itsdangerous 2.2.0`) | Lightweight WSGI micro web framework | Minimal boilerplate for multi-page routes, file uploads, and Jinja templating | `app.py` | HTTP routing, `request`/`session`/`flash` handling, template rendering |
| **Database Engine** | MySQL | Local MySQL server (configured on `localhost`) | Relational SQL database | Structured storage for user accounts | `app.py` (`MYSQL_DB = 'DAML'`) | Stores `users` table (`id`, `username`, `email`, `password`) |
| **Database Driver** | `Flask-MySQLdb` (`mysqlclient`) | `2.0.0` (`mysqlclient 2.2.8`) *(Note: `requirements.txt` lists `flask-mysql-connector 1.1.0` instead)* | Flask wrapper around MySQLdb C extension | Direct raw SQL cursor execution without ORM overhead | `app.py` (`from flask_mysqldb import MySQL`) | Opens DB connections/cursors for `/signup`, `/login`, `/dashboard` |
| **Authentication / Hashing** | `Flask-Bcrypt` (`bcrypt`) | `1.0.1` (`bcrypt 5.0.0`) | Password hashing extension using Blowfish-based bcrypt | Adaptive salted hashing resists brute-force attacks | `app.py` (`signup`, `login`) | Hashes passwords on signup and verifies hashes on login |
| **PDF Extraction** | `PyMuPDF` (`fitz`) | `1.28.0` | High-performance Python binding for MuPDF | Fast in-memory PDF text extraction (`stream=file.read()`) | `resume_parser.py` (`parse_resume`) | Extracts raw text page-by-page from uploaded PDF streams |
| **DOCX Extraction** | `python-docx` (`docx`) | `1.2.0` *(missing from `requirements.txt`)* | Library for reading/writing `.docx` OpenXML files | Clean paragraph-level text extraction from Word streams | `resume_parser.py` (`parse_resume`) | Iterates `doc.paragraphs` to extract text from `.docx` uploads |
| **Web Scraping** | `requests` + `beautifulsoup4` | `requests 2.34.2`, `beautifulsoup4 4.15.0` | HTTP client + HTML/XML parser | Simple synchronous retrieval & DOM text extraction from job URLs | `resume_parser.py` (`get_job_description`) | Fetches URL HTML and extracts `.jobDescriptionText` or full text |
| **NLP / Text Processing** | `nltk` (`stopwords`, `punkt`) | `3.10.3` | Natural Language Toolkit | Standard English stopword list (`stopwords.words('english')`) | `resume_parser.py` | Filters noise words during skill extraction & text preprocessing |
| **ML / Vectorization** | `scikit-learn` (`TfidfVectorizer`, `cosine_similarity`) | `1.9.0` (`numpy 2.5.1`, `scipy 1.18.0`) | Machine learning library | Built-in TF-IDF weighting and cosine similarity computation | `resume_parser.py` (`calculate_similarity`) | Converts education/skills text to TF-IDF vectors and computes similarity |
| **Unused Listed NLP Lib** | `spacy` | `3.8.13` (listed in `requirements.txt` & `README.md`) | Industrial NLP library | Likely planned for NER-based extraction | **Not imported/used** in current `app.py` or `resume_parser.py` | Currently unused dependency |
| **Data Visualization** | `matplotlib` | `3.11.1` | 2D plotting library (`Agg` non-GUI backend) | Generates PNG pie and bar charts directly on the server | `app.py` (`/`, `/similarity_bar_chart`) | Renders and saves `static/similarity_*.png` |
| **Frontend Markup & Styling** | HTML5, Jinja2, CSS3, Tailwind CSS (CDN) | Tailwind `2.2.19` (CDN) | Server-rendered HTML + utility CSS | Rapid responsive UI styling without a Node/npm build pipeline | `templates/*.html`, `static/styles.css` *(unused)* | Renders pages, cards, forms, and gradients |
| **Frontend Scripting & Icons** | Vanilla JS, Alpine.js (CDN), Font Awesome (CDN), Google Fonts | Alpine.js `2.3.0`, Font Awesome `6.0.0` / `6.4.0` | Lightweight DOM & declarative UI helpers | File list preview, duplicate-email modal, tabbed chart view | `index.html`, `signup.html`, `visualization_graph.html` | Client-side interactivity without a SPA bundler |
| **Version Control** | Git / GitHub | Local `.git` | Distributed VCS | Source management and collaboration | `.git/` | Tracks commits by project author |

### External & Third-Party Integrations
1. **Arbitrary Job Posting Websites:** Accessed via `requests.get(url)` in `get_job_description` (`resume_parser.py`). Includes specific CSS class targeting (`.jobDescriptionText`, commonly used by Indeed-style job markup) with full-page fallback.
2. **CDN Assets in Templates:** Tailwind CSS (`cdnjs.cloudflare.com`), Font Awesome (`cdnjs.cloudflare.com`), Alpine.js (`cdnjs.cloudflare.com`), Google Fonts (`fonts.googleapis.com`), and external demo/logo/avatar images & video hosted on `pixabay.com`, `digitalresumeparser.com`, `teeshopper.in`, `depositphotos.com`, `redbubble.net`, `pngwing.com`, `wikimedia.org`, `iconfinder.com`, `cleanpng.com`, and `gstatic.com`.
3. **NLTK Data Server (at import time):** `nltk.download('punkt')` and `nltk.download('stopwords')` run at top-level import of `resume_parser.py`.

---

## 10. System Architecture

### Two-Level Explanation

#### Simple Explanation (For Non-Technical Readers)
The application works like a single restaurant kitchen (`app.py`) with a specialized food-prep station (`resume_parser.py`) and a filing cabinet (`MySQL`). When you use your web browser, the kitchen hands you HTML pages directly. If you log in, it checks the filing cabinet. If you upload resumes and a job link, the kitchen fetches the job page from the internet, hands the resumes to the prep station to read and score them, paints pie and bar charts onto image files, and serves the finished results back to your browser.

#### Technical Explanation (For Developers)
JobFit Analyzer follows a **Server-Side Rendered (SSR) Monolithic MVC-like Web Architecture** (specifically Flask View/Controller + Functional Service Module + Raw SQL Persistence):
- **Presentation Tier:** Browser renders Jinja2 HTML templates hydrated by Flask, fetching Tailwind CSS, Alpine.js, and Font Awesome from CDNs and loading generated PNGs from Flask's `/static/` route.
- **Application & Routing Tier (`app.py`):** WSGI-compatible Flask app manages cookie-based signed sessions, form/multipart parsing, route dispatch, Matplotlib `Agg` chart generation, and in-memory state (`resume_details`, `similarity_scores`, `pie_chart_images`, `non_matching_skills_list`).
- **Domain / NLP Processing Tier (`resume_parser.py`):** Stateless pure-Python functions perform binary stream extraction (`PyMuPDF`, `python-docx`), regex NER/section parsing, HTTP scraping (`requests` + `BeautifulSoup`), and TF-IDF cosine similarity (`scikit-learn`).
- **Persistence Tier (`MySQL`):** Stores only user credentials (`DAML.users`). Analysis results and charts are **not** persisted to MySQL; they live in Python process memory and local filesystem PNGs.

### Architecture Diagram (Reflects Actual Implementation)

```mermaid
flowchart LR
    User["User / Admin Browser\n(HTML, Tailwind CDN, Alpine.js, Vanilla JS)"]
    Flask["Flask App (app.py)\nRoutes, Signed Cookie Session,\nIn-Memory Global Lists"]
    Parser["NLP & Scraping Engine (resume_parser.py)\nPyMuPDF, python-docx, Regex,\nNLTK Stopwords, TF-IDF Cosine Sim"]
    Charts["Matplotlib ('Agg' Backend)\nin app.py"]
    Static["Local Static Storage\n(static/*.png)"]
    DB[("MySQL Database\n(DAML.users)")]
    ExtJob["External Job URL\n(HTTP GET via requests)"]
    CDN["External CDNs\n(Tailwind, FontAwesome, Alpine,\nImages/Video)"]

    User <-->|"HTTP GET/POST\n(HTML Forms / Multipart)"| Flask
    User -.->|"Fetches CSS/JS/Media"| CDN
    User -->|"GET /static/*.png"| Static
    Flask -->|"parse_resume, calculate_similarity,\nfind_non_matching_skills"| Parser
    Parser -->|"HTTP GET"| ExtJob
    Flask -->|"Plot Pie & Bar Charts"| Charts
    Charts -->|"Write PNG files"| Static
    Flask <-->|"SQL via Flask-MySQLdb\n+ Bcrypt verification"| DB
```

### Key Architecture Decisions

| Decision | Choice Made | Why Selected | Trade-off / Consequence |
| :--- | :--- | :--- | :--- |
| **Rendering Model** | Server-side Jinja2 templates + CDN Tailwind | Avoids React/Vite build tooling and REST serialization overhead | Tightly couples UI HTML to Flask routes; full page reloads between views |
| **Resume File Handling** | In-memory streams (`file.read()`, `docx.Document(file)`) | Faster processing without managing temporary file cleanup in `uploads/` | Large uploads consume RAM; original resume files cannot be re-downloaded later |
| **Analysis State Storage** | Module-level Python globals + overwrite-in-place `static/*.png` | Simple to implement without designing result/candidate SQL tables | Breaks under concurrent users, multi-worker WSGI servers, or server restarts |
| **Similarity Engine** | Regex extraction + TF-IDF Cosine Similarity | Zero model training cost, deterministic, fast on CPU | Sensitive to resume formatting/headers and lacks semantic synonym understanding |
| **Charting** | Server-side Matplotlib PNGs (`Agg`) | Renders static images using Python data directly without JS charting code | Static (non-interactive) charts; concurrent requests overwrite the same filenames |

---

## 11. Project Directory Structure

```text
Automated-Resume-Parser-/
├── app.py                              # Main Flask application, routes, MySQL & Bcrypt setup, Matplotlib chart generation
├── resume_parser.py                    # PDF/DOCX extraction, regex parsing, job scraping, TF-IDF & metric functions
├── requirements.txt                    # Python package list (10 entries; partially out of sync with app.py)
├── README.md                           # Setup, MySQL config, run instructions, and default admin info
├── static/
│   ├── styles.css                      # Legacy/unused stylesheet (77 lines; not linked by any current template)
│   ├── similarity_bar_chart.png        # Pre-existing/generated grouped bar chart PNG
│   └── similarity_pie_chart_[0-4].png  # Pre-existing/generated candidate pie chart PNGs
├── templates/
│   ├── introduction.html               # Public marketing & product overview landing page (686 lines)
│   ├── login.html                      # Registered user login page (144 lines)
│   ├── signup.html                     # User registration page with duplicate-email popup JS (238 lines)
│   ├── index.html                      # Main authenticated upload form (Job URL + multi-file resume dropzone) (118 lines)
│   ├── candidate_details.html          # Parsed candidate cards + non-matching skills + top navigation bar (289 lines)
│   ├── similarity_score.html           # Detailed similarity & precision/recall/F1 score cards (149 lines)
│   ├── visualization_graph.html        # Tabbed Alpine.js view rendering candidate pie charts (71 lines)
│   ├── similarity_bar_chart.html       # View rendering the grouped comparison bar chart (175 lines)
│   ├── admin_login.html                # Admin portal login page with flash message rendering (127 lines)
│   ├── dashboard.html                  # Admin dashboard listing registered MySQL users (126 lines)
│   └── non_matching_skills.html        # Unused/legacy template expecting dict items (20 lines; not rendered anywhere)
├── uploads/                            # Empty directory (0 files; unused by current in-memory upload flow)
└── __pycache__/                        # Tracked Python bytecode files (cpython-310, 312, 313, 314)
```

### Component-by-Component Responsibility & Impact Analysis

| File / Folder | Contains | Responsibility | Used By | Impact if Failed or Changed |
| :--- | :--- | :--- | :--- | :--- |
| `app.py` | Flask initialization, 12 route handlers, MySQL/Bcrypt config, plotting logic | Entry point and request orchestrator | WSGI/Python runtime (`python app.py`) | Application will not start; route or config errors break entire site |
| `resume_parser.py` | 13 functions for parsing, preprocessing, scraping, similarity, metrics | Core domain/NLP processing | Imported by `app.py` (L8) | Any import error (e.g., missing `PyMuPDF`, `python-docx`, or failed NLTK download at startup) prevents `app.py` from booting |
| `requirements.txt` | Package names (without pinned versions) | Guides `pip install -r requirements.txt` | Developers setting up environment | Fresh install from `requirements.txt` alone fails to run `app.py` because `Flask-MySQLdb` and `python-docx` are missing while `flask-mysql-connector` is listed instead |
| `templates/index.html` | Upload form (`action="/"` `enctype="multipart/form-data"`) | Collects `job_url` and `resumes` files | `index()` route (`GET /`) | Changing input `name` attributes (`job_url`, `resumes`) breaks `POST /` form parsing (`KeyError` / empty file list) |
| `templates/candidate_details.html` | Candidate cards + nav links to all analytics routes | Primary hub after analysis | `candidate_details()` | Changing dict keys (`name`, `email`, `phone`, `skills`, `education`, `projects`, `experience`) without updating `parse_resume` breaks template rendering |
| `templates/similarity_score.html` | Metric cards reading `.skills_score`, `.education_score`, etc. | Displays numerical similarity & IR metrics | `similarity_score()` | Renaming keys in `similarity_scores` dict breaks score display |
| `templates/visualization_graph.html` | Loop over `pie_chart_images` with `url_for('static', filename=image)` | Displays per-candidate pie charts | `visualization_graph()` | Broken if `static/` PNGs are missing or overwritten |
| `templates/similarity_bar_chart.html` | Renders `bar_chart_image` from `static/` | Displays cross-candidate comparison chart | `similarity_bar_chart()` | Broken if `static/` is not writable by Matplotlib |
| `templates/login.html`, `signup.html` | User auth forms | Collect credentials and show duplicate-email popup | `login()`, `signup()` | Changing form field names (`username`, `email`, `password`) breaks auth SQL routes |
| `templates/admin_login.html`, `dashboard.html` | Admin login form and user table (`candidate[0..2]`) | Admin portal UI | `admin_login()`, `dashboard()` | Changing `SELECT id, username, email` column order breaks `candidate[0]`, `candidate[1]`, `candidate[2]` indexing |
| `static/styles.css` & `templates/non_matching_skills.html` | Legacy CSS and unreferenced template | Leftover assets from earlier iteration | **None** | Removing or editing them has zero effect on the running app |
| `uploads/` | Empty directory | Placeholder folder (unused) | **None** | Deleting it has no effect on current execution |

---

## 12. Backend Implementation

### Two-Level Explanation

#### Simple Explanation (For Non-Technical Readers)
The backend is the "brain" running on the server (`app.py` and `resume_parser.py`). It listens for page requests from your browser, verifies your login against the database, reads uploaded resume files, downloads the job description webpage, calculates all match scores, draws the charts, and sends back the right HTML page.

#### Technical Explanation (For Developers)
The backend consists of two Python modules without blueprints or an ORM:
1. **`app.py` (Application Layer & Controller):**
   - Instantiates `Flask(__name__)`, configures `secret_key` and MySQL connection parameters (`MYSQL_HOST`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DB`), and binds `MySQL(app)` and `Bcrypt(app)`.
   - Sets Matplotlib's backend to `'Agg'` both before importing `pyplot` (`matplotlib.use('Agg')`, L6) and via `plt.switch_backend('Agg')` (L31) so plotting works headlessly without a GUI window manager.
   - Maintains 4 module-level global lists (`resume_details`, `similarity_scores`, `pie_chart_images`, `non_matching_skills_list`) instead of a database or per-user cache.
   - Registers 12 function-based `@app.route(...)` handlers directly on `app`.
2. **`resume_parser.py` (Service / NLP Layer):**
   - At import time, downloads NLTK `'punkt'` and `'stopwords'` corpora and loads `STOP_WORDS = set(stopwords.words('english'))`.
   - Provides stateless helper functions for text extraction (`parse_resume`), field regex parsing (`extract_*`), HTML scraping (`get_job_description`), and scoring (`calculate_similarity`, `calculate_evaluation_metrics`, `find_non_matching_skills`).

### Request Execution Sequence (`POST /` Resume Analysis Example)
1. **HTTP Request Arrival:** Browser submits `multipart/form-data` with `job_url` and `resumes[]` to `POST /`.
2. **Session Guard:** `index()` checks `if 'loggedin' not in session:` -> otherwise proceeds.
3. **State Reset:** Clears the 4 global lists (`resume_details.clear()`, etc.).
4. **External Fetch:** Calls `get_job_description(job_url)` -> `requests.get(job_url)` -> `BeautifulSoup` extraction.
5. **Per-File Pipeline (Loop over `enumerate(resumes)`):**
   - Validates extension (`pdf` or `docx`).
   - `parse_resume(resume, file_type)` reads stream into `fitz` or `docx.Document` and extracts 7 fields into `details` dict.
   - `calculate_similarity(details, job_description)` computes 6 numbers (`skills_score`, `education_score`, `overall_score`, `precision`, `recall`, `f1`).
   - `find_non_matching_skills(details['skills'], job_description)` computes missing skill set.
   - `plt.figure` / `plt.pie` / `plt.savefig` writes `static/similarity_pie_chart_<idx>.png` and calls `plt.close()`.
6. **HTTP Redirect:** Returns `302 Found` to `/candidate_details`.
7. **Follow-up Render (`GET /candidate_details`):** Renders `candidate_details.html` passing `resume_details` and `non_matching_skills_list`.

### Error Handling, Background Tasks, and Middleware
- **Middleware:** None custom-defined; relies on Flask's default request lifecycle and `Flask-MySQLdb` teardown.
- **Background Tasks / Scheduled Jobs:** **None.** All scraping, NLP parsing, and chart generation happen synchronously inside the HTTP request thread.
- **Error Handling:** Minimal explicit `try/except` blocks—there are **no** custom `@app.errorhandler` routes and **no** exception handling around `requests.get()`, `fitz.open()`, `docx.Document()`, `TfidfVectorizer().fit_transform()` (empty vocabulary errors), or MySQL connection failures. In `debug=True`, exceptions surface as Werkzeug interactive tracebacks.

---

## 13. Frontend Implementation

### Two-Level Explanation

#### Simple Explanation (For Non-Technical Readers)
The frontend is everything you see and click in your browser: the welcome page, signup and login screens, the upload box where you pick a job link and resume files, and the result pages showing candidate cards and charts.

#### Technical Explanation (For Developers)
The frontend uses **server-rendered Jinja2 HTML templates** styled primarily via **Tailwind CSS v2.2.19 CDN**, custom embedded `<style>` blocks, **Font Awesome 6**, and **Google Fonts** (`Poppins`, `Montserrat`, `Inter`, `Raleway`). There is no SPA framework (React/Vue) and no build step (`package.json` / Webpack / Vite).

### Complete Pages & Templates Inventory

| Template | Route(s) | Purpose & Key UI Elements | Client-Side JS / Interactivity |
| :--- | :--- | :--- | :--- |
| `introduction.html` | `GET /introduction` | Product landing page: fixed navbar, hero section, demo GIF, 4 feature cards, autoplay video, 3 "About" data frames, testimonials, footer | Scroll listener toggling `.scrolled` class on `.navbar` |
| `login.html` | `GET/POST /login` | Split-screen marketing panel + email/password form (`action="{{ url_for('login') }}"`), link to `/signup`, security badges | Standard HTML5 `required` + `type="email"` validation |
| `signup.html` | `GET/POST /signup` | Split-screen marketing panel + Full Name, Work Email, Password form (`action="{{ url_for('signup') }}"`) | Reads Jinja `email_exists` boolean; displays `#popup-message` modal if `"True"` with `closePopup()` |
| `index.html` | `GET/POST /` | Split-card glassmorphic UI: 3 feature highlights + form (`job_url` text input + drag-style multi-file `resumes` input) | `change` event listener on `#resumes` updates `#file-list` with selected file count and filenames |
| `candidate_details.html` | `GET /candidate_details` | Fixed gradient navbar linking to `/`, `/similarity_score`, `/visualization_graph`, `/similarity_bar_chart`, `/dashboard`; 2-column grid of candidate cards with skill pills and red non-matching skills | CSS hover transitions only |
| `similarity_score.html` | `GET /similarity_score` | Vertical stack of per-candidate analytics cards showing 3 primary scores (Skills, Education, Overall) and 3 secondary metrics (Precision, Recall, F1) | None |
| `visualization_graph.html` | `GET /visualization_graph` | Alpine.js (`x-data="{ activeTab: 'overview' }"`) tabbed container displaying `pie_chart_images` grid in Overview tab | Alpine.js `2.3.0` tab switching (`overview` vs `details` placeholder tab) |
| `similarity_bar_chart.html` | `GET /similarity_bar_chart` | Displays full-width `bar_chart_image` inside styled container with animated striped header | None |
| `admin_login.html` | `GET/POST /admin_login` | Centered Admin Portal login card (`username`, `password`, unused `remember_me` checkbox) + Jinja flash message loop | None |
| `dashboard.html` | `GET /dashboard` | Admin header, 3 KPI stat cards (`candidates\|length` shown in Total & Active; Pending Reviews value is blank), and user table (`id`, `username`, `email`, unimplemented Edit/Delete buttons) | None |
| `non_matching_skills.html` | *(Unrouted)* | Basic unstyled HTML list expecting `item.resume` and `item.non_matching_skills` | None |

### State Management & API Communication
- **State Management:** Entirely server-side (Flask `session` cookie + server global lists). No client-side `localStorage`, Redux, or `fetch()`/`axios` AJAX calls exist.
- **Form Submission & Loading States:** Standard browser `<form method="POST">` submissions trigger full-page navigation; there are no client-side loading spinners during potentially slow URL scraping or multi-PDF parsing.

---

## 14. Database Design

### Two-Level Explanation

#### Simple Explanation (For Non-Technical Readers)
The database (`DAML` in MySQL) acts as the application's user directory. Whenever someone creates an account, it saves their name, email address, and scrambled (encrypted-style hashed) password so they can log back in later—and so an administrator can see a list of registered users. Notably, uploaded resumes and match scores are **not** saved in this database; they are kept only temporarily in memory while the server is running.

#### Technical Explanation (For Developers)
The project uses a **MySQL** relational database named `DAML` accessed via `Flask-MySQLdb` using raw parameterized SQL queries (`%s` placeholders). There is no SQLAlchemy ORM, no schema SQL file in the repository, and no migration tool (e.g., Alembic / Flask-Migrate); the `users` table must be created manually beforehand as documented in `README.md` (line 50).

### Schema & Data Dictionary (`DAML.users`)

Inferred directly from the three SQL queries in `app.py` (lines 72, 81, 101, 204) and `README.md` (line 50):
- `SELECT * FROM users WHERE email = %s` (expects `user[0]=id`, `user[1]=username`, `user[2]=email`, `user[3]=password`)
- `INSERT INTO users (username, email, password) VALUES (%s, %s, %s)`
- `SELECT id, username, email FROM users`

| Column | Expected SQL Type | Constraints / Key | Nullable | Default | Description | Used In |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `id` | `INT` (e.g., `INT AUTO_INCREMENT`) | **PRIMARY KEY** | `NO` | Auto-increment | Unique numeric identifier stored as `session['user_id']` and `candidate[0]` | `login()`, `dashboard()` |
| `username` | `VARCHAR` (e.g., `VARCHAR(100)`) | Not Null | `NO` | None | User's full name entered on signup; stored as `session['username']` and `candidate[1]` | `signup()`, `login()`, `dashboard()` |
| `email` | `VARCHAR` (e.g., `VARCHAR(255)`) | **UNIQUE** (enforced in app logic; recommended DB `UNIQUE` index) | `NO` | None | User login identifier; checked for duplicates on signup | `signup()`, `login()`, `dashboard()` |
| `password` | `VARCHAR(255)` or `TEXT` | Not Null | `NO` | None | 60-char UTF-8 decoded bcrypt hash generated by `bcrypt.generate_password_hash()` | `signup()`, `login()` |

### ER Diagram (Actual Database Scope)

```mermaid
erDiagram
    USERS {
        INT id PK "AUTO_INCREMENT, stored in session['user_id']"
        VARCHAR username "Full Name from signup form"
        VARCHAR email UK "Unique email used for login"
        VARCHAR password "Bcrypt hash (user[3])"
    }
```

### Recommended DDL (Since None Is Shipped in Repo)
```sql
CREATE DATABASE IF NOT EXISTS DAML;
USE DAML;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL
);
```

### Data Validation & Migrations
- **Migrations:** None present.
- **Validation:** HTML5 `required` and `type="email"` on the frontend; server-side duplicate email check in `signup()`. No password length validation in Python (even though `signup.html` line 177 states *"Must be at least 8 characters"*).

---

## 15. API and Route Documentation

All endpoints return **HTML (`text/html`)** or **HTTP Redirects (`302`)** rather than JSON REST responses.

### Endpoint Summary Table

| Endpoint | Methods | Purpose | Auth Required | Handler (`app.py`) |
| :--- | :--- | :--- | :--- | :--- |
| `/` | `GET`, `POST` | Upload form (`GET`) / parse, score & chart batch (`POST`) | Yes (`session['loggedin']`) | `index()` |
| `/introduction` | `GET` | Public product overview landing page | No | `introduction()` |
| `/signup` | `GET`, `POST` | User registration form & account creation | No | `signup()` |
| `/login` | `GET`, `POST` | User login form & session creation | No | `login()` |
| `/logout` | `GET` | Clear user session keys & redirect to `/login` | No (session pop) | `logout()` |
| `/admin_login` | `GET`, `POST` | Admin login form & admin session creation | No | `admin_login()` |
| `/logout_admin` | `GET` | Clear `admin_loggedin` session key | No (session pop) | `logout_admin()` |
| `/dashboard` | `GET` | Admin dashboard listing all registered users | Yes (`session['admin_loggedin']`) | `dashboard()` |
| `/candidate_details` | `GET` | View parsed candidate details & missing skills | **Not enforced** (requires populated globals) | `candidate_details()` |
| `/similarity_score` | `GET` | View similarity % and Precision/Recall/F1 metrics | **Not enforced** (requires populated globals) | `similarity_score()` |
| `/visualization_graph` | `GET` | View generated per-candidate pie charts | **Not enforced** (requires populated globals) | `visualization_graph()` |
| `/similarity_bar_chart` | `GET` | Generate & view grouped comparison bar chart | **Not enforced** (requires populated globals) | `similarity_bar_chart()` |
| `/static/<filename>` | `GET` | Serve generated PNGs & static files (Flask built-in) | No | Flask static handler |

### Detailed Route Specifications

#### 1. `GET /` & `POST /` (`index`)
- **Authentication:** Checks `'loggedin' not in session`; redirects (`302`) to `/introduction` if absent.
- **`GET` Response:** `200 OK` rendering `index.html`.
- **`POST` Request (`multipart/form-data`):**
  - `job_url` (`str`, required): HTTP/HTTPS URL of the target job posting.
  - `resumes` (`list[FileStorage]`, required): One or more `.pdf` or `.docx` files.
- **Validation & Processing:**
  - Non-`pdf`/non-`docx` files are silently skipped.
  - Scrapes `job_url`, parses each valid resume, calculates scores, saves `static/similarity_pie_chart_<idx>.png`.
- **Success Response:** `302 Found` redirecting to `/candidate_details`.
- **Error Behavior:** Unhandled exceptions (e.g., unreachable URL, invalid `job_url`, corrupt PDF/DOCX, empty TF-IDF vocabulary) return `500 Internal Server Error`.

#### 2. `GET /signup` & `POST /signup` (`signup`)
- **Authentication:** None.
- **`POST` Request (`application/x-www-form-urlencoded`):**
  - `username` (`str`, required)
  - `email` (`str`, required)
  - `password` (`str`, required)
- **Responses:**
  - Email already exists -> `200 OK` rendering `signup.html` with `email_exists=True`.
  - New user inserted -> `302 Found` redirecting to `/login` (flashes `'Signup successful! You can now login.'`, category `'success'`).

#### 3. `GET /login` & `POST /login` (`login`)
- **Authentication:** None.
- **`POST` Request (`application/x-www-form-urlencoded`):**
  - `email` (`str`, required)
  - `password` (`str`, required)
- **Responses:**
  - Valid credentials -> `302 Found` redirecting to `/`, setting `session['loggedin']`, `session['username']`, `session['email']`, `session['user_id']`.
  - Invalid credentials -> `200 OK` re-rendering `login.html` with flashed `'danger'` message *(note: `login.html` does not render flashed messages)*.

#### 4. `GET /logout` (`logout`)
- **Authentication:** None.
- **Behavior:** Pops `loggedin`, `username`, `user_id` from `session` *(note: leaves `email` and `admin_loggedin` untouched)* and returns `302 Found` to `/login`.

#### 5. `GET /admin_login` & `POST /admin_login` (`admin_login`)
- **Authentication:** None.
- **`POST` Request (`application/x-www-form-urlencoded`):**
  - `username` (`str`, required)
  - `password` (`str`, required)
- **Responses:**
  - Matches `ADMIN_USERNAME` and `ADMIN_PASSWORD` -> sets `session['admin_loggedin'] = True`, `302 Found` to `/dashboard`.
  - Mismatch -> `200 OK` re-rendering `admin_login.html` with flashed `'danger'` message.

#### 6. `GET /logout_admin` (`logout_admin`)
- **Behavior:** Pops `admin_loggedin` from `session` and redirects (`302`) to `/admin_login`.

#### 7. `GET /dashboard` (`dashboard`)
- **Authentication:** Checks `'admin_loggedin' not in session`; redirects (`302`) to `/admin_login` if absent.
- **Response:** `200 OK` rendering `dashboard.html` with `candidates` (`list[tuple[id, username, email]]`).

#### 8. `GET /candidate_details` (`candidate_details`)
- **Authentication:** Not checked.
- **Precondition:** If `resume_details` global list is empty -> `302 Found` to `/`.
- **Response:** `200 OK` rendering `candidate_details.html` with `resume_details` and `non_matching_skills`.

#### 9. `GET /similarity_score` (`similarity_score`)
- **Authentication:** Not checked.
- **Precondition:** If `resume_details` or `similarity_scores` is empty -> `302 Found` to `/`.
- **Response:** `200 OK` rendering `similarity_score.html` with `resume_details` and `similarity_scores`.

#### 10. `GET /visualization_graph` (`visualization_graph`)
- **Authentication:** Not checked.
- **Precondition:** If `pie_chart_images` is empty -> `302 Found` to `/`.
- **Response:** `200 OK` rendering `visualization_graph.html` with `pie_chart_images`.

#### 11. `GET /similarity_bar_chart` (`similarity_bar_chart`)
- **Authentication:** Not checked.
- **Precondition:** If `similarity_scores` is empty -> `302 Found` to `/`.
- **Processing:** Plots grouped bars (`Skills`, `Education`, `Overall Similarity`) and overwrites `static/similarity_bar_chart.png`.
- **Response:** `200 OK` rendering `similarity_bar_chart.html` with `bar_chart_image='similarity_bar_chart.png'`.

#### 12. `GET /introduction` (`introduction`)
- **Authentication:** None.
- **Response:** `200 OK` rendering `introduction.html`.

---

## 16. Authentication and Authorization

### Authentication vs. Authorization (Two-Level Distinction)
- **Authentication (*Who are you?*)**: Verifying identity via credentials (`/login` checks email + bcrypt hash in MySQL; `/admin_login` checks hardcoded admin username/password).
- **Authorization (*What are you allowed to access?*)**: Verifying session permissions before executing a protected route (`'loggedin' in session` for `/`; `'admin_loggedin' in session` for `/dashboard`).

### Mechanism Details
- **Password Hashing:** `Flask-Bcrypt` (`bcrypt.generate_password_hash(password).decode('utf-8')` and `bcrypt.check_password_hash(user[3], password)`). Automatically generates per-user cryptographic salts.
- **Session Management:** Standard Flask client-side **HMAC-signed cookies** signed with `app.secret_key`. Data inside the cookie is tamper-evident (signed) but base64-readable (not encrypted).
- **OTP / JWT / OAuth / Refresh Tokens:** **Not implemented.** Authentication relies purely on stateful Flask cookie sessions.
- **Token/Session Expiry & Revocation:** Uses Flask default browser-session cookies (expire when browser closes unless configured permanent). Revocation happens client-side by popping session keys in `/logout` and `/logout_admin`.
- **Role-Based Access Control Matrix (Actual Enforcement):**

| Route | Guest | Logged-in User | Logged-in Admin | Actual Enforcement in `app.py` |
| :--- | :--- | :--- | :--- | :--- |
| `/introduction`, `/signup`, `/login`, `/admin_login` | Allowed | Allowed | Allowed | Public |
| `/` | Redirects to `/introduction` | Allowed | Redirects to `/introduction` (unless also user-logged-in) | `if 'loggedin' not in session` |
| `/dashboard` | Redirects to `/admin_login` | Redirects to `/admin_login` | Allowed | `if 'admin_loggedin' not in session` |
| `/candidate_details`, `/similarity_score`, `/visualization_graph`, `/similarity_bar_chart` | **Accessible if globals populated** (redirects to `/` if empty) | Allowed | Allowed | **Missing auth check** — relies only on non-empty global lists |

---

## 17. Complete Data Flow

### Data Flow 1: User Signup & Login
`Browser Form Input` -> `HTML5 Validation` -> `POST /signup` or `POST /login` -> `Flask request.form` -> `Flask-MySQLdb Cursor (Parameterized SQL)` -> `MySQL (DAML.users)` -> `Flask-Bcrypt Hash / Verify` -> `Signed Session Cookie` -> `302 Redirect` -> `Browser`

### Data Flow 2: Resume Upload, NLP Scoring & Visualization

```mermaid
sequenceDiagram
    actor User
    participant Browser as Browser (index.html)
    participant Flask as Flask App (app.py)
    participant Scraper as get_job_description()
    participant Web as Target Job URL
    participant Parser as resume_parser.py
    participant Plot as Matplotlib (Agg)
    participant Static as static/*.png

    User->>Browser: Enter job_url + select PDF/DOCX files
    Browser->>Flask: POST / (multipart/form-data)
    Flask->>Flask: Check session['loggedin'] & clear global lists
    Flask->>Scraper: get_job_description(job_url)
    Scraper->>Web: HTTP GET job_url
    Web-->>Scraper: HTML response
    Scraper-->>Flask: Plain-text job_description

    loop For each uploaded resume (idx, file)
        Flask->>Parser: parse_resume(file, file_type)
        Note over Parser: PyMuPDF or python-docx -> Regex extractors
        Parser-->>Flask: details dict (name, email, phone, skills, education, projects, experience)
        Flask->>Parser: calculate_similarity(details, job_description)
        Note over Parser: preprocess() -> TfidfVectorizer -> cosine_similarity + P/R/F1
        Parser-->>Flask: skills_score, education_score, overall_score, precision, recall, f1
        Flask->>Parser: find_non_matching_skills(details['skills'], job_description)
        Parser-->>Flask: non_matching_skills set
        Flask->>Plot: plt.pie([overall_score, 100 - overall_score])
        Plot->>Static: Save similarity_pie_chart_{idx}.png
    end

    Flask-->>Browser: 302 Redirect -> /candidate_details
    Browser->>Flask: GET /candidate_details
    Flask-->>Browser: Rendered HTML with cards & nav links
    User->>Browser: Click "Similarity Bar Chart"
    Browser->>Flask: GET /similarity_bar_chart
    Flask->>Plot: plt.bar(skills, education, overall)
    Plot->>Static: Save similarity_bar_chart.png
    Flask-->>Browser: Rendered similarity_bar_chart.html
```

---

# Part C — Technical Depth, Operations, and Maintenance

## 18. Algorithms, Concepts, and Design Patterns

Only concepts **actually present in the codebase** are documented below.

### A. Programming & Language Concepts

#### 1. Stream-Based Binary Processing & File Abstraction
- **Non-technical:** Instead of saving every uploaded resume onto the server's hard drive first, the program reads the file data straight from memory as a flowing stream of bytes.
- **Technical:** Treating HTTP `werkzeug.datastructures.FileStorage` objects as file-like streams (`file.read()` for PyMuPDF and passing `file` directly to `docx.Document(file)`).
- **Why needed:** Avoids disk I/O latency, filename collisions, and temporary-file cleanup logic in `uploads/`.
- **Implementation & Location:** `resume_parser.py` -> `parse_resume(file, file_type)` (lines 100–110).
- **Example:** `doc = fitz.open(stream=file.read(), filetype="pdf")` reads the byte buffer directly into MuPDF.
- **Alternative:** `file.save(os.path.join('uploads', secure_filename(file.filename)))` then opening from disk.
- **Trade-offs:** (+) Zero disk cleanup required; (-) High RAM usage on large batches, and files cannot be reopened later by the user.

#### 2. Regular Expressions (Regex) Pattern Matching & Non-Greedy Section Extraction
- **Non-technical:** Rules that act like smart search patterns to locate emails, phone numbers, and sections labeled "Skills" or "Experience" inside plain text.
- **Technical:** Deterministic finite-automaton string pattern matching using Python's `re` module with character classes, lookahead-style delimiters, and non-greedy quantifiers (`[\s\S]*?`).
- **Why needed:** Resumes do not follow a universal JSON/XML schema; text extracted from PDFs/DOCX is unstructured.
- **Implementation & Location:** `resume_parser.py` -> `extract_email`, `extract_phone`, `extract_name`, `extract_education`, `extract_skills`, `extract_experience`, `extract_projects`, `preprocess` (lines 21–126).
- **Example:** `r'(Skills|Technical Skills|Key Skills)([\s\S]*?)(Experience|Projects|Education|Certifications|$)'` captures text after a Skills heading up to the next known section or EOF.
- **Alternative:** Pretrained Named Entity Recognition (spaCy NER) or LLM-based structured JSON extraction.
- **Trade-offs:** (+) Instantaneous, zero training/API cost, deterministic; (-) Brittle on unusual headings, multi-column PDF text ordering, or keywords like "Experience" appearing inside a skills list.

#### 3. Set Theory Operations (Intersection & Difference)
- **Non-technical:** Comparing two lists of words like two overlapping circles (Venn diagram) to count exact matches and spot missing skills.
- **Technical:** Using Python `set` hash-table operations (`&` / `.intersection()`, `-` / `.difference()`) for $O(n)$ token comparison.
- **Why needed:** Fast membership and gap analysis between candidate skills and job description terms.
- **Implementation & Location:** `resume_parser.py` -> `calculate_evaluation_metrics` (lines 129–134) and `find_non_matching_skills` (line 181).
- **Example:** `true_positives = len(resume_skills_set.intersection(job_skills_set))` and `job_skills.difference(resume_skills)`.
- **Alternative:** Fuzzy string matching (`rapidfuzz`), stemming/lemmatization, or embedding cosine threshold.
- **Trade-offs:** (+) $O(1)$ average lookup, exact reproducibility; (-) Misses synonyms (e.g., `"ML"` vs `"Machine Learning"`) and, in `find_non_matching_skills`, is case-sensitive (`"Python"` != `"python"`).

---

### B. Software Engineering Concepts

#### 1. Client–Server Architecture & Server-Side Rendering (SSR)
- **Non-technical:** Your browser asks the Python server for pages; the server builds the complete webpage with all data filled in and sends it back.
- **Technical:** Stateless HTTP request/response cycle over TCP where Flask renders Jinja2 templates server-side into HTML documents.
- **Why needed:** Centralizes Python NLP libraries (`PyMuPDF`, `scikit-learn`, `matplotlib`) on the server while keeping the client thin.
- **Implementation & Location:** `app.py` (`render_template(...)`) and `templates/*.html`.
- **Example:** `return render_template('candidate_details.html', resume_details=resume_details, ...)`
- **Alternative:** Decoupled JSON REST API (Flask/FastAPI) + SPA frontend (React/Vue).
- **Trade-offs:** (+) Simple deployment, no CORS or JS bundler complexity; (-) Full page reloads on navigation and tight coupling between HTML and Python data structures.

#### 2. Separation of Concerns / Modular Programming
- **Non-technical:** Keeping "web traffic & user accounts" in one file and "resume reading & math" in another file so the code stays organized.
- **Technical:** Partitioning HTTP routing/session/plotting (`app.py`) from document parsing, web scraping, and NLP scoring (`resume_parser.py`).
- **Why needed:** Improves readability and allows `resume_parser.py` functions to be imported or tested independently of Flask routes.
- **Implementation & Location:** `app.py` line 8 imports 4 functions from `resume_parser.py`.
- **Example:** Commit `6559501` extracted parsing logic out of the original monolithic `app.py` into `resume_parser.py`.
- **Alternative:** Single-file app or layered MVC/Blueprints + `services/` + `repositories/` packages.
- **Trade-offs:** (+) Clean 2-module split; (-) `app.py` still mixes HTTP routing, raw SQL, and Matplotlib plotting in one file.

#### 3. Post/Redirect/Get (PRG) Pattern
- **Non-technical:** After you submit a form (like uploading resumes or signing up), the server sends you to a fresh results page so hitting "Refresh" won't accidentally re-upload everything.
- **Technical:** Handling `POST` mutations and returning an HTTP `302` redirect (`redirect(url_for(...))`) to a `GET` view endpoint.
- **Why needed:** Prevents duplicate form resubmissions on browser reload.
- **Implementation & Location:** `app.py` in `signup()` (L86), `login()` (L111), `admin_login()` (L47), and `index()` (L186).
- **Example:** `POST /` processes uploads and returns `redirect(url_for('candidate_details'))`.
- **Alternative:** Rendering results directly in response to `POST /` or returning JSON to `fetch()`.
- **Trade-offs:** (+) Safe page refresh on `/candidate_details`; (-) Requires server-side state (currently unsafe globals) to pass results across the redirect.

---

### C. Database Concepts

#### 1. Relational Database Management & Primary/Unique Constraints
- **Non-technical:** Storing user accounts in an organized spreadsheet-like table where every user gets a unique ID number and no two users can share the same email.
- **Technical:** Using MySQL (`DAML.users`) with a relational tuple structure `(id, username, email, password)` queried via SQL.
- **Why needed:** User accounts must survive server restarts unlike in-memory Python lists.
- **Implementation & Location:** `app.py` lines 15–21, 71–83, 100–103, 203–206.
- **Example:** `cursor.execute("SELECT id, username, email FROM users")`.
- **Alternative:** SQLite for single-node local setups, PostgreSQL, or SQLAlchemy ORM.
- **Trade-offs:** (+) Familiar SQL persistence; (-) Requires external MySQL service running locally and manual table creation.

#### 2. Explicit Transaction Commit
- **Non-technical:** Saving changes permanently only after the database finishes inserting the new user cleanly.
- **Technical:** Calling `mysql.connection.commit()` after `INSERT INTO users ...` to persist the transaction atomically (ACID durability/atomicity).
- **Why needed:** Without `commit()`, InnoDB/MySQLdb transactions roll back when the connection closes.
- **Implementation & Location:** `app.py` line 82 (`signup()`).
- **Example:** `cursor.execute("INSERT INTO users ..."); mysql.connection.commit(); cursor.close()`.
- **Alternative:** Autocommit mode or ORM session context managers.
- **Trade-offs:** (+) Explicit control over write persistence; (-) No `try/except/rollback` around errors, and duplicate-email branch (L77) returns before `cursor.close()`.

---

### D. AI / ML & NLP Concepts

#### 1. Text Preprocessing & Stopword Removal
- **Non-technical:** Cleaning up text before comparing it—turning everything lowercase, stripping punctuation, and removing common filler words like "the", "and", or "is".
- **Technical:** Regex normalization (`re.sub(r'\W+', ' ', text).lower().split()`) followed by filtering tokens present in NLTK's English `STOP_WORDS` set.
- **Why needed:** Prevents high-frequency function words and capitalization/punctuation differences from distorting similarity scores.
- **Implementation & Location:** `resume_parser.py` -> `preprocess(text)` (lines 124–126) and `extract_skills(text)` (line 60).
- **Example:** `"Python, and SQL!"` -> `"python sql"`.
- **Alternative:** Lemmatization/stemming, spaCy tokenizer, or preserving technical tokens like `C++` / `C#` / `.NET` (which `\W+` currently strips to `c` / `net`).
- **Trade-offs:** (+) Simple and fast; (-) `\W+` destroys punctuation-significant tech names (`C++` -> `c`, `C#` -> `c`, `Node.js` -> `node js`).

#### 2. TF-IDF Vectorization (Term Frequency–Inverse Document Frequency)
- **Non-technical:** Converting two pieces of text into lists of numbers that give higher weight to important, distinctive words and lower weight to words that appear everywhere.
- **Technical:** Feature extraction (`sklearn.feature_extraction.text.TfidfVectorizer`) weighting term $t$ in document $d$ across a corpus $D$ as $\text{TF-IDF}(t, d) = \text{tf}(t, d) \times \text{idf}(t, D)$.
- **Why needed:** Machine similarity algorithms require numerical vectors rather than raw text strings.
- **Implementation & Location:** `resume_parser.py` -> `calculate_similarity()` (lines 149–157).
- **Example:** `tfidf_matrix_skills = vectorizer.fit_transform([resume_skills_text, job_skills_text])`.
- **Alternative:** Bag-of-Words (`CountVectorizer`), Word2Vec/GloVe, or dense transformer embeddings (`sentence-transformers`).
- **Trade-offs:** (+) Zero external model weights, fast; (-) Fitting TF-IDF on only 2 documents (`[resume, job]`) gives minimal IDF discrimination (only words in 1 doc vs both docs differ in IDF) and cannot match semantic synonyms.

#### 3. Cosine Similarity
- **Non-technical:** Measuring how closely two text profiles point in the "same direction" of topics, producing a score from `0%` (nothing in common) to `100%` (identical word profile).
- **Technical:** Computing the cosine of the angle between two TF-IDF vectors $\mathbf{A}$ and $\mathbf{B}$:
  $$\text{cosine\_similarity}(\mathbf{A}, \mathbf{B}) = \frac{\mathbf{A} \cdot \mathbf{B}}{\|\mathbf{A}\| \, \|\mathbf{B}\|}$$
- **Why needed:** Length-normalized similarity metric so longer resumes or longer job posts aren't unfairly favored purely by word count.
- **Implementation & Location:** `resume_parser.py` -> `calculate_similarity()` (lines 153, 157, 159), computing `education_similarity`, `skills_similarity`, and averaging them into `overall_similarity`.
- **Example:** `skills_similarity = cosine_similarity(tfidf_matrix_skills[0:1], tfidf_matrix_skills[1:2])[0][0]`.
- **Alternative:** Jaccard similarity, BM25, or neural cross-encoder reranking.
- **Trade-offs:** (+) Length-invariant and bounded in $[0, 1]$ for non-negative TF-IDF; (-) Treats vocabulary purely syntactically (lexical overlap only).

#### 4. Information Retrieval Evaluation Metrics (Precision, Recall, F1 Score)
- **Non-technical:**
  - **Precision:** Out of all the skills on the candidate's resume, what fraction actually appeared in the job description?
  - **Recall:** Out of all the words in the job description, what fraction did the candidate's resume cover?
  - **F1 Score:** A balanced single score combining Precision and Recall.
- **Technical:** Token-set overlap treating `job_skills_set` as the ground-truth positive set and `resume_skills_set` as predicted positives:
  $$\text{Precision} = \frac{TP}{TP + FP}, \quad \text{Recall} = \frac{TP}{TP + FN}, \quad F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$$
- **Why needed:** Complements cosine similarity with exact overlap ratios.
- **Implementation & Location:** `resume_parser.py` -> `calculate_evaluation_metrics(resume_skills, job_skills)` (lines 128–140).
- **Example:** Note that `job_skills` passed from `calculate_similarity` (L162) is the **entire `job_description` text**, not just extracted skills—so `false_negatives` includes every non-skill word in the job posting, typically making `recall` and `f1` very small. Also note `similarity_score.html` renders the `0–1` decimals with a `%` sign (e.g., `0.25%` instead of `25%`).
- **Alternative:** Extract structured skill taxonomy from the job description first (via NER or a curated skills dictionary) before computing Precision/Recall/F1.
- **Trade-offs:** (+) Transparent formula; (-) Unfiltered full job-description denominator skews Recall downward.

### Performance Metrics (Observed Architecture Characteristics)
- **Actual Benchmark Data:** None recorded in the repository.
- **Algorithmic Complexity per Resume:**
  - Text extraction: Linear in page/paragraph count.
  - TF-IDF + Cosine Similarity: $O(V)$ where $V$ is the unique token count across the 2-document pair.
  - Network bottleneck: `get_job_description(job_url)` executes a synchronous blocking `requests.get(url)` once per batch submission.

---

### E. Security Concepts

#### 1. Salted Adaptive Password Hashing (Bcrypt)
- **Non-technical:** Scrambling user passwords with a one-way mathematical lock so even someone reading the database cannot see the original passwords.
- **Technical:** Blowfish-based adaptive hashing with automatic per-password random salts via `Flask-Bcrypt`.
- **Why needed:** Protects user credentials against database leaks and rainbow-table attacks.
- **Implementation & Location:** `app.py` -> `signup()` (L80) and `login()` (L105).
- **Example:** `hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')`.
- **Alternative:** Argon2 (`argon2-cffi`) or `werkzeug.security.generate_password_hash` (PBKDF2/scrypt).
- **Trade-offs:** (+) Intentionally slow against brute force; (-) Currently applied **only** to `users` in MySQL, **not** to `ADMIN_PASSWORD` in `app.py` (L35).

#### 2. SQL Injection Prevention (Parameterized Queries)
- **Non-technical:** Keeping user-typed text (like an email address) strictly separate from database commands so nobody can trick the database into running malicious instructions.
- **Technical:** Binding user inputs safely via `%s` placeholder parameters passed as a tuple to `cursor.execute(query, params)`.
- **Why needed:** Prevents attackers from injecting arbitrary SQL via signup/login forms.
- **Implementation & Location:** `app.py` lines 72, 81, 101.
- **Example:** `cursor.execute("SELECT * FROM users WHERE email = %s", (email,))`.
- **Alternative:** SQLAlchemy ORM / Core query builders.
- **Trade-offs:** (+) Eliminates SQL injection in those queries; (-) Easy to forget if new raw SQL queries are added later without parameterization.

#### 3. XSS Auto-Escaping (Jinja2)
- **Non-technical:** Automatically neutralizing HTML/script characters inside resume text before displaying it in a browser so a crafted resume cannot run malicious scripts.
- **Technical:** Flask enables Jinja2 HTML auto-escaping by default for `.html` templates, escaping `<`, `>`, `&`, `"`, `'`.
- **Why needed:** Extracted resume fields (`name`, `skills`, `experience`) come from untrusted third-party documents.
- **Implementation & Location:** All `templates/*.html` rendering `{{ ... }}`.
- **Trade-offs:** (+) Built into Flask/Jinja2 automatically; (-) One place in `index.html` client-side JS (L110–L111) interpolates `file.name` into `innerHTML` directly (DOM-based XSS risk if a filename contains HTML tags).

---

### F. Infrastructure & Runtime Concepts

- **Headless Plotting Backend (`Agg`):** `matplotlib.use('Agg')` (and `plt.switch_backend('Agg')`) configures Matplotlib to render raster PNGs without needing an X11/Cocoa GUI display thread—essential for web servers handling requests on background/worker threads (`app.py` L6, L31).
- **Development Server Mode (`debug=True`):** `app.run(debug=True)` enables auto-reloading and the Werkzeug interactive debugger (`app.py` L257)—helpful locally, unsafe in production.
- *(Not present in this repo: Docker, CI/CD pipelines, reverse proxies, cloud IaC, or `.env` loading via `python-dotenv`.)*

---

## 19. Security, Testing, Deployment, and Configuration

### A. Security

| Area | Current State in Codebase | Risk / Notes |
| :--- | :--- | :--- |
| **Password Protection** | Regular user passwords hashed via `Flask-Bcrypt` | Strong for user accounts; admin password is stored as plaintext string in `app.py` (L35) |
| **Secrets Management** | `app.secret_key`, `MYSQL_PASSWORD`, and `ADMIN_PASSWORD` are hardcoded literals in `app.py` (L13, L17, L35) | **High Risk** — secrets are committed in Git history; should be moved to environment variables (`os.environ.get`) and rotated |
| **Authorization Checks** | `/` checks `loggedin`; `/dashboard` checks `admin_loggedin` | `/candidate_details`, `/similarity_score`, `/visualization_graph`, `/similarity_bar_chart` lack session checks |
| **CSRF Protection** | **Not implemented** (no `Flask-WTF` / CSRF tokens on POST forms) | Vulnerable to Cross-Site Request Forgery on `/login`, `/signup`, `/admin_login`, and `/` |
| **Admin Logout Bug** | `dashboard.html` (L22) links Logout to `/logout` instead of `/logout_admin` | Clicking Logout from the Admin Dashboard does **not** clear `session['admin_loggedin']` |
| **SSRF / Scraping Risk** | `get_job_description(url)` passes user-supplied `job_url` straight to `requests.get(url)` with no URL scheme/host validation or timeout | Potential Server-Side Request Forgery (SSRF) against internal network endpoints and indefinite thread hangs |
| **Upload Validation** | Checks only extension (`filename.split('.')[-1].lower() in ['pdf', 'docx']`); no file size cap (`MAX_CONTENT_LENGTH`) or MIME/magic-byte check | Large files can exhaust server memory |
| **Production Debug Mode** | `app.run(debug=True)` in `app.py` L257 | Exposes Werkzeug debugger (arbitrary code execution risk if exposed publicly) |

*Note: Per security best practices, actual hardcoded credential strings from `app.py` are intentionally omitted here; rotate any committed credentials before deploying.*

### B. Testing

- **Current Automated Test Coverage:** **None.** There is no `tests/` directory, no `pytest` or `unittest` files, and no CI test workflow in the repository. (Verified during repository inspection: `pytest` is installed globally in Python, not used by this project.)
- **Manual / Recommended Test Matrix:**

| Test Case ID | Scope | Steps / Input | Expected Result | Observed Code Behavior / Known Gap |
| :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Auth / Signup | Submit `/signup` with new email | Row inserted with bcrypt hash; redirect to `/login` | Implemented (`app.py` L80–L86) |
| **TC-02** | Auth / Duplicate Email | Submit `/signup` with existing email | Popup modal `"Email Already Registered"` appears | Implemented (`app.py` L75–L77, `signup.html` L224–L228); cursor is not closed on early return |
| **TC-03** | Auth / Login | Submit `/login` with invalid password | User sees visible error alert | `flash(..., 'danger')` runs, but `login.html` has no flash-rendering block, so failure is silent in UI |
| **TC-04** | Admin Login Failure | Submit `/admin_login` with wrong credentials | Red error banner displays | `app.py` flashes category `'danger'`, but `admin_login.html` checks `category == 'error'`, so banner renders green |
| **TC-05** | Resume Parsing | Upload valid `.pdf` and `.docx` + reachable `job_url` | Redirect to `/candidate_details` with extracted info & PNG pie charts | Implemented; accuracy depends on resume headings matching regexes |
| **TC-06** | Unsupported File Upload | Upload `.txt` or `.jpg` only | Graceful validation message on `/` | Skipped silently (`continue`), redirects to `/candidate_details`, which redirects back to `/` with no feedback |
| **TC-07** | Similarity Score Display | Visit `/similarity_score` after analysis | Precision/Recall/F1 displayed accurately | `calculate_evaluation_metrics` returns `0.00–1.00`, but template appends `%` (e.g., `0.33%` instead of `33%`) |
| **TC-08** | Stopword-Only / Empty Resume | Upload empty PDF or image-only scanned PDF | Graceful `0%` score or validation error | `TfidfVectorizer().fit_transform` raises `ValueError: empty vocabulary` -> HTTP 500 crash |

### C. Deployment

- **Current Hosting / Deployment State:** Configured strictly for **local development** (`http://127.0.0.1:5000/` via Flask's built-in development server and `localhost` MySQL). There is no `Dockerfile`, `Procfile`, `gunicorn`/`uwsgi` config, Nginx config, or cloud manifest.
- **Prerequisites for Productionizing (Recommended Path):**
  1. Refactor global lists into per-user/database/Redis storage and store charts with UUID filenames (or base64 data URIs) before running multiple WSGI workers (`gunicorn -w 4 app:app`), otherwise workers will not share `resume_details` and will overwrite each other's PNGs.
  2. Externalize `SECRET_KEY`, MySQL credentials, and hashed `ADMIN_PASSWORD_HASH` via environment variables.
  3. Serve static files via Nginx or a CDN behind HTTPS and set `debug=False`.

### D. Configuration

Configuration currently lives directly in `app.py` (lines 13–35) rather than a `.env` or `config.py` file:

| Setting Key / Variable | Location | Current / Expected Format | Purpose |
| :--- | :--- | :--- | :--- |
| `app.secret_key` | `app.py` L13 | String (currently hardcoded; replace with `<FLASK_SECRET_KEY>` env var) | Signs Flask session cookies |
| `app.config['MYSQL_HOST']` | `app.py` L15 | `'localhost'` (or MySQL hostname) | MySQL server host |
| `app.config['MYSQL_USER']` | `app.py` L16 | `'root'` (or dedicated DB user) | MySQL login username |
| `app.config['MYSQL_PASSWORD']` | `app.py` L17 | String (currently hardcoded; replace with `<MYSQL_PASSWORD>` env var) | MySQL login password |
| `app.config['MYSQL_DB']` | `app.py` L18 | `'DAML'` | Target MySQL schema name |
| `ADMIN_USERNAME` | `app.py` L34 | `'admin'` (development default) | Admin portal username |
| `ADMIN_PASSWORD` | `app.py` L35 | String (currently hardcoded; replace with hashed env var) | Admin portal password |

---

## 20. Limitations, Future Scope, and Troubleshooting

### Current Limitations & Known Bugs
1. **`requirements.txt` Dependency Drift:**
   - Lists `flask-mysql-connector`, while `app.py` imports `flask_mysqldb` (`Flask-MySQLdb`, which requires native MySQL C client headers / `mysqlclient`).
   - Missing `python-docx` even though `resume_parser.py` executes `import docx`.
   - Lists `spacy`, which is unused in the current code.
2. **Global Mutable State (Not Multi-User Safe):** `resume_details`, `similarity_scores`, `pie_chart_images`, and `non_matching_skills_list` are global variables overwritten on every `POST /`. Two simultaneous users will corrupt each other's results and chart PNGs (`static/similarity_pie_chart_0.png`, `static/similarity_bar_chart.png`).
3. **Regex-Only Extraction Fragility:** Multi-column PDF layouts, scanned/image-only PDFs (no OCR), non-English resumes, or unconventional headings (e.g., *"Core Competencies"* instead of *"Skills"*) produce incomplete extractions or `'N/A'`.
4. **Education Similarity Bug (`resume_parser.py` L152):** `education_similarity` runs `fit_transform([resume_text, job_description])` comparing preprocessed `resume_text` against raw/unpreprocessed `job_description` (unlike `skills_similarity`, which uses `preprocess(job_description)`).
5. **Precision / Recall / F1 Scaling Bug:** `calculate_evaluation_metrics` returns `0.0–1.0` fractions, but `similarity_score.html` renders them with `%` (`{{ ... }}%`). Furthermore, comparing `resume_skills` against *every word* in `job_description` penalizes Recall heavily.
6. **Non-Matching Skills Extraction Limitation:** `find_non_matching_skills` calls `extract_skills(job_description)` expecting resume-like headings (`Skills ... Experience`) inside arbitrary job-board HTML text, and uses case-sensitive set difference.
7. **Incomplete Admin Dashboard UI (`dashboard.html`):**
   - Logout button calls `url_for('logout')` instead of `logout_admin`.
   - "Pending Reviews" stat card is blank (`<p ...></p>`).
   - "Edit" and "Delete" buttons on each user row have no JavaScript handlers or backend routes.
8. **Flash Message Rendering Issues:** `login.html` and `index.html` do not render `get_flashed_messages()`, and `admin_login.html` checks `category == 'error'` instead of `'danger'`.
9. **Dead / Unused Files:** `static/styles.css` and `templates/non_matching_skills.html` are unused; `uploads/` is unused; `sklearn.metrics` imports (`precision_score`, `recall_score`, `f1_score`) in `resume_parser.py` are unused.
10. **Synchronous Blocking & Lack of Error Handling:** Slow/blocked job URLs freeze the request thread; image-only PDFs or empty inputs crash `TfidfVectorizer` with a `500` error.

### Future Improvements
- **Fix Packaging & Config:** Update `requirements.txt` (`Flask-MySQLdb`, `python-docx`, remove unused `spacy`/`flask-mysql-connector`), move secrets to `.env` via `python-dotenv`, and remove `__pycache__`/`.DS_Store` from Git tracking.
- **Per-User Database Persistence:** Add `jobs`, `candidates`, and `analysis_results` MySQL tables linked by `user_id` (foreign key to `users.id`) so results persist across sessions and concurrent users never collide.
- **Semantic NLP / Embeddings:** Replace or augment TF-IDF + regex with a curated skills taxonomy, `spaCy` NER (or transformer embeddings like `sentence-transformers`), and OCR fallback (`pytesseract`) for scanned PDFs.
- **Fix Scoring & UI Bugs:** Scale Precision/Recall/F1 to `0–100%` (or remove `%`), preprocess `job_description` consistently for `education_similarity`, wire flash alerts on `login.html`, fix `admin_login.html` `'danger'` styling, and fix `dashboard.html` Logout link + Edit/Delete endpoints.
- **Automated Testing:** Add `pytest` unit tests for `resume_parser.py` (mocked PDF/DOCX streams and HTML job fixtures) and Flask `app.test_client()` integration tests.

---

### Installation, Local Run, Test & Deployment Instructions

#### 1. Prerequisites
- Python 3.10+ (tested in local environment with Python `3.14.4`)
- MySQL Server running locally (plus MySQL C client dev headers if building `mysqlclient` from source, e.g., `brew install mysql-client pkg-config` on macOS)
- Internet access on first import so `nltk.download('punkt')` and `nltk.download('stopwords')` succeed

#### 2. Installation & Setup
```bash
# 1. Clone the repository
git clone https://github.com/ankit-5002/Automated-Resume-Parser-
cd Automated-Resume-Parser-

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# 3. Install dependencies from requirements.txt plus actual code imports missing from it
pip install -r requirements.txt
pip install Flask-MySQLdb python-docx
```

#### 3. Database Configuration
Start MySQL and run:
```sql
CREATE DATABASE IF NOT EXISTS DAML;
USE DAML;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL
);
```
Update `MYSQL_HOST`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DB`, `app.secret_key`, and admin credentials in `app.py` (lines 13–18, 34–35) to match your local setup.

#### 4. Running Locally
```bash
python3 app.py
```
Open `http://127.0.0.1:5000/` (redirects to `/introduction`). Admin login is at `http://127.0.0.1:5000/admin_login`.

#### 5. Running Tests
No automated test suite exists yet. To verify imports and run a basic Flask smoke check without starting a server:
```bash
python3 -c "import app, resume_parser; print('Imports OK:', len(app.url_map._rules), 'routes registered')"
```

---

### Troubleshooting Common Errors

| Error / Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| `ModuleNotFoundError: No module named 'flask_mysqldb'` | `requirements.txt` lists `flask-mysql-connector` instead of `Flask-MySQLdb` | Install `pip install Flask-MySQLdb` (ensure `mysql-client` and `pkg-config` are installed on macOS/Linux) |
| `ModuleNotFoundError: No module named 'docx'` | `python-docx` is missing from `requirements.txt` | Run `pip install python-docx` |
| `MySQLdb.OperationalError: (1049, "Unknown database 'DAML'")` or `(1045, "Access denied...")` | `DAML` database not created or `MYSQL_PASSWORD`/`MYSQL_USER` in `app.py` mismatch local MySQL | Create `DAML` database + `users` table and update credentials in `app.py` |
| `LookupError` / SSL error on startup in `resume_parser.py` | `nltk.download('punkt')` / `nltk.download('stopwords')` failed offline | Connect to internet once or pre-populate `~/nltk_data` |
| `ValueError: empty vocabulary; perhaps the documents only contain stop words` | Scanned image-only PDF (`get_text()` returns `""`) or resume has no `Skills`/`Education` text | Ensure PDFs contain selectable text (not flat scans) and standard `Skills`/`Education` headings |
| `requests.exceptions.RequestException` when submitting `/` | Target job URL blocked bot requests, timed out, or is malformed | Verify URL starts with `https://` and returns readable HTML (note: many job boards like LinkedIn/Indeed block plain `requests.get`) |
| Wrong scores or overwritten charts after another user submits | Shared global lists and static filenames in `app.py` | Run single-user locally; refactor to per-user DB/session storage for multi-user use |

---

## Glossary

| Term | Plain-Language Meaning |
| :--- | :--- |
| **Flask** | A lightweight Python framework for building websites and handling web URLs. |
| **Jinja2** | The template engine inside Flask that inserts Python data (like candidate names) into HTML files. |
| **MySQL** | A structured SQL database system that stores user accounts in tables. |
| **Bcrypt** | A secure one-way hashing algorithm that scrambles passwords with random salts before saving them. |
| **PyMuPDF (`fitz`)** | A fast Python library for extracting text from PDF documents. |
| **BeautifulSoup** | A Python library that parses HTML web pages to extract readable text. |
| **Stopwords** | Common words (e.g., *the*, *is*, *and*) removed so they don't distort text matching. |
| **TF-IDF** | *Term Frequency–Inverse Document Frequency*: a scoring formula that highlights distinctive words between documents. |
| **Cosine Similarity** | A mathematical measure (`0` to `1`) of how similar two text vectors are regardless of document length. |
| **Precision / Recall / F1** | Metrics comparing matched tokens against extra tokens (Precision) and missed tokens (Recall), combined into F1. |
| **Matplotlib (`Agg`)** | A Python charting library configured in non-interactive mode to save PNG images directly to disk. |
| **PRG Pattern** | *Post/Redirect/Get*: redirecting after a form submission so refreshing the browser doesn't resubmit data. |

---

## Version History

Derived directly from repository `git log`:

| Commit | Date | Author | Summary of Changes |
| :--- | :--- | :--- | :--- |
| `0f6b1f3` | 2025-07-31 | Ankit Kumar | Initial commit (`README.md`) |
| `fb08dbe` | 2025-08-02 | Ankit Kumar | Initial upload of monolithic `app.py` (355 lines, including Selenium LinkedIn job scraping and `Resume_Project` DB) and `requirements.txt` (10 lines) |
| `6559501` | 2026-08-15 | ANKIT KUMAR | **Enhancements:** Extracted `resume_parser.py` (182 lines), added all 11 HTML templates, `static/` CSS & chart PNGs, switched `app.py` to `DAML` DB and URL-based scraping (removing Selenium & `calculate_ats_score`) |
| `21fab7f` / `9c27529` / `3c031c7` | 2026-08-16 | ANKIT KUMAR | Expanded `README.md` with features, installation, MySQL setup, usage, and admin access docs |
| `531745f` | 2026-08-16 | ANKIT KUMAR | Merge branch `'main'` of `https://github.com/ankit-5002/Automated-Resume-Parser-` |

---

## References

- **Flask Documentation:** https://flask.palletsprojects.com/
- **Flask-MySQLdb:** https://flask-mysqldb.readthedocs.io/
- **Flask-Bcrypt:** https://flask-bcrypt.readthedocs.io/
- **PyMuPDF (`fitz`):** https://pymupdf.readthedocs.io/
- **python-docx:** https://python-docx.readthedocs.io/
- **BeautifulSoup4:** https://www.crummy.com/software/BeautifulSoup/bs4/doc/
- **NLTK:** https://www.nltk.org/
- **scikit-learn (`TfidfVectorizer` & `cosine_similarity`):** https://scikit-learn.org/stable/modules/feature_extraction.html
- **Matplotlib:** https://matplotlib.org/stable/

---

## Credits and Contributors

- **Primary Author / Maintainer (Git History):** Ankit Kumar (`ankit-5002`, GitHub: `https://github.com/ankit-5002/Automated-Resume-Parser-`)
- **Project Attribution (Template Footers):** *"Made By Hacker Group ⚡"* (`introduction.html`, `candidate_details.html`, `admin_login.html`, `visualization_graph.html`, `similarity_bar_chart.html`)

---

## Documentation Completeness Checklist

1. **Project understanding**
   - [x] A non-technical person can explain what the project does.
   - [x] The problem and proposed solution are clearly documented.
   - [x] All users and roles are identified (actual codebase roles only).
   - [x] Every major and minor feature is explained.
   - [x] Complete user journeys are documented.
2. **Technical understanding**
   - [x] Every technology and its observed/installed version is documented.
   - [x] The Mermaid architecture diagram reflects the actual system.
   - [x] The directory structure is explained file by file.
   - [x] Frontend and backend implementations are documented.
   - [x] Database tables, fields, and relationships are covered.
   - [x] Every route/endpoint is documented.
   - [x] Authentication and authorization (including gaps) are explained.
   - [x] Major data flows are documented.
3. **Concepts and implementation**
   - [x] All important programming concepts actually used are explained.
   - [x] Algorithms and design patterns are documented.
   - [x] AI/ML & NLP concepts (TF-IDF, cosine similarity, stopwords, P/R/F1) are explained.
   - [x] Each concept is linked to its actual file/function implementation.
   - [x] Technology choices and trade-offs are justified.
4. **Operations and maintenance**
   - [x] Installation and setup instructions account for `requirements.txt` discrepancies.
   - [x] Configuration variables are documented without exposing actual secrets.
   - [x] Testing status and concrete test cases/known bugs are included.
   - [x] Local run and production deployment requirements are documented.
   - [x] Known bugs and limitations are listed.
   - [x] Troubleshooting and future scope are documented.
