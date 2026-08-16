# Automated Resume Parser

Automated Resume Parsing – A tool that extracts and organizes key information (skills, experience, education) from resumes using NLP techniques. It compares candidate profiles against a job description to calculate similarity scores and provides visualizations for better decision-making.

## Features
- **Resume Parsing**: Extracts information from PDF and DOCX files.
- **Job Description Matching**: Compares resumes against a given job URL.
- **Visualizations**: Generates similarity pie charts and bar charts.
- **Admin Dashboard**: View candidate details and analytics.
- **Authentication**: Secure user login and signup system using Flask and MySQL.

## Prerequisites
- Python 3.x
- MySQL Server

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/ankit-5002/Automated-Resume-Parser-
   cd Automated-Resume-Parser-
   ```

2. **Create a virtual environment (optional but recommended):**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows use `venv\Scripts\activate`
   ```

3. **Install the dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

   *Note: Ensure you download any required NLP models (like spaCy's `en_core_web_sm`) if needed by the `resume_parser.py`.*
   ```bash
   python -m spacy download en_core_web_sm
   ```

4. **Database Setup:**
   - Ensure MySQL is running on your system.
   - Create a database named `DAML`.
   - Update the database credentials in `app.py` if they differ from your local setup:
     ```python
     app.config['MYSQL_HOST'] = 'localhost'
     app.config['MYSQL_USER'] = 'root'
     app.config['MYSQL_PASSWORD'] = 'your_password'
     app.config['MYSQL_DB'] = 'DAML'
     ```
   - Ensure you create the required tables (e.g., `users` with `id`, `username`, `email`, `password`) in the `DAML` database.

## Running the Application

Start the Flask development server by running:
```bash
python app.py
```

The application will be accessible at `http://127.0.0.1:5000/`.

## Usage
1. Sign up for a new account or log in.
2. Enter the target Job Description URL and upload candidate resumes (PDF or DOCX).
3. Review the extracted candidate details, similarity scores, and analytical graphs.

## Admin Access
- The default admin login path is `/admin_login`.
- Default credentials (for testing purposes, check `app.py` for exact values):
  - **Username:** admin
  - **Password:** admin123
