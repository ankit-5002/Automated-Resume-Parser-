import fitz  # PyMuPDF
import re
import nltk
import docx 
import requests
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from bs4 import BeautifulSoup
from sklearn.metrics import precision_score, recall_score, f1_score
from nltk.corpus import stopwords

# Ensure NLTK data is available
nltk.download('punkt')
nltk.download('stopwords')



STOP_WORDS = set(stopwords.words('english'))

# Function to extract email
def extract_email(text):
    email = re.findall(r'[\w\.-]+@[\w\.-]+', text)
    return email[0] if email else 'N/A'

# Function to extract phone number
def extract_phone(text):
    phone = re.findall(r'\+?\d[\d -]{8,}\d', text)
    return phone[0] if phone else 'N/A'

# Function to extract name
def extract_name(text):
    lines = text.strip().split('\n')
    for line in lines[:10]:
        if re.match(r'^[A-Z][a-zA-Z]+\s[A-Z][a-zA-Z]+', line):
            return line.strip()
    for line in lines[:10]:
        if re.search(r'(Name|Full Name):\s*(.*)', line, re.IGNORECASE):
            return line.split(':')[-1].strip()
    return 'N/A'

# Function to extract education
def extract_education(text):
    education = []
    lines = text.split('\n')
    for i, line in enumerate(lines):
        if "university" in line.lower() or "college" in line.lower() or "degree" in line.lower():
            education.append(line.strip())
        elif "bachelor" in line.lower() or "master" in line.lower() or "ph.d" in line.lower():
            education.append(line.strip())
            if i + 1 < len(lines):
                education.append(lines[i + 1].strip())
    return ', '.join(education) if education else 'N/A'

# Function to extract skills
def extract_skills(text):
    skills_section = re.search(r'(Skills|Technical Skills|Key Skills)([\s\S]*?)(Experience|Projects|Education|Certifications|$)', text, re.IGNORECASE)
    if skills_section:
        skills_text = skills_section.group(2)
        skills = re.split(r'[\n,;]', skills_text)
        skills = [skill.strip() for skill in skills if len(skill.strip()) > 1 and skill.strip().lower() not in STOP_WORDS]
        return set(skills)
    return set()

# Function to extract experience details
def extract_experience(text):
    experience_section = re.search(
        r'(Experience|Work History|Employment|Professional Experience|Career Summary|Relevant Experience)'
        r'([\s\S]*?)(Education|Skills|Certifications|$)', text, re.IGNORECASE
    )
    if experience_section:
        experience_text = experience_section.group(2)
        
        # Check for the start of Projects section and remove it from the experience text
        projects_start = re.search(r'(Projects|Project Work|Key Projects|Professional Projects|Notable Projects|Selected Projects)', experience_text, re.IGNORECASE)
        if projects_start:
            experience_text = experience_text[:projects_start.start()]

        experience = re.split(r'\n|\t|•|-', experience_text)  # Splits by lines or common bullet points
        experience = [exp.strip() for exp in experience if len(exp.strip()) > 2]
        return ', '.join(experience)
    return 'N/A'

# Function to extract projects
def extract_projects(text):
    projects_section = re.search(
        r'(Projects|Project Work|Key Projects|Professional Projects|Notable Projects|Selected Projects)'
        r'([\s\S]*?)(Experience|Education|Skills|Certifications|Achievements|$)', text, re.IGNORECASE
    )
    if projects_section:
        projects_text = projects_section.group(2)
        projects = re.split(r'\n|\t|•|-', projects_text)  # Splits by lines or common bullet points
        projects = [proj.strip() for proj in projects if len(proj.strip()) > 2]
        return ', '.join(projects)
    return 'N/A'

# Modified parse_resume function to handle both PDF and DOCX
def parse_resume(file, file_type):
    text = ""

    if file_type == "pdf":
        # Parse PDF using PyMuPDF
        doc = fitz.open(stream=file.read(), filetype="pdf")
        for page in doc:
            text += page.get_text()

    elif file_type == "docx":
        # Parse DOCX using python-docx
        doc = docx.Document(file)
        for paragraph in doc.paragraphs:
            text += paragraph.text + "\n"

    details = {
        'name': extract_name(text),
        'email': extract_email(text),
        'phone': extract_phone(text),
        'skills': extract_skills(text),
        'education': extract_education(text),
        'projects': extract_projects(text),
        'experience': extract_experience(text)  # Add experience extraction
    }
    return details

# Function to preprocess text
def preprocess(text):
    words = re.sub(r'\W+', ' ', text).lower().split()
    return ' '.join([word for word in words if word not in STOP_WORDS])

def calculate_evaluation_metrics(resume_skills, job_skills):
    resume_skills_set = set(preprocess(', '.join(resume_skills)).split())
    job_skills_set = set(preprocess(job_skills).split())

    true_positives = len(resume_skills_set.intersection(job_skills_set))
    false_positives = len(resume_skills_set - job_skills_set)
    false_negatives = len(job_skills_set - resume_skills_set)

    precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0
    recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0

    return round(precision , 2), round(recall , 2), round(f1 , 2)

# Modify the calculate_similarity function to return precision, recall, and F1
def calculate_similarity(resume_details, job_description):
    resume_text = preprocess(resume_details['education'])
    skills_text = ', '.join(resume_details['skills'])
    resume_skills_text = preprocess(skills_text)
    job_skills_text = preprocess(job_description)
    
    vectorizer = TfidfVectorizer()

    # Education Similarity
    tfidf_matrix_education = vectorizer.fit_transform([resume_text, job_description])
    education_similarity = cosine_similarity(tfidf_matrix_education[0:1], tfidf_matrix_education[1:2])[0][0]

    # Skills Similarity
    tfidf_matrix_skills = vectorizer.fit_transform([resume_skills_text, job_skills_text])
    skills_similarity = cosine_similarity(tfidf_matrix_skills[0:1], tfidf_matrix_skills[1:2])[0][0]

    overall_similarity = (skills_similarity + education_similarity) / 2

    # Evaluation Metrics
    precision, recall, f1 = calculate_evaluation_metrics(resume_details['skills'], job_description)

    return round(skills_similarity * 100, 2), round(education_similarity * 100, 2), round(overall_similarity * 100, 2), precision, recall, f1
def get_job_description(url):
    response = requests.get(url)
    soup = BeautifulSoup(response.content, 'html.parser')

    job_desc = soup.find(class_="jobDescriptionText")
    if job_desc:
        return job_desc.get_text()

    return soup.get_text()

# Function to find non-matching skills
def find_non_matching_skills(resume_skills, job_description):
    # Extract skills from the job description
    job_skills = extract_skills(job_description)

    # Find non-matching skills
    non_matching_skills = job_skills.difference(resume_skills)
    return non_matching_skills