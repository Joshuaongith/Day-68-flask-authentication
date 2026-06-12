Secure Flask Authentication System
A project built to practice and implement modern security best practices in Python and Flask. It focuses on secure authentication flows, safe user redirection, and clean, reusable HTML templates.

🚀 Key Features
Secure User Sessions: Uses Flask-Login to handle user sessions safely and persistently.

Password Cryptography: Passwords are hashed using Werkzeug's scrypt algorithm with a custom salt length, ensuring they are never stored in plain text.

Defensive Redirection: Includes custom URL validation to prevent Open Redirect vulnerabilities and protect against phishing when routing users.

Dynamic Interface: The Bootstrap 5 frontend automatically adjusts navigation and content depending on whether a user is logged in.

Protected Asset Delivery: Sensitive files are locked behind @login_required decorators and served securely via the backend, rather than through direct, public URLs.

Centralized Feedback: Uses a DRY (Don't Repeat Yourself) approach to message flashing, handling all success and error alerts in a single global template loop.

🛠️ Tech Stack
Backend: Python 3.x, Flask

Database: SQLite, SQLAlchemy (ORM)

Authentication: Flask-Login, Werkzeug.security

Frontend: HTML5, CSS3, Bootstrap 5, Jinja2

📦 Local Setup & Installation
Clone the repository
git clone https://github.com/YOUR_USERNAME/YOUR_REPO_NAME.git
cd YOUR_REPO_NAME

Set up the Environment Variables
Create a .env file in the root directory and add a secure secret key:
SECRET_KEY=your_super_secret_random_string_here

Install Dependencies
This project supports both standard pip and the modern uv package manager.

If using standard pip: Create a virtual environment, activate it, and run:
pip install -r requirements.txt

If using uv:
uv venv
uv pip sync requirements.txt

Run the Application
The SQLite database (users.db) will automatically initialize on the first run.
python main.py

Navigate to http://127.0.0.1:5000 in your browser to view the application.

🔒 Security Notes
The users.db and .env files are deliberately ignored via .gitignore to practice keeping user data and application secrets out of version control.

Static file downloads are routed through backend logic to ensure proper authorization checks run before anyone can download a file.
