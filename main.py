import os
from dotenv import load_dotenv
from flask import Flask, render_template, request, url_for, redirect, flash, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import Integer, String
from flask_login import UserMixin, login_user, LoginManager, login_required, current_user, logout_user
from urllib.parse import urlparse, urljoin

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')
SALT_LENGTH = 20


# ==========================================
# DATABASE CONFIGURATION
# ==========================================

class Base(DeclarativeBase):
    pass


app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
db = SQLAlchemy(model_class=Base)
db.init_app(app)


class User(UserMixin, db.Model):
    """Data model for user accounts."""
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(100), unique=True)
    password: Mapped[str] = mapped_column(String(1000))
    name: Mapped[str] = mapped_column(String(100))


with app.app_context():
    db.create_all()

# ==========================================
# AUTHENTICATION CONFIGURATION
# ==========================================

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Override default unauthorized access message
login_manager.login_message = "You need to login to view this page."
login_manager.login_message_category = "danger"


@login_manager.user_loader
def load_user(user_id):
    """Reload the user object from the user ID stored in the session."""
    return db.session.get(User, int(user_id))


def is_safe_url(target):
    """
    Mitigates Open Redirect vulnerabilities by ensuring the target URL
    is absolute and belongs to the current host application.
    """
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc


# ==========================================
# APPLICATION ROUTES
# ==========================================

@app.route('/')
def home():
    return render_template("index.html")


@app.route('/register', methods=['GET', 'POST'])
def register():
    """Handles new user registration and session initiation."""
    if request.method == 'POST':
        hashed_password = generate_password_hash(
            password=request.form['password'],
            method='scrypt',
            salt_length=SALT_LENGTH
        )

        new_user = User(
            email=request.form['email'],
            name=request.form["name"],
            password=hashed_password
        )

        db.session.add(new_user)
        db.session.commit()
        login_user(new_user)

        next_page = request.args.get('next')

        # Prevent Open Redirect attacks silently
        if next_page and not is_safe_url(next_page):
            return redirect(url_for('secrets'))

        # Route specific post-registration workflows
        if next_page == url_for('download'):
            next_page = url_for('secrets')
            flash('Account created! You can securely download your file below.', 'success')
        else:
            flash('Account created successfully.', 'success')

        return redirect(next_page or url_for('secrets'))

    return render_template("register.html")


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Authenticates existing users and manages post-login redirection."""
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        user = db.session.execute(db.select(User).where(User.email == email)).scalar()

        if user and check_password_hash(user.password, password):
            login_user(user)
            next_page = request.args.get('next')

            # Prevent Open Redirect attacks silently
            if next_page and not is_safe_url(next_page):
                return redirect(url_for('secrets'))

            # Route specific post-login workflows
            elif next_page == url_for('download'):
                flash('Logged in successfully! You can securely download your file below.', 'success')
                return redirect(url_for('secrets'))
            else:
                flash('Logged in successfully.', 'success')
                return redirect(next_page or url_for('secrets'))

        # Authentication failure: Flash generic error to prevent user enumeration
        flash('Invalid email or password. Please try again.', 'danger')

        # Preserve the intended destination after a failed attempt
        failed_next_page = request.args.get('next')
        if failed_next_page:
            return redirect(url_for('login', next=failed_next_page))
        return redirect(url_for('login'))

    return render_template("login.html")


@app.route('/secrets')
@login_required
def secrets():
    return render_template("secrets.html")


@app.route('/logout')
@login_required
def logout():
    """Terminates the user session."""
    logout_user()
    flash('You have been successfully logged out.', 'success')
    return redirect(url_for('home'))


@app.route('/download')
@login_required
def download():
    """Serves protected static files to authenticated users."""
    return send_from_directory('static/files', 'cheat_sheet.pdf')


if __name__ == "__main__":
    app.run(debug=True)