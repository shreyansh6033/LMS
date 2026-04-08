from __future__ import annotations

import datetime as dt
import os
import secrets

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

try:
    import firebase_admin
    from firebase_admin import auth as firebase_auth
    from firebase_admin import credentials as firebase_credentials
except Exception:  # pragma: no cover - optional dependency
    firebase_admin = None
    firebase_auth = None
    firebase_credentials = None

db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = "login"


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="member")
    issues = db.relationship("Issue", back_populates="user")
    reservations = db.relationship("Reservation", back_populates="user")

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class Book(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    author = db.Column(db.String(120), nullable=True)
    available = db.Column(db.Boolean, nullable=False, default=True)
    issues = db.relationship("Issue", back_populates="book")
    reservations = db.relationship("Reservation", back_populates="book")


class Reservation(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    book_id = db.Column(db.Integer, db.ForeignKey("book.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    request_date = db.Column(db.Date, nullable=False, default=dt.date.today)
    status = db.Column(db.String(20), nullable=False, default="pending")

    book = db.relationship("Book", back_populates="reservations")
    user = db.relationship("User", back_populates="reservations")


class Issue(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    book_id = db.Column(db.Integer, db.ForeignKey("book.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    issue_date = db.Column(db.Date, nullable=False)
    due_date = db.Column(db.Date, nullable=False)
    return_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(20), nullable=False, default="issued")

    book = db.relationship("Book", back_populates="issues")
    user = db.relationship("User", back_populates="issues")
    notifications = db.relationship("Notification", back_populates="issue")

    @property
    def is_overdue(self) -> bool:
        if self.return_date is not None:
            return False
        return dt.date.today() > self.due_date

    @property
    def days_left(self) -> int:
        if self.return_date is not None:
            return 0
        return (self.due_date - dt.date.today()).days


class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    issue_id = db.Column(db.Integer, db.ForeignKey("issue.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=dt.datetime.utcnow)
    message = db.Column(db.String(255), nullable=False)
    read = db.Column(db.Boolean, nullable=False, default=False)

    issue = db.relationship("Issue", back_populates="notifications")


def _init_firebase() -> bool:
    if firebase_admin is None:
        return False

    if firebase_admin._apps:
        return True

    credentials_path = os.environ.get("FIREBASE_CREDENTIALS")
    if not credentials_path:
        return False

    cred = firebase_credentials.Certificate(credentials_path)
    firebase_admin.initialize_app(cred)
    return True


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-secret"),
        SQLALCHEMY_DATABASE_URI="sqlite:///lms.db",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        FIREBASE_API_KEY=os.environ.get("FIREBASE_API_KEY", "AIzaSyCIZNKEMPFruCibTR4uUvyC1eKlGDlxwGU"),
        FIREBASE_AUTH_DOMAIN=os.environ.get(
            "FIREBASE_AUTH_DOMAIN", "library-management-syste-10612.firebaseapp.com"
        ),
        FIREBASE_PROJECT_ID=os.environ.get("FIREBASE_PROJECT_ID", "library-management-syste-10612"),
        FIREBASE_APP_ID=os.environ.get("FIREBASE_APP_ID", "1:72164412612:web:508a21565ee1c538ed0d91"),
    )
    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    login_manager.init_app(app)

    with app.app_context():
        db.create_all()
        _seed_defaults()

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        return User.query.get(int(user_id))

    @app.route("/")
    @login_required
    def home():
        books = Book.query.order_by(Book.title).all()
        my_issues = Issue.query.filter_by(user_id=current_user.id).order_by(Issue.id.desc()).all()
        my_reservations = Reservation.query.filter_by(user_id=current_user.id).order_by(Reservation.request_date.desc()).all()
        stats = {
            "total_books": Book.query.count(),
            "issued_books": Issue.query.filter_by(status="issued").count(),
            "active_reservations": Reservation.query.filter_by(status="pending").count(),
        }
        return render_template(
            "index.html",
            books=books,
            issues=my_issues,
            reservations=my_reservations,
            stats=stats,
        )

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("home"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            user = User.query.filter_by(username=username).first()
            if user and user.check_password(password):
                login_user(user)
                return redirect(url_for("home"))
            flash("Invalid username or password.", "error")

        return render_template("login.html")

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if current_user.is_authenticated:
            return redirect(url_for("home"))

        if request.method == "POST":
            if not _init_firebase():
                flash("Firebase Admin SDK not configured. Set FIREBASE_CREDENTIALS.", "error")
                return redirect(url_for("admin_login"))

            id_token = request.form.get("id_token", "")
            if not id_token:
                flash("Firebase sign-in failed. Please try again.", "error")
                return redirect(url_for("admin_login"))

            try:
                decoded = firebase_auth.verify_id_token(id_token)
            except Exception:
                flash("Invalid Firebase token.", "error")
                return redirect(url_for("admin_login"))

            if not decoded.get("admin", False):
                flash("Admin access required.", "error")
                return redirect(url_for("admin_login"))

            email = (decoded.get("email") or "").strip().lower()
            if not email:
                flash("Admin email missing from Firebase profile.", "error")
                return redirect(url_for("admin_login"))

            user = User.query.filter_by(username=email).first()
            if not user:
                user = User(username=email, role="admin")
                user.set_password(secrets.token_urlsafe(24))
                db.session.add(user)
                db.session.commit()
            elif not user.is_admin:
                user.role = "admin"
                db.session.commit()

            login_user(user)
            return redirect(url_for("admin_dashboard"))

        firebase_config = {
            "apiKey": app.config["FIREBASE_API_KEY"],
            "authDomain": app.config["FIREBASE_AUTH_DOMAIN"],
            "projectId": app.config["FIREBASE_PROJECT_ID"],
            "appId": app.config["FIREBASE_APP_ID"],
        }
        return render_template("admin_login.html", firebase_config=firebase_config)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("home"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not username or not password:
                flash("Username and password are required.", "error")
                return redirect(url_for("register"))

            exists = User.query.filter_by(username=username).first()
            if exists:
                flash("That username is already taken.", "error")
                return redirect(url_for("register"))

            user = User(username=username, role="member")
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Account created. Please log in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/logout")
    @login_required
    def logout():
        logout_user()
        return redirect(url_for("login"))

    @app.route("/issue", methods=["GET", "POST"])
    @login_required
    def issue_book():
        books = Book.query.filter_by(available=True).order_by(Book.title).all()
        if request.method == "POST":
            book_id = request.form.get("book_id")
            days = request.form.get("days", "7")
            if not book_id:
                flash("Select a book to issue.", "error")
                return redirect(url_for("issue_book"))

            book = Book.query.get(int(book_id))
            if not book or not book.available:
                flash("That book is no longer available.", "error")
                return redirect(url_for("issue_book"))

            pending_reservations = (
                Reservation.query.filter_by(book_id=book.id, status="pending")
                .order_by(Reservation.request_date.asc())
                .all()
            )
            if pending_reservations and pending_reservations[0].user_id != current_user.id:
                flash("This book is reserved for another student. Please choose a different title.", "error")
                return redirect(url_for("issue_book"))

            try:
                days = int(days)
            except ValueError:
                days = 7
            days = max(1, min(days, 30))

            issue_date = dt.date.today()
            due_date = issue_date + dt.timedelta(days=days)

            issue = Issue(
                book=book,
                user=current_user,
                issue_date=issue_date,
                due_date=due_date,
            )
            book.available = False
            if pending_reservations and pending_reservations[0].user_id == current_user.id:
                pending_reservations[0].status = "fulfilled"
            db.session.add(issue)
            db.session.commit()

            flash(f"Issued '{book.title}' until {due_date}.", "success")
            return redirect(url_for("home"))

        return render_template("issue.html", books=books)

    @app.route("/return", methods=["GET", "POST"])
    @login_required
    def return_book():
        open_issues = Issue.query.filter_by(user_id=current_user.id, status="issued").all()
        if request.method == "POST":
            issue_id = request.form.get("issue_id")
            if not issue_id:
                flash("Select a book to return.", "error")
                return redirect(url_for("return_book"))

            issue = Issue.query.filter_by(id=int(issue_id), user_id=current_user.id).first()
            if not issue or issue.status != "issued":
                flash("Invalid issue selection.", "error")
                return redirect(url_for("return_book"))

            issue.return_date = dt.date.today()
            issue.status = "returned"
            issue.book.available = True
            db.session.commit()

            flash(f"Returned '{issue.book.title}'.", "success")
            return redirect(url_for("home"))

        return render_template("return.html", issues=open_issues)

    @app.route("/notify")
    @login_required
    def notify():
        _create_due_notifications(user_id=current_user.id)
        issues = Issue.query.filter_by(user_id=current_user.id, status="issued").all()
        notifications = Notification.query.join(Issue).filter(Issue.user_id == current_user.id).order_by(Notification.created_at.desc()).all()
        return render_template("notify.html", issues=issues, notifications=notifications)

    @app.route("/reserve", methods=["GET", "POST"])
    @login_required
    def reserve_book():
        books = Book.query.order_by(Book.title).all()
        if request.method == "POST":
            book_id = request.form.get("book_id")
            if not book_id:
                flash("Select a book to reserve.", "error")
                return redirect(url_for("reserve_book"))

            book = Book.query.get(int(book_id))
            if not book:
                flash("Book not found.", "error")
                return redirect(url_for("reserve_book"))

            if book.available:
                flash("This book is available now. Issue it directly instead of reserving.", "error")
                return redirect(url_for("issue_book"))

            existing = Reservation.query.filter_by(book_id=book.id, user_id=current_user.id, status="pending").first()
            if existing:
                flash("You already have a pending reservation for this book.", "error")
                return redirect(url_for("reserve_book"))

            reservation = Reservation(book=book, user=current_user)
            db.session.add(reservation)
            db.session.commit()
            flash(f"Reserved '{book.title}'. We'll notify you when it's available.", "success")
            return redirect(url_for("reserve_book"))

        my_reservations = Reservation.query.filter_by(user_id=current_user.id).order_by(Reservation.request_date.desc()).all()
        return render_template("reserve.html", books=books, reservations=my_reservations)

    @app.route("/reserve/cancel", methods=["POST"])
    @login_required
    def cancel_reservation():
        reservation_id = request.form.get("reservation_id")
        if not reservation_id:
            flash("Select a reservation to cancel.", "error")
            return redirect(url_for("reserve_book"))

        reservation = Reservation.query.filter_by(id=int(reservation_id), user_id=current_user.id).first()
        if not reservation or reservation.status != "pending":
            flash("Reservation not found or already closed.", "error")
            return redirect(url_for("reserve_book"))

        reservation.status = "cancelled"
        db.session.commit()
        flash("Reservation cancelled.", "success")
        return redirect(url_for("reserve_book"))

    @app.route("/admin")
    @login_required
    def admin_dashboard():
        if not current_user.is_admin:
            flash("Admin access required.", "error")
            return redirect(url_for("home"))

        users = User.query.order_by(User.username).all()
        books = Book.query.order_by(Book.title).all()
        reservations = Reservation.query.order_by(Reservation.request_date.desc()).all()
        return render_template("admin.html", users=users, books=books, reservations=reservations)

    @app.route("/admin/users", methods=["POST"])
    @login_required
    def admin_create_user():
        if not current_user.is_admin:
            flash("Admin access required.", "error")
            return redirect(url_for("home"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "member")
        if not username or not password:
            flash("Username and password are required.", "error")
            return redirect(url_for("admin_dashboard"))

        exists = User.query.filter_by(username=username).first()
        if exists:
            flash("That username is already taken.", "error")
            return redirect(url_for("admin_dashboard"))

        user = User(username=username, role=role if role in {"admin", "member"} else "member")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash("User created.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/books", methods=["POST"])
    @login_required
    def admin_add_book():
        if not current_user.is_admin:
            flash("Admin access required.", "error")
            return redirect(url_for("home"))

        title = request.form.get("title", "").strip()
        author = request.form.get("author", "").strip()
        if not title:
            flash("Book title is required.", "error")
            return redirect(url_for("admin_dashboard"))

        db.session.add(Book(title=title, author=author or None))
        db.session.commit()
        flash("Book added.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/notifications/generate", methods=["POST"])
    @login_required
    def generate_notifications():
        if not current_user.is_admin:
            flash("Admin access required.", "error")
            return redirect(url_for("home"))

        created = _create_due_notifications()
        flash(f"Generated {created} notification(s).", "success")
        return redirect(url_for("notify"))

    return app


def _seed_defaults() -> None:
    if User.query.count() == 0:
        admin = User(username="admin", role="admin")
        admin.set_password("admin123")
        db.session.add(admin)

    if Book.query.count() == 0:
        seed_books = [
            ("Python Programming", "A. Gupta"),
            ("Data Structures", "N. Sharma"),
            ("Artificial Intelligence", "S. Patel"),
            ("Machine Learning", "R. Iyer"),
            ("Operating System", "K. Singh"),
        ]
        for title, author in seed_books:
            db.session.add(Book(title=title, author=author))

    db.session.commit()


def _create_due_notifications(user_id: int | None = None) -> int:
    today = dt.date.today()
    soon = today + dt.timedelta(days=2)
    query = Issue.query.filter(Issue.status == "issued", Issue.due_date <= soon)
    if user_id is not None:
        query = query.filter(Issue.user_id == user_id)
    issues = query.all()
    created = 0

    for issue in issues:
        if issue.due_date < today:
            message = f"Overdue: '{issue.book.title}' was due on {issue.due_date}."
        else:
            message = f"Reminder: '{issue.book.title}' is due on {issue.due_date}."

        exists = Notification.query.filter_by(issue_id=issue.id, message=message).first()
        if exists:
            continue

        db.session.add(Notification(issue=issue, message=message))
        created += 1

        pending_reservations = Reservation.query.filter_by(book_id=issue.book_id, status="pending").count()
        if pending_reservations:
            reserve_message = (
                f"Pending reservation for '{issue.book.title}'. "
                f"Please return by {issue.due_date}."
            )
            reserve_exists = Notification.query.filter_by(issue_id=issue.id, message=reserve_message).first()
            if not reserve_exists:
                db.session.add(Notification(issue=issue, message=reserve_message))
                created += 1

    db.session.commit()
    return created


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
