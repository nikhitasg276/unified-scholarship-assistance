
from flask import (
    Flask, render_template, render_template_string, request, redirect,
    url_for, session, send_from_directory, abort
)
import mysql.connector
import os
import uuid

from dotenv import load_dotenv
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY is missing. Add it to your .env file.")

# EMAIL CONFIGURATION
app.config["MAIL_SERVER"] = "smtp.gmail.com"
app.config["MAIL_PORT"] = 587
app.config["MAIL_USE_TLS"] = True
app.config["MAIL_USERNAME"] = os.getenv("MAIL_USERNAME")
app.config["MAIL_PASSWORD"] = os.getenv("MAIL_PASSWORD")
app.config["MAIL_DEFAULT_SENDER"] = os.getenv("MAIL_USERNAME")

mail = Mail(app)

# DATABASE CONNECTION
def get_db_connection():
    return mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME"),
        port=int(os.getenv("DB_PORT", "3306"))
    )



# HOME PAGE
@app.route("/")
def home():
    return render_template("index.html")


# STUDENT REGISTRATION
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        phone = request.form["phone"].strip()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if password != confirm_password:
            return render_template(
                "register.html",
                error="Passwords do not match!"
            )

        if len(password) < 8:
            return render_template(
                "register.html",
                error="Password must contain at least 8 characters."
            )

        hashed_password = generate_password_hash(password)

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor()

            cursor.execute(
                """
                INSERT INTO students
                (name, email, phone, password)
                VALUES (%s, %s, %s, %s)
                """,
                (name, email, phone, hashed_password)
            )

            db.commit()

        except mysql.connector.IntegrityError:
            return render_template(
                "register.html",
                error="This email is already registered. Please login."
            )

        except mysql.connector.Error as e:
            return f"Database error: {e}"

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

        # SEND REGISTRATION EMAIL
        try:
            if app.config["MAIL_USERNAME"] and app.config["MAIL_PASSWORD"]:

                msg = Message(
                    subject="Registration Successful - Scholarship Platform",
                    recipients=[email]
                )

                msg.body = f"""
Hello {name},

Thank you for registering with our Unified Scholarship Assistance Platform.

Your account has been created successfully.

You can now login and explore available scholarships.

Regards,
Scholarship Assistance Team
"""

                mail.send(msg)

                email_message = (
                    "Registration successful! A confirmation email "
                    "has been sent to your Gmail."
                )

            else:
                email_message = (
                    "Registration successful! Email settings are not configured."
                )

        except Exception as e:
            print("Email sending failed:", e)

            email_message = (
                "Registration successful, but the confirmation email "
                "could not be sent."
            )

        return render_template(
            "success.html",
            name=name,
            email_message=email_message
        )

    return render_template("register.html")


# STUDENT LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form["email"].strip().lower()
        password = request.form["password"]

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)

            cursor.execute(
                "SELECT * FROM students WHERE email = %s",
                (email,)
            )

            student = cursor.fetchone()

            if not student:
                return render_template(
                    "login.html",
                    error="Invalid email or password."
                )

            stored_password = student["password"]

            if stored_password.startswith(("scrypt:", "pbkdf2:")):
                password_correct = check_password_hash(
                    stored_password, password
                )
            else:
                password_correct = (stored_password == password)

            if password_correct:

                if not stored_password.startswith(("scrypt:", "pbkdf2:")):
                    new_hash = generate_password_hash(password)

                    cursor.execute(
                        """
                        UPDATE students
                        SET password = %s
                        WHERE student_id = %s
                        """,
                        (new_hash, student["student_id"])
                    )

                    db.commit()

                session["student_id"] = student["student_id"]
                session["student_name"] = student["name"]

                return redirect(url_for("dashboard"))

            return render_template(
                "login.html",
                error="Invalid email or password."
            )

        except mysql.connector.Error as e:
            return f"Database error: {e}"

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    return render_template("login.html")

# ADMIN LOGIN
@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        email = request.form["email"].strip().lower()
        password = request.form["password"]

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)

            cursor.execute(
                """
                SELECT * FROM students
                WHERE email = %s AND role = 'admin'
                """,
                (email,)
            )

            admin = cursor.fetchone()

            if not admin:
                return render_template(
                    "admin_login.html",
                    error="Invalid admin email or password."
                )

            stored_password = admin["password"]

            if stored_password.startswith(("scrypt:", "pbkdf2:")):
                password_correct = check_password_hash(
                    stored_password, password
                )
            else:
                password_correct = (stored_password == password)

            if password_correct:

                if not stored_password.startswith(("scrypt:", "pbkdf2:")):
                    new_hash = generate_password_hash(password)

                    cursor.execute(
                        """
                        UPDATE students
                        SET password = %s
                        WHERE student_id = %s
                        """,
                        (new_hash, admin["student_id"])
                    )
                    db.commit()

                session.clear()
                session["admin_id"] = admin["student_id"]
                session["admin_name"] = admin["name"]

                return redirect(url_for("admin_dashboard"))

            return render_template(
                "admin_login.html",
                error="Invalid admin email or password."
            )

        except mysql.connector.Error as e:
            return f"Database error: {e}"

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    return render_template("admin_login.html")


# ADMIN DASHBOARD
@app.route("/admin-dashboard")
def admin_dashboard():

    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    return render_template(
        "admin_dashboard.html",
        admin_name=session["admin_name"]
    )

# ADMIN DOCUMENT VERIFICATION PAGE
@app.route("/admin/documents", methods=["GET", "POST"])
def admin_documents():

    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        # Update document status
        if request.method == "POST":

            document_id = request.form.get("document_id")
            status = request.form.get("status")

            if status not in ["Verified", "Rejected"]:
                abort(400)

            cursor.execute(
                """
                UPDATE uploaded_documents
                SET status = %s
                WHERE document_id = %s
                """,
                (status, document_id)
            )

            db.commit()

            return redirect(url_for("admin_documents"))

        # Get all uploaded documents with student details
        cursor.execute(
            """
            SELECT
                d.document_id,
                d.student_id,
                s.name AS student_name,
                s.email,
                d.scholarship_name,
                d.document_name,
                d.file_name,
                d.status,
                d.uploaded_at
            FROM uploaded_documents d
            JOIN students s
            ON d.student_id = s.student_id
            ORDER BY d.uploaded_at DESC
            """
        )

        documents = cursor.fetchall()

        return render_template(
            "admin_documents.html",
            documents=documents,
            admin_name=session["admin_name"]
        )

    except Exception as e:
        if db:
            db.rollback()
        return "Error loading documents: " + str(e)

    finally:
        if cursor:
            cursor.close()

        if db and db.is_connected():
            db.close()

# ADMIN UPDATE DOCUMENT STATUS
@app.route("/admin/update-document/<int:document_id>", methods=["POST"])
def update_document_status(document_id):

    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    new_status = request.form.get("status", "")

    if new_status not in ["Verified", "Rejected"]:
        abort(400)

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor()

        cursor.execute(
            """
            UPDATE uploaded_documents
            SET status = %s
            WHERE document_id = %s
            """,
            (new_status, document_id)
        )

        db.commit()

        return redirect(url_for("admin_documents"))

    except Exception as e:
        if db:
            db.rollback()
        return "Error updating document: " + str(e)

    finally:
        if cursor:
            cursor.close()

        if db and db.is_connected():
            db.close()



# ADMIN VIEW / DOWNLOAD DOCUMENT
@app.route("/admin/document/<int:document_id>")
def admin_view_document(document_id):

    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT file_name
            FROM uploaded_documents
            WHERE document_id = %s
            """,
            (document_id,)
        )

        document = cursor.fetchone()

        if not document:
            abort(404)

        upload_folder = os.path.join(
            app.root_path, "private_uploads"
        )

        return send_from_directory(
            upload_folder,
            document["file_name"],
            as_attachment=True
        )

    finally:
        if cursor:
            cursor.close()

        if db and db.is_connected():
            db.close()



# STUDENT DASHBOARD
@app.route("/dashboard")
def dashboard():

    if "student_id" not in session:
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        name=session["student_name"]
    )


# SMART SCHOLARSHIP ELIGIBILITY CHECKER
@app.route("/eligibility", methods=["GET", "POST"])
def eligibility():

    if "student_id" not in session:
        return redirect(url_for("login"))

    matches = []
    review = []
    result_checked = False

    if request.method == "POST":
        result_checked = True

        try:
            course = request.form.get("course", "").strip()
            marks = float(request.form.get("marks", 0))
            income = int(request.form.get("income", 0))
        except (ValueError, TypeError):
            return render_template(
                "eligibility.html",
                matches=[],
                review=[],
                result_checked=False,
                error="Please enter valid marks and family income."
            )

        category = request.form.get("category", "")
        gender = request.form.get("gender", "")
        year = request.form.get("year", "")
        resident = request.form.get("resident", "")
        college = request.form.get("college", "")
        community = request.form.get("community", "")
        disability = request.form.get("disability", "")
        defence = request.form.get("defence", "")
        science = request.form.get("science", "")
        hostel = request.form.get("hostel", "")

        def add_match(name, benefit, reason):
            matches.append({
                "name": name,
                "benefit": benefit,
                "reason": reason
            })

        def add_review(name, reason):
            review.append({
                "name": name,
                "reason": reason
            })

        # 1. Sanchi Honnamma Scholarship
        required_marks = 45 if category in ["SC", "ST"] else 50

        if (
            gender == "Female"
            and resident == "Yes"
            and course in ["Degree", "BA", "BCom", "BSc"]
            and year == "First"
            and college in ["Government", "Aided"]
            and marks >= required_marks
        ):
            add_match(
                "Sanchi Honnamma Scholarship",
                "₹2,000 per year",
                "Your entered details meet the basic conditions."
            )

        # 2. Sir C.V. Raman Scholarship
        required_science_marks = 60 if category in ["SC", "ST"] else 65

        if (
            course == "BSc"
            and year == "First"
            and college in ["Government", "Aided"]
            and science == "Yes"
            and marks >= required_science_marks
        ):
            add_match(
                "Sir C.V. Raman Scholarship",
                "₹5,000 per year",
                "Your entered details meet the basic conditions."
            )

        # 3. Full Fee Reimbursement for Girls
        if (
            gender == "Female"
            and resident == "Yes"
            and college == "Government"
            and course in [
                "Engineering", "Degree", "BA", "BCom",
                "BSc", "Diploma", "PG"
            ]
        ):
            add_match(
                "Full Fee Reimbursement for Girls",
                "Eligible college fee reimbursement",
                "Your entered details meet the basic conditions."
            )

        # 4. Children of Defence Personnel
        if defence == "Yes" and course in [
            "Engineering", "Degree", "BA", "BCom", "BSc", "Diploma"
        ]:
            add_match(
                "Children of Defence Personnel Scholarship",
                "Eligible degree course fee reimbursement",
                "You indicated that your parent is serving in the defence forces."
            )

        # 5. Minority Scholarships
        if community == "Minority" and resident == "Yes":
            add_review(
                "Minority Scholarships and Fellowships",
                "Your community and residence may match. Check the exact scheme conditions."
            )

        # 6. Sandeepani Shishya Vethana
        if (
            community == "Brahmin"
            and resident == "Yes"
            and income < 800000
        ):
            add_review(
                "Sandeepani Shishya Vethana Scholarship",
                "Check EWS certificate, marks and admission conditions."
            )

        # 7. HDFC Bank Parivartan ECSS
        if marks >= 55 and income <= 250000:
            add_review(
                "HDFC Bank Parivartan ECSS Scholarship",
                "Your marks and income may fit. Verify course and current programme rules."
            )

        # 8. Reliance Foundation UG Scholarship
        if (
            course in ["Engineering", "Degree", "BA", "BCom", "BSc"]
            and year == "First"
            and marks >= 60
            and income < 1500000
        ):
            add_review(
                "Reliance Foundation Undergraduate Scholarship",
                "Check the current application cycle and other requirements."
            )

        # 9. Bharti Airtel Scholarship
        if (
            course == "Engineering"
            and year == "First"
            and income <= 800000
        ):
            add_review(
                "Bharti Airtel Scholarship",
                "Only selected institutions and eligible technology courses may qualify."
            )

        # 10. Kotak Kanya Scholarship
        if (
            gender == "Female"
            and year == "First"
            and course in ["Engineering", "Medical"]
            and marks >= 75
            and income <= 600000
        ):
            add_review(
                "Kotak Kanya Scholarship",
                "Verify the eligible professional course and institution."
            )

        # 11. Foundation for Excellence
        if course == "Engineering" and income <= 400000:
            add_review(
                "Foundation for Excellence",
                "Entrance rank, admission and other programme conditions must be checked."
            )

        # 12. SC/ST Post-Matric Scholarship
        if category in ["SC", "ST"] and course != "Other":
            add_review(
                "SC/ST Post-Matric Scholarship",
                "Check the applicable income limit, state rules and course requirements."
            )

        # 13. Karnataka Vidyasiri
        if resident == "Yes" and hostel == "No" and course != "Other":
            add_review(
                "Karnataka Vidyasiri Scholarship",
                "Category, income and other conditions must be verified."
            )

        # 14. AICTE Pragati
        if gender == "Female" and course == "Engineering" and year == "First":
            add_review(
                "AICTE Pragati Scholarship",
                "Verify AICTE-approved institution and current scheme conditions."
            )

        # 15. AICTE Saksham
        if disability == "Yes" and course == "Engineering":
            add_review(
                "AICTE Saksham Scholarship",
                "Check disability certificate, approved institution and course conditions."
            )

        # Additional schemes requiring verification
        add_review(
            "Karnataka SSP Post-Matric Scholarship",
            "Check your category-specific income limit, course, institution and current SSP notification."
        )

        add_review(
            "National Scholarship Portal Schemes",
            "NSP contains several schemes with different eligibility conditions. Select the exact scheme to verify."
        )

        add_review(
            "SBI Platinum Jubilee Asha Scholarship",
            "Check the current academic category, marks, income and institution requirements."
        )

        add_review(
            "PM-USP Central Sector Scholarship",
            "Class 12 board merit position and other conditions are needed to confirm eligibility."
        )

        add_review(
            "Tata Capital Pankh Scholarship",
            "Course-specific academic and family income conditions need to be checked."
        )

    return render_template(
        "eligibility.html",
        matches=matches,
        review=review,
        result_checked=result_checked
    )


# SCHOLARSHIP DOCUMENT UPLOAD
@app.route("/documents", methods=["GET", "POST"])
def documents():

    if "student_id" not in session:
        return redirect(url_for("login"))

    upload_folder = os.path.join(app.root_path, "private_uploads")
    os.makedirs(upload_folder, exist_ok=True)

    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

    common_documents = [
        "Aadhaar Card",
        "Previous Year Marks Card",
        "Admission Proof",
        "Bank Passbook Copy",
        "Passport Size Photo"
    ]

    scholarship_documents = {
        "Karnataka SSP Post-Matric Scholarship": [
            "Income Certificate", "Caste Certificate"
        ],
        "National Scholarship Portal (NSP) Schemes": [
            "Income Certificate", "Category Certificate"
        ],
        "SBI Platinum Jubilee Asha Scholarship": [
            "Family Income Proof", "Academic Marks Card"
        ],
        "PM-USP Central Sector Scholarship": [
            "Class 12 Marks Card", "Income Certificate"
        ],
        "AICTE Pragati Scholarship": [
            "Family Income Certificate", "AICTE Admission Proof"
        ],
        "AICTE Saksham Scholarship": [
            "Disability Certificate", "Income Certificate"
        ],
        "SC/ST Post-Matric Scholarship": [
            "Caste Certificate", "Income Certificate"
        ],
        "Karnataka Vidyasiri Scholarship": [
            "Income Certificate", "Hostel or Residence Details"
        ],
        "Sanchi Honnamma Scholarship": [
            "Karnataka Residence Proof", "Admission Proof"
        ],
        "Sir C.V. Raman Scholarship": [
            "B.Sc. Admission Proof", "Science Subject Marks Card"
        ],
        "Full Fee Reimbursement for Girls": [
            "Karnataka Residence Proof", "College Fee Receipt"
        ],
        "Children of Defence Personnel Scholarship": [
            "Defence Service Certificate", "Parent's Service Details"
        ],
        "Minority Scholarships and Fellowships": [
            "Minority Certificate", "Income Certificate"
        ],
        "Sandeepani Shishya Vethana Scholarship": [
            "Brahmin Community Certificate", "EWS Certificate",
            "Income Certificate"
        ],
        "HDFC Bank Parivartan ECSS Scholarship": [
            "Family Income Proof", "Academic Marks Card"
        ],
        "Reliance Foundation Undergraduate Scholarship": [
            "Class 12 Marks Card", "Income Proof"
        ],
        "Bharti Airtel Scholarship": [
            "Family Income Proof", "College Admission Proof"
        ],
        "Kotak Kanya Scholarship": [
            "Class 12 Marks Card", "Family Income Proof"
        ],
        "Foundation for Excellence Scholarship": [
            "Entrance Exam Rank Card", "Family Income Proof"
        ],
        "Tata Capital Pankh Scholarship": [
            "Academic Marks Card", "Family Income Proof"
        ]
    }

    scholarships = list(scholarship_documents.keys())

    selected_scholarship = request.values.get("scholarship", "")
    required_documents = []
    uploaded_documents = []
    message = ""
    error = ""

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        if request.method == "POST":

            selected_scholarship = request.form.get("scholarship", "")
            document_name = request.form.get("document_name", "")
            uploaded_file = request.files.get("document_file")

            if selected_scholarship not in scholarship_documents:
                error = "Please select a valid scholarship."

            elif document_name not in (
                common_documents + scholarship_documents[selected_scholarship]
            ):
                error = "Please select a valid document."

            elif not uploaded_file or not uploaded_file.filename:
                error = "Please choose a file."

            else:
                original_name = secure_filename(uploaded_file.filename)

                if "." not in original_name:
                    error = "Invalid file name."
                else:
                    extension = original_name.rsplit(".", 1)[-1].lower()

                    if extension not in ["pdf", "jpg", "jpeg", "png"]:
                        error = "Only PDF, JPG and PNG files are allowed."

                    else:
                        unique_filename = str(uuid.uuid4()) + "." + extension
                        file_path = os.path.join(upload_folder, unique_filename)

                        uploaded_file.save(file_path)

                        try:
                            cursor.execute(
                                """
                                INSERT INTO uploaded_documents
                                (student_id, scholarship_name,
                                 document_name, file_name)
                                VALUES (%s, %s, %s, %s)
                                """,
                                (
                                    session["student_id"],
                                    selected_scholarship,
                                    document_name,
                                    unique_filename
                                )
                            )

                            db.commit()
                            message = "Document uploaded successfully!"

                        except Exception:
                            db.rollback()

                            if os.path.exists(file_path):
                                os.remove(file_path)

                            raise

        if selected_scholarship in scholarship_documents:

            required_documents = (
                common_documents
                + scholarship_documents[selected_scholarship]
            )

            cursor.execute(
                """
                SELECT document_id, document_name,
                       status, uploaded_at
                FROM uploaded_documents
                WHERE student_id = %s
                AND scholarship_name = %s
                ORDER BY uploaded_at DESC
                """,
                (session["student_id"], selected_scholarship)
            )

            uploaded_documents = cursor.fetchall()

    except Exception as e:
        error = "Something went wrong: " + str(e)

    finally:
        if cursor:
            cursor.close()

        if db and db.is_connected():
            db.close()

    return render_template(
        "documents.html",
        scholarships=scholarships,
        selected_scholarship=selected_scholarship,
        required_documents=required_documents,
        uploaded_documents=uploaded_documents,
        message=message,
        error=error
    )


# VIEW / DOWNLOAD DOCUMENT
@app.route("/my-document/<int:document_id>")
def view_my_document(document_id):

    if "student_id" not in session:
        return redirect(url_for("login"))

    upload_folder = os.path.join(app.root_path, "private_uploads")

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT file_name
            FROM uploaded_documents
            WHERE document_id = %s AND student_id = %s
            """,
            (document_id, session["student_id"])
        )

        document = cursor.fetchone()

        if not document:
            abort(404)

        return send_from_directory(
            upload_folder,
            document["file_name"],
            as_attachment=True
        )

    finally:
        if cursor:
            cursor.close()

        if db and db.is_connected():
            db.close()


# APPLICATION TRACKING
@app.route("/tracking", methods=["GET", "POST"])
def tracking():

    if "student_id" not in session:
        return redirect(url_for("login"))

    db = get_db_connection()
    cursor = db.cursor()

    message = ""

    if request.method == "POST":
        scholarship_name = request.form.get(
            "scholarship_name", ""
        ).strip()

        reference_number = request.form.get(
            "reference_number", ""
        ).strip()

        if scholarship_name:
            cursor.execute(
                """
                INSERT INTO applications
                (student_id, scholarship_name, reference_number)
                VALUES (%s, %s, %s)
                """,
                (
                    session["student_id"],
                    scholarship_name,
                    reference_number or None
                )
            )

            db.commit()
            message = "Application saved successfully!"

    cursor.execute(
        """
        SELECT scholarship_name, reference_number,
               applied_date, status
        FROM applications
        WHERE student_id = %s
        ORDER BY applied_date DESC
        """,
        (session["student_id"],)
    )

    applications = cursor.fetchall()

    cursor.close()
    db.close()

    return render_template(
        "tracking.html",
        applications=applications,
        message=message
    )


# STUDENT PROFILE
@app.route("/profile")
def profile():

    if "student_id" not in session:
        return redirect(url_for("login"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT student_id, name, email, phone, created_at
            FROM students
            WHERE student_id = %s
            """,
            (session["student_id"],)
        )

        student = cursor.fetchone()

        if not student:
            session.clear()
            return redirect(url_for("login"))

        return render_template(
            "profile.html",
            student=student
        )

    except mysql.connector.Error as e:
        return f"Database error: {e}"

    finally:
        if cursor:
            cursor.close()

        if db and db.is_connected():
            db.close()


# SCHOLARSHIPS PAGE
@app.route("/scholarships")
def scholarships():

    if "student_id" not in session:
        return redirect(url_for("login"))

    return render_template("scholarships.html")


# SCHOLARSHIP GUIDANCE DATA

# SCHOLARSHIP GUIDANCE DATA
SCHOLARSHIP_GUIDES = {

    "ssp": {
        "name": "Karnataka SSP Post-Matric Scholarship",
        "about": "Provides financial assistance to eligible students pursuing post-matric education in Karnataka.",
        "eligibility": [
            "Meet the applicable Karnataka residence requirements.",
            "Belong to a category covered by the selected scheme.",
            "Meet the applicable family income limit.",
            "Study an eligible course.",
            "Follow the current scheme notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "Caste or Category Certificate, if applicable",
            "Bank Account Details",
            "College Admission Details"
        ],
        "steps": [
            "Visit the official Karnataka SSP portal.",
            "Log in using the required credentials.",
            "Select the applicable scholarship scheme.",
            "Enter your personal and academic details.",
            "Provide the required bank information.",
            "Upload the documents requested by the portal.",
            "Review and submit the application.",
            "Save the acknowledgement number."
        ],
        "link": "https://ssp.postmatric.karnataka.gov.in/"
    },

    "nsp": {
        "name": "National Scholarship Portal (NSP) Schemes",
        "about": "NSP is a government portal that provides access to multiple scholarship schemes. Students must select the scheme applicable to them.",
        "eligibility": [
            "Eligibility depends on the selected scholarship.",
            "Academic performance requirements may apply.",
            "Family income limits may apply.",
            "Category, course and institution requirements may apply.",
            "Check the latest notification of the selected scheme."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate, if required",
            "Category Certificate, if required",
            "Bank Account Details",
            "Admission Proof"
        ],
        "steps": [
            "Visit the official NSP website.",
            "Register or log in as a student.",
            "Check the available scholarship schemes.",
            "Read the eligibility conditions of your selected scheme.",
            "Fill in the application details.",
            "Upload the requested documents.",
            "Review and submit the application.",
            "Save your application reference number."
        ],
        "link": "https://scholarships.gov.in/"
    },

    "sbi-asha": {
        "name": "SBI Asha Scholarship",
        "about": "A scholarship programme that supports eligible students in continuing their education.",
        "eligibility": [
            "Meet the academic performance requirements.",
            "Meet the applicable family income criteria.",
            "Be enrolled in an eligible course and institution.",
            "Check the current SBI Asha scholarship notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Proof",
            "Admission Proof",
            "Bank Passbook",
            "Recent Photograph"
        ],
        "steps": [
            "Visit the official SBI Asha scholarship website.",
            "Read the current scholarship notification.",
            "Check your eligibility.",
            "Register on the application portal.",
            "Fill in the required details.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the application reference."
        ],
        "link": "https://www.sbiashascholarship.co.in/"
    },

    "pm-usp": {
        "name": "PM-USP Scholarship",
        "about": "The PM-USP scheme provides scholarship assistance to eligible students pursuing higher education.",
        "eligibility": [
            "Meet the academic requirements specified in the notification.",
            "Meet the applicable family income limit.",
            "Be admitted to an eligible higher education course.",
            "Follow the current PM-USP scheme rules."
        ],
        "documents": [
            "Aadhaar Card",
            "Class 12 Marks Card",
            "Income Certificate",
            "Admission Proof",
            "Bank Account Details",
            "Other documents mentioned in the notification"
        ],
        "steps": [
            "Visit the National Scholarship Portal.",
            "Find the PM-USP scholarship scheme.",
            "Read the eligibility conditions.",
            "Register or log in.",
            "Complete the application form.",
            "Upload the required documents.",
            "Submit the application.",
            "Track the application status."
        ],
        "link": "https://scholarships.gov.in/"
    },

    "aicte-pragati": {
        "name": "AICTE Pragati Scholarship",
        "about": "A scholarship scheme intended to support eligible girl students pursuing technical education.",
        "eligibility": [
            "The applicant must satisfy the scheme's gender requirements.",
            "Be admitted to an eligible technical course.",
            "Meet the applicable family income criteria.",
            "Follow the current AICTE scholarship notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "Admission Letter",
            "Bank Passbook",
            "Other documents required by AICTE"
        ],
        "steps": [
            "Visit the official scholarship portal.",
            "Find the AICTE Pragati scheme.",
            "Read the latest eligibility conditions.",
            "Register as a student.",
            "Fill in the application details.",
            "Upload the required documents.",
            "Submit the application.",
            "Save the application number."
        ],
        "link": "https://scholarships.gov.in/"
    },

    "aicte-saksham": {
        "name": "AICTE Saksham Scholarship",
        "about": "A scholarship scheme intended to support eligible students with disabilities pursuing technical education.",
        "eligibility": [
            "Meet the disability-related requirements in the scheme notification.",
            "Be admitted to an eligible technical course.",
            "Meet the applicable family income criteria.",
            "Follow the latest AICTE guidelines."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Disability Certificate",
            "Income Certificate",
            "Admission Proof",
            "Bank Passbook"
        ],
        "steps": [
            "Visit the official scholarship portal.",
            "Find the AICTE Saksham scheme.",
            "Read the eligibility conditions.",
            "Register or log in.",
            "Fill in the student details.",
            "Upload the required documents.",
            "Submit the application.",
            "Save the acknowledgement number."
        ],
        "link": "https://scholarships.gov.in/"
    },

    "sc-st-post-matric": {
        "name": "SC/ST Post-Matric Scholarship",
        "about": "Provides financial assistance to eligible students belonging to Scheduled Caste and Scheduled Tribe communities.",
        "eligibility": [
            "Belong to the SC or ST category as required by the scheme.",
            "Meet the applicable family income limit.",
            "Be enrolled in an eligible post-matric course.",
            "Meet the current state or central scheme conditions."
        ],
        "documents": [
            "Aadhaar Card",
            "Caste Certificate",
            "Income Certificate",
            "Previous Year Marks Card",
            "Admission Proof",
            "Bank Account Details"
        ],
        "steps": [
            "Visit the applicable official scholarship portal.",
            "Select the SC/ST Post-Matric scheme.",
            "Read the eligibility requirements.",
            "Register or log in.",
            "Enter personal and academic details.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the application reference."
        ],
        "link": "https://ssp.postmatric.karnataka.gov.in/"
    },

    "vidyasiri": {
        "name": "Vidyasiri Scholarship",
        "about": "A Karnataka government assistance scheme for eligible students pursuing higher education.",
        "eligibility": [
            "Meet the Karnataka residence requirements.",
            "Meet the applicable category and income conditions.",
            "Study an eligible course.",
            "Meet the current scheme requirements."
        ],
        "documents": [
            "Aadhaar Card",
            "Caste Certificate, if applicable",
            "Income Certificate",
            "Previous Year Marks Card",
            "College Admission Proof",
            "Bank Passbook"
        ],
        "steps": [
            "Visit the Karnataka SSP portal.",
            "Check the current Vidyasiri scheme notification.",
            "Confirm your eligibility.",
            "Log in using the required credentials.",
            "Fill in the application details.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the acknowledgement number."
        ],
        "link": "https://ssp.postmatric.karnataka.gov.in/"
    },

    "sanchi-honnamma": {
        "name": "Sanchi Honnamma Scholarship",
        "about": "A Karnataka scholarship scheme associated with supporting eligible girl students in higher education.",
        "eligibility": [
            "Check the applicable student and course requirements.",
            "Meet the Karnataka residence conditions.",
            "Meet the applicable income and category requirements.",
            "Follow the latest official notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "Caste Certificate, if applicable",
            "College Admission Proof",
            "Bank Account Details"
        ],
        "steps": [
            "Visit the official Karnataka scholarship portal.",
            "Find the Sanchi Honnamma scheme.",
            "Read the latest eligibility conditions.",
            "Log in or register as required.",
            "Enter the requested details.",
            "Upload the necessary documents.",
            "Submit the application.",
            "Save the acknowledgement number."
        ],
        "link": "https://ssp.postmatric.karnataka.gov.in/"
    },

    "cv-raman": {
        "name": "Sir C.V. Raman Scholarship",
        "about": "A scholarship opportunity associated with supporting eligible students pursuing science education.",
        "eligibility": [
            "Check the eligible course requirements.",
            "Meet the academic performance conditions.",
            "Meet the applicable income and category requirements.",
            "Verify the current scheme notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "Caste Certificate, if applicable",
            "College Admission Proof",
            "Bank Passbook"
        ],
        "steps": [
            "Visit the applicable official scholarship portal.",
            "Find the Sir C.V. Raman scholarship details.",
            "Read the current eligibility conditions.",
            "Prepare the required documents.",
            "Complete the application form.",
            "Upload the requested documents.",
            "Submit the application.",
            "Keep the acknowledgement details."
        ],
        "link": "https://ssp.postmatric.karnataka.gov.in/"
    },

    "girls-fee-reimbursement": {
        "name": "Girls Fee Reimbursement",
        "about": "A fee assistance opportunity for eligible girl students studying in approved institutions.",
        "eligibility": [
            "Meet the applicable student requirements.",
            "Be enrolled in an eligible institution and course.",
            "Meet the income and other scheme conditions.",
            "Check the current government notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "College Fee Receipt",
            "Admission Proof",
            "Bank Account Details"
        ],
        "steps": [
            "Visit the applicable official scholarship portal.",
            "Check the fee reimbursement scheme details.",
            "Confirm your eligibility.",
            "Prepare the required documents.",
            "Complete the application form.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the application reference."
        ],
        "link": "https://ssp.postmatric.karnataka.gov.in/"
    },

    "defence-personnel": {
        "name": "Children of Defence Personnel Scholarship",
        "about": "Scholarship assistance for eligible children of defence personnel under applicable schemes.",
        "eligibility": [
            "Meet the defence personnel relationship requirements.",
            "Be enrolled in an eligible course.",
            "Meet the academic requirements, if applicable.",
            "Follow the latest scheme notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Service Certificate",
            "Admission Proof",
            "Bank Account Details",
            "Other documents specified by the scheme"
        ],
        "steps": [
            "Identify the applicable defence scholarship scheme.",
            "Visit its official application portal.",
            "Read the eligibility conditions.",
            "Register or log in.",
            "Fill in the required details.",
            "Upload the supporting documents.",
            "Submit the application.",
            "Save the acknowledgement number."
        ],
        "link": "https://ksb.gov.in/"
    },

    "minority-scholarships": {
        "name": "Minority Scholarships",
        "about": "Scholarship schemes that provide educational assistance to eligible students from notified minority communities.",
        "eligibility": [
            "Belong to a community covered by the selected scheme.",
            "Meet the applicable academic requirements.",
            "Meet the family income conditions.",
            "Study an eligible course and institution."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "Minority Community Certificate, if required",
            "Admission Proof",
            "Bank Passbook"
        ],
        "steps": [
            "Visit the official scholarship portal.",
            "Find the applicable minority scholarship.",
            "Read the latest scheme guidelines.",
            "Register or log in.",
            "Fill in the application form.",
            "Upload the requested documents.",
            "Submit the application.",
            "Track the application status."
        ],
        "link": "https://scholarships.gov.in/"
    },

    "sandeepani": {
        "name": "Sandeepani Scholarship",
        "about": "An educational assistance opportunity for students covered by the applicable Karnataka scheme.",
        "eligibility": [
            "Check the current scheme eligibility conditions.",
            "Meet the applicable residence and category requirements.",
            "Study an eligible course.",
            "Meet the income and academic conditions, if applicable."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "Caste Certificate, if applicable",
            "Admission Proof",
            "Bank Account Details"
        ],
        "steps": [
            "Visit the applicable Karnataka scholarship portal.",
            "Check the Sandeepani scheme notification.",
            "Confirm the eligibility requirements.",
            "Prepare the necessary documents.",
            "Complete the application form.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the application reference."
        ],
        "link": "https://ssp.postmatric.karnataka.gov.in/"
    },

    "hdfc-ecss": {
        "name": "HDFC Bank ECSS Scholarship",
        "about": "The HDFC Bank Educational Crisis Scholarship Support programme provides assistance to eligible students facing educational difficulties.",
        "eligibility": [
            "Be enrolled in an eligible school or college course.",
            "Meet the academic requirements in the current notification.",
            "Meet the applicable family income conditions.",
            "Satisfy the programme's other requirements."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Proof",
            "Admission Proof",
            "Bank Passbook",
            "Documents supporting the stated circumstances, if required"
        ],
        "steps": [
            "Visit the official HDFC Bank website or its listed application partner.",
            "Find the ECSS scholarship notification.",
            "Read the eligibility and application details.",
            "Register on the application portal.",
            "Fill in the required information.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the application reference."
        ],
        "link": "https://www.hdfcbank.com/"
    },

    "reliance-ug": {
        "name": "Reliance Undergraduate Scholarship",
        "about": "A scholarship programme by Reliance Foundation that supports eligible undergraduate students.",
        "eligibility": [
            "Meet the current undergraduate scholarship requirements.",
            "Meet the academic and income conditions.",
            "Be enrolled in an eligible institution.",
            "Follow the latest Reliance Foundation notification."
        ],
        "documents": [
            "Aadhaar Card or accepted identity proof",
            "Class 12 Marks Card",
            "Income Proof",
            "College Admission Proof",
            "Bank Account Details",
            "Other documents mentioned in the application"
        ],
        "steps": [
            "Visit the official Reliance Foundation website.",
            "Find the undergraduate scholarship programme.",
            "Read the latest eligibility rules.",
            "Register on the application portal.",
            "Complete the application form.",
            "Upload the required documents.",
            "Submit the application.",
            "Save the confirmation details."
        ],
        "link": "https://www.reliancefoundation.org/"
    },

    "bharti-airtel": {
        "name": "Bharti Airtel Scholarship",
        "about": "A scholarship programme supporting eligible students pursuing selected higher education programmes.",
        "eligibility": [
            "Meet the eligible course and institution requirements.",
            "Meet the academic conditions in the current notification.",
            "Meet the applicable family income criteria.",
            "Follow the latest programme guidelines."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Proof",
            "Admission Proof",
            "Bank Account Details",
            "Other documents specified in the notification"
        ],
        "steps": [
            "Visit the official Bharti Airtel Foundation website.",
            "Find the scholarship programme.",
            "Read the eligibility conditions.",
            "Register as an applicant.",
            "Fill in the application details.",
            "Upload the required documents.",
            "Submit the application.",
            "Save the application confirmation."
        ],
        "link": "https://bhartiairtelfoundation.org/"
    },

    "kotak-kanya": {
        "name": "Kotak Kanya Scholarship",
        "about": "A scholarship programme intended to support eligible girl students pursuing higher education.",
        "eligibility": [
            "Meet the programme's student and course requirements.",
            "Meet the academic performance conditions.",
            "Meet the applicable family income limit.",
            "Check the latest Kotak Kanya notification."
        ],
        "documents": [
            "Aadhaar Card",
            "Class 12 Marks Card",
            "Income Proof",
            "College Admission Proof",
            "Bank Passbook",
            "Recent Photograph"
        ],
        "steps": [
            "Visit the official Kotak Education Foundation website.",
            "Find the Kotak Kanya Scholarship.",
            "Read the latest eligibility rules.",
            "Register on the application portal.",
            "Complete the application form.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the acknowledgement details."
        ],
        "link": "https://www.kotakeducation.org/"
    },

    "foundation-for-excellence": {
        "name": "Foundation for Excellence Scholarship",
        "about": "Provides educational support to eligible students pursuing selected professional courses.",
        "eligibility": [
            "Be admitted to a course covered by the programme.",
            "Meet the academic requirements.",
            "Meet the applicable family income conditions.",
            "Follow the current Foundation for Excellence guidelines."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Certificate",
            "College Admission Proof",
            "Bank Account Details",
            "Other documents requested by the foundation"
        ],
        "steps": [
            "Visit the official Foundation for Excellence website.",
            "Read the scholarship eligibility requirements.",
            "Check whether your course is covered.",
            "Register or follow the application instructions.",
            "Fill in the required details.",
            "Upload the supporting documents.",
            "Submit the application.",
            "Save the application reference."
        ],
        "link": "https://ffe.org/"
    },

    "tata-pankh": {
        "name": "Tata Capital Pankh Scholarship",
        "about": "A scholarship programme that supports eligible students in continuing their education.",
        "eligibility": [
            "Meet the academic requirements in the current notification.",
            "Meet the applicable family income conditions.",
            "Be enrolled in an eligible course.",
            "Follow the latest Tata Capital Pankh guidelines."
        ],
        "documents": [
            "Aadhaar Card",
            "Previous Year Marks Card",
            "Income Proof",
            "Admission Proof",
            "Bank Passbook",
            "Other documents specified in the notification"
        ],
        "steps": [
            "Visit the official Tata Capital website.",
            "Find the Pankh scholarship programme.",
            "Read the current eligibility conditions.",
            "Register on the application portal.",
            "Fill in the application details.",
            "Upload the requested documents.",
            "Submit the application.",
            "Save the application reference."
        ],
        "link": "https://www.tatacapital.com/"
    }

}



# SCHOLARSHIP APPLICATION GUIDE
# The guide page is generated here so SSP and NSP details appear
# without needing to edit scholarship_guide.html.

GUIDE_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ guide.name }} - Application Guide</title>
    <style>
        * { box-sizing: border-box; font-family: Arial, sans-serif; }
        body { margin: 0; background: #f3f6fc; color: #243047; }
        header {
            background: linear-gradient(120deg, #173b82, #4169d8);
            color: white; padding: 35px 7%;
        }
        header h1 { margin: 0 0 10px; font-size: 30px; }
        header p { margin: 0; color: #e5eaff; }
        .container { max-width: 950px; width: 90%; margin: 30px auto; }
        .card {
            background: white; padding: 25px; margin-bottom: 20px;
            border-radius: 12px; box-shadow: 0 4px 15px #0000000d;
        }
        h2 { color: #193d83; margin-top: 0; }
        li { margin: 12px 0; line-height: 1.6; }
        .card p { line-height: 1.7; color: #56647a; }
        .apply-btn {
            display: inline-block; background: #315bc0; color: white;
            padding: 13px 22px; border-radius: 8px;
            text-decoration: none; font-weight: bold; margin-top: 10px;
        }
        .apply-btn:hover { background: #193d83; }
        .back-btn {
            display: inline-block; margin-bottom: 20px;
            color: #315bc0; text-decoration: none; font-weight: bold;
        }
        .note {
            background: #fff8e8; padding: 18px;
            border-left: 4px solid #e4a52c; border-radius: 7px;
            line-height: 1.7; margin-bottom: 25px;
        }
        @media(max-width: 600px) {
            header h1 { font-size: 23px; }
            .card { padding: 18px; }
        }
    </style>
</head>
<body>
<header>
    <h1>{{ guide.name }}</h1>
    <p>Complete application guidance for students</p>
</header>
<div class="container">
    <a href="{{ url_for('scholarships') }}" class="back-btn">
        &larr; Back to Scholarships
    </a>

    <div class="card">
        <h2>1. About the Scholarship</h2>
        <p>{{ guide.about }}</p>
    </div>

    <div class="card">
        <h2>2. Eligibility Requirements</h2>
        <ul>
        {% for item in guide.eligibility %}
            <li>{{ item }}</li>
        {% endfor %}
        </ul>
    </div>

    <div class="card">
        <h2>3. Documents to Keep Ready</h2>
        <ul>
        {% for item in guide.documents %}
            <li>{{ item }}</li>
        {% endfor %}
        </ul>
    </div>

    <div class="card">
        <h2>4. How to Apply</h2>
        <ol>
        {% for item in guide.steps %}
            <li>{{ item }}</li>
        {% endfor %}
        </ol>
    </div>

    <div class="card">
        <h2>5. Official Application Website</h2>
        <p>Continue your application through the official portal.</p>
        <a class="apply-btn" href="{{ guide.link }}" target="_blank" rel="noopener">
            Visit Official Website
        </a>
    </div>

    <div class="note">
        <strong>Important:</strong>
        This platform provides general guidance only. Eligibility,
        documents and application dates may change. Check the latest
        official notification. Uploading documents on this platform
        does not submit an application to the official portal.
    </div>
</div>
</body>
</html>
"""


def display_scholarship_guide(slug):
    if "student_id" not in session:
        return redirect(url_for("login"))

    guide = SCHOLARSHIP_GUIDES.get(slug)
    if not guide:
        return "Scholarship guide not found", 404

    return render_template_string(GUIDE_PAGE, guide=guide)


@app.route("/scholarship-guide/<slug>")
def scholarship_guide(slug):
    return display_scholarship_guide(slug)


# Keep the old SSP button endpoint working without a redirect.
@app.route("/scholarship-guide/ssp", endpoint="ssp_guide")
def old_ssp_guide():
    return display_scholarship_guide("ssp")


# LOGOUT
@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("home"))


# RUN APPLICATION
if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1")
# ADMIN DOCUMENT VERIFICATION PAGE
@app.route("/admin/documents")
def admin_documents():

    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                ud.document_id,
                ud.student_id,
                ud.scholarship_name,
                ud.document_name,
                ud.file_name,
                ud.status,
                ud.uploaded_at,
                s.name AS student_name,
                s.email AS student_email
            FROM uploaded_documents ud
            JOIN students s
                ON ud.student_id = s.student_id
            ORDER BY ud.uploaded_at DESC
        """)

        documents = cursor.fetchall()

        return render_template(
            "admin_documents.html",
            documents=documents,
            admin_name=session.get("admin_name")
        )

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()


# ADMIN VIEW / DOWNLOAD DOCUMENT
@app.route("/admin/document/<int:document_id>")
def admin_view_document(document_id):

    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute("""
            SELECT file_name
            FROM uploaded_documents
            WHERE document_id = %s
        """, (document_id,))

        document = cursor.fetchone()

        if not document:
            abort(404)

        upload_folder = os.path.join(
            app.root_path, "private_uploads"
        )

        return send_from_directory(
            upload_folder,
            document["file_name"],
            as_attachment=True
        )

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()


# ADMIN UPDATE DOCUMENT STATUS
@app.route("/admin/update-document/<int:document_id>", methods=["POST"])
def update_document_status(document_id):

    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    new_status = request.form.get("status", "")

    if new_status not in ["Verified", "Rejected"]:
        abort(400)

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor()

        cursor.execute("""
            UPDATE uploaded_documents
            SET status = %s
            WHERE document_id = %s
        """, (new_status, document_id))

        db.commit()

        return redirect(url_for("admin_documents"))

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()