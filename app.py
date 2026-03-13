from flask import Flask, render_template, request, redirect, session
import pickle
import re
from pymongo import MongoClient
from datetime import datetime

import matplotlib
matplotlib.use("Agg")   # prevent runtime GUI error

import matplotlib.pyplot as plt

app = Flask(__name__)
app.secret_key = "secret123"


# Load ML Model
vector = pickle.load(open("vectorizer.pkl", 'rb'))
model = pickle.load(open("phishing.pkl", 'rb'))

# Example model accuracy
model_accuracy = 96


# MongoDB Connection
client = MongoClient("mongodb://localhost:27017/")
db = client["phishing_project"]

users = db["users"]
history = db["history"]


# HOME
@app.route("/")
def home():
    return redirect("/login")


# SIGNUP
@app.route("/signup", methods=["GET","POST"])
def signup():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        users.insert_one({
            "username": username,
            "password": password
        })

        return redirect("/login")

    return render_template("signup.html")


# LOGIN
@app.route("/login", methods=["GET","POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        user = users.find_one({
            "username": username,
            "password": password
        })

        if user:
            session["user"] = username
            return redirect("/detect")
        else:
            return "Invalid Login"

    return render_template("login.html")


# LOGOUT
@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/login")


# PHISHING DETECTION
@app.route("/detect", methods=['GET','POST'])
def detect():

    if "user" not in session:
        return redirect("/login")

    if request.method == "POST":

        url = request.form['url']

        cleaned_url = re.sub(r'^https?://(www\.)?', '', url)

        prediction = model.predict(vector.transform([cleaned_url]))[0]

        if prediction == 'bad':
            result = "Phishing"
            predict = "⚠️ This is a Phishing Website!"
        elif prediction == 'good':
            result = "Safe"
            predict = "✅ This is a Safe Website!"
        else:
            result = "Unknown"
            predict = "Something went wrong!"

        # Save detection history
        history.insert_one({
            "username": session["user"],
            "url": url,
            "result": result,
            "date": datetime.now()
        })

        return render_template("index.html", predict=predict, accuracy=model_accuracy)

    return render_template("index.html", accuracy=model_accuracy)


# HISTORY PAGE
@app.route("/history")
def view_history():

    if "user" not in session:
        return redirect("/login")

    data = history.find({"username": session["user"]})

    return render_template("history.html", data=data)


# USER-SPECIFIC STATISTICS GRAPH
@app.route("/stats")
def stats():

    if "user" not in session:
        return redirect("/login")

    username = session["user"]

    # Count only this user's results
    phishing = history.count_documents({
        "username": username,
        "result": "Phishing"
    })

    safe = history.count_documents({
        "username": username,
        "result": "Safe"
    })

    labels = ["Phishing", "Safe"]
    values = [phishing, safe]

    plt.clf()
    plt.figure(figsize=(6,4))
    plt.bar(labels, values)

    plt.title(f"{username}'s Detection Statistics")
    plt.xlabel("Result")
    plt.ylabel("Count")

    plt.tight_layout()
    plt.savefig("static/chart.png")
    plt.close()

    return render_template("stats.html")


if __name__ == "__main__":
    app.run(debug=True)