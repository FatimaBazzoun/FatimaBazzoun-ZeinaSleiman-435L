
from flask import Flask, jsonify

app = Flask(__name__)

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "message": "Security system is running!",
        "status": "success"
    })

if __name__ == "__main__":
    app.run(debug=True)
