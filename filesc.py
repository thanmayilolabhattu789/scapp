  "name": "SecretPad Offline Notes",
  "short_name": "SecretPad",
  "description": "Private notes that work offline.",
  "start_url": "/",
  "scope": "/",
  "display": "standalone",
  "background_color": "#101827",
  "theme_color": "#101827",
  "icons": [
    {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"}
  ]
}"""

ICON = r"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
<rect width="512" height="512" rx="100" fill="#101827"/>
<rect x="116" y="220" width="280" height="210" rx="28" fill="#0284c7"/>
<path d="M174 220v-55a82 82 0 0 1 164 0v55" fill="none" stroke="#38bdf8" stroke-width="34"/>
<circle cx="256" cy="315" r="25" fill="white"/>
<path d="M256 338v43" stroke="white" stroke-width="18" stroke-linecap="round"/>
</svg>"""

@app.get("/")
def home():
    return Response(HTML, mimetype="text/html")

@app.get("/sw.js")
def service_worker():
    response = Response(SW, mimetype="application/javascript")
    response.headers["Service-Worker-Allowed"] = "/"
    response.headers["Cache-Control"] = "no-cache"
    return response

@app.get("/manifest.json")
def manifest():
    return Response(MANIFEST, mimetype="application/manifest+json")

@app.get("/icon.svg")
def icon():
    return Response(ICON, mimetype="image/svg+xml")

@app.get("/health")
def health():
    return jsonify(status="ok", app="SecretPad offline PWA")

if __name__ == "__main__":
    # Local testing: http://127.0.0.1:5000 is treated as a secure context
    # by browsers, but phone installation is easiest from the deployed HTTPS URL.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
