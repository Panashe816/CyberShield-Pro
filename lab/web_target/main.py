from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(
    title="CyberShield Security Laboratory",
    version="1.0.0"
)


@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <title>CyberShield Security Laboratory</title>
    </head>
    <body>
        <h1>CyberShield Security Laboratory</h1>
        <p>Authorized local testing environment.</p>

        <nav>
            <a href="/about">About</a>
            <a href="/health">Health</a>
            <a href="/secure">Secure page</a>
        </nav>
    </body>
    </html>
    """


@app.get("/about", response_class=HTMLResponse)
def about():
    return """
    <html>
        <head>
            <title>About CyberShield Lab</title>
        </head>
        <body>
            <h1>About the laboratory</h1>
            <p>Local security regression testing.</p>
            <a href="/">Home</a>
        </body>
    </html>
    """


@app.get("/health")
def health():
    return JSONResponse({
        "status": "healthy",
        "service": "CyberShield Security Laboratory",
        "environment": "local_test"
    })


@app.get("/secure", response_class=HTMLResponse)
def secure_page():
    return HTMLResponse(
        content="<html><body><h1>Secure page</h1></body></html>",
        headers={
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'",
            "Cache-Control": "no-store"
        }
    )
