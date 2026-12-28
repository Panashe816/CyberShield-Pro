from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.v1.admin import router as admin_router

from app.core.config import settings
from app.api.v1.auth import router as auth_router
from app.api.v1.assets import router as assets_router
from app.api.v1.scans import router as scans_router
from app.api.v1.vulnerabilities import router as vulnerabilities_router
from app.api.v1.network import router as network_router
from app.api.v1.siem import router as siem_router
from app.api.v1.risk import router as risk_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.threat_intelligence import router as threat_router
from app.api.v1.phishing import router as phishing_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Integrated Cybersecurity Monitoring and Threat Detection Platform",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://cyber-shield-pro-nu.vercel.app",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth_router, prefix=settings.API_V1_PREFIX)
app.include_router(admin_router, prefix=settings.API_V1_PREFIX)
app.include_router(assets_router, prefix=settings.API_V1_PREFIX)
app.include_router(scans_router, prefix=settings.API_V1_PREFIX)
app.include_router(vulnerabilities_router, prefix=settings.API_V1_PREFIX)
app.include_router(network_router, prefix=settings.API_V1_PREFIX)
app.include_router(siem_router, prefix=settings.API_V1_PREFIX)
app.include_router(risk_router, prefix=settings.API_V1_PREFIX)
app.include_router(incidents_router, prefix=settings.API_V1_PREFIX)
app.include_router(threat_router, prefix=settings.API_V1_PREFIX)
app.include_router(phishing_router, prefix=settings.API_V1_PREFIX)

@app.get("/")
def root():
    return {
        "application": "CyberShield",
        "status": "running",
        "version": settings.APP_VERSION,
    }


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "healthy",
        "application": "CyberShield",
        "database": "configured",
        "modules": {
            "web_scanner": "initialising",
            "phishing_analyser": "initialising",
            "network_ids": "initialising",
            "threat_intelligence": "initialising",
        },
    }





