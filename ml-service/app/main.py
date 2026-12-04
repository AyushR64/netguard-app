import io
from contextlib import asynccontextmanager
from typing import List

import warnings
warnings.filterwarnings("ignore", category=UserWarning, module=r"sklearn\.utils\.parallel")
import pandas as pd
from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel

from app.capture import LiveCaptureManager
from app.inference import InferenceEngine
from app.webhook_client import WebhookClient

engine: InferenceEngine = None
webhook: WebhookClient = None
capture_manager: LiveCaptureManager = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global engine, webhook, capture_manager
    print("Loading NetFlow v3 ML & Forecasting artifacts...")
    engine = InferenceEngine()
    webhook = WebhookClient()
    capture_manager = LiveCaptureManager(engine, webhook)
    print("ML Engine ready on port 8000.")
    yield
    if capture_manager:
        capture_manager.stop()
    if webhook:
        webhook.close()


app = FastAPI(title="NetGuard ML & Live Capture Service", version="1.0.0", lifespan=lifespan)


class MonitorStartRequest(BaseModel):
    interface: str


class BlocklistSyncRequest(BaseModel):
    blockedIps: List[str]


@app.get("/health")
def health():
    return {
        "status": "ok",
        "modelsLoaded": True,
        "attackClasses": engine.classes,
        "lookbackWindows": engine.lookback,
        "forecastHorizonSeconds": (engine.horizon * engine.bucket_ms) // 1000,
    }


@app.get("/metrics")
def get_model_metrics():
    return {"metrics": engine.model_metrics}


@app.get("/interfaces")
def get_interfaces():
    return {"interfaces": capture_manager.list_interfaces()}


@app.post("/firewall/sync")
def sync_firewall_blocklist(req: BlocklistSyncRequest):
    return capture_manager.sync_blocked_ips(req.blockedIps)


@app.get("/firewall/blocked")
def get_firewall_blocklist():
    return {"blockedIps": capture_manager.get_blocked_ips()}


@app.post("/predict/csv")
async def predict_csv(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only .csv files are supported.")
    try:
        raw_bytes = await file.read()
        df = pd.read_csv(io.BytesIO(raw_bytes), low_memory=False)
        if df.empty:
            raise HTTPException(status_code=400, detail="Uploaded CSV file is empty.")
        result = engine.predict_csv(df)
        result["fileName"] = file.filename
        return result
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"CSV prediction failed: {exc}")


@app.post("/monitor/start")
def start_monitor(req: MonitorStartRequest):
    available = capture_manager.list_interfaces()
    if req.interface not in available:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown interface '{req.interface}'. Available: {available}",
        )
    return capture_manager.start(req.interface)


@app.post("/monitor/stop")
def stop_monitor():
    return capture_manager.stop()


@app.get("/monitor/status")
def monitor_status():
    return capture_manager.status()