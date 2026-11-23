import os
from typing import Any, Dict

import httpx

SPRING_BOOT_URL = os.getenv("SPRING_BOOT_URL", "http://127.0.0.1:8080")
INTERNAL_API_KEY = os.getenv("INTERNAL_API_KEY", "netguard-internal-secret")


class WebhookClient:
    def __init__(self):
        self.client = httpx.Client(
            base_url=SPRING_BOOT_URL,
            headers={"X-Internal-Api-Key": INTERNAL_API_KEY},
            timeout=3.0,
        )

    def send_alert(self, payload: Dict[str, Any]) -> None:
        try:
            self.client.post("/api/internal/events/alert", json=payload)
        except Exception as exc:
            print(f"[Webhook] Could not deliver alert to Spring Boot: {exc}")

    def send_forecast(self, payload: Dict[str, Any]) -> None:
        try:
            self.client.post("/api/internal/events/forecast", json=payload)
        except Exception as exc:
            print(f"[Webhook] Could not deliver forecast to Spring Boot: {exc}")

    def close(self) -> None:
        self.client.close()