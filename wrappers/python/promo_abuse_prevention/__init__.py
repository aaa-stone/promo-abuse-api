"""Disposable email checker and promo abuse prevention client."""

import httpx

__version__ = "0.1.0"
__all__ = ["PromoAbusePrevention", "check_email", "__version__"]

BASE_URL = "https://promo-abuse-prevention.p.rapidapi.com"
HOST = "promo-abuse-prevention.p.rapidapi.com"


class PromoAbusePrevention:
    def __init__(self, api_key, timeout=10.0):
        if not api_key:
            raise ValueError("RapidAPI key is required")
        self.api_key = api_key
        self.timeout = timeout

    def check(self, email, ip=None, device_id=None, user_id=None):
        payload = {"email": email}
        if ip is not None:
            payload["ip"] = ip
        if device_id is not None:
            payload["device_id"] = device_id
        if user_id is not None:
            payload["user_id"] = user_id
        response = httpx.post(
            BASE_URL + "/check",
            json=payload,
            headers={
                "Content-Type": "application/json",
                "X-RapidAPI-Key": self.api_key,
                "X-RapidAPI-Host": HOST,
            },
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()


def check_email(api_key, email, **kwargs):
    return PromoAbusePrevention(api_key).check(email, **kwargs)
