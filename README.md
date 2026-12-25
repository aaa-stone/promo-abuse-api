# Promo Abuse Prevention API

Defensive API that scores promo redemption attempts for abuse risk
(disposable emails, plus-address variants, brand-new accounts, and
email/IP/device/payment velocity) and returns allow / review / block.

Run: `uvicorn main:app --reload`
Check: `POST /check` with email, ip, device_id, payment_fingerprint, promo_code.
