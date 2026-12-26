# Promo Abuse Prevention API — Disposable Email Checker, Burner Email Detector, Anti-Fraud

Defensive API that scores promo redemption attempts for abuse risk and returns allow / review / block.

**Keywords:** disposable email checker, burner email detector, email normalization, anti-fraud, free trial abuse, SaaS signup validation, promo abuse prevention, coupon abuse, referral abuse, duplicate account detection.

Checks: disposable/burner email domains, Gmail dot/plus-alias variants, brand-new accounts, and email/IP/device/payment/promo velocity.

Live: https://promo-abuse-api.onrender.com
RapidAPI: https://rapidapi.com/AustinMontgomery/api/promo-abuse-prevention

## Endpoint

`POST /check`

Example body: {"email":"user+promo1@gmail.com","ip":"1.2.3.4","device_id":"abc","payment_fingerprint":"xyz","promo_code":"FREE10","account_age_days":0}

Returns a 0-100 risk score, decision (allow/review/block), and reasons.

## Examples

curl:
curl -X POST https://promo-abuse-prevention.p.rapidapi.com/check -H "Content-Type: application/json" -H "X-RapidAPI-Key: YOUR_KEY" -H "X-RapidAPI-Host: promo-abuse-prevention.p.rapidapi.com" -d '{"email":"user+promo1@gmail.com","promo_code":"FREE10","account_age_days":0}'

JavaScript fetch:
```js
const res = await fetch("https://promo-abuse-prevention.p.rapidapi.com/check", {method:"POST",headers:{"Content-Type":"application/json","X-RapidAPI-Key":"YOUR_KEY","X-RapidAPI-Host":"promo-abuse-prevention.p.rapidapi.com"},body:JSON.stringify({email:"user+promo1@gmail.com",promo_code:"FREE10",account_age_days:0})});
console.log(await res.json());
```

Python requests:
```python
import requests
r = requests.post("https://promo-abuse-prevention.p.rapidapi.com/check", headers={"Content-Type":"application/json","X-RapidAPI-Key":"YOUR_KEY","X-RapidAPI-Host":"promo-abuse-prevention.p.rapidapi.com"}, json={"email":"user+promo1@gmail.com","promo_code":"FREE10","account_age_days":0})
print(r.json())
```

Run locally: uvicorn main:app --reload
