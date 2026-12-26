"use strict";

const BASE_URL = "https://promo-abuse-prevention.p.rapidapi.com";
const HOST = "promo-abuse-prevention.p.rapidapi.com";

class PromoAbusePrevention {
  constructor(apiKey) {
    if (!apiKey) throw new Error("RapidAPI key is required");
    this.apiKey = apiKey;
  }

  async check(email, options = {}) {
    const payload = { email };
    if (options.ip) payload.ip = options.ip;
    if (options.deviceId) payload.device_id = options.deviceId;
    if (options.userId) payload.user_id = options.userId;
    const response = await fetch(BASE_URL + "/check", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-RapidAPI-Key": this.apiKey,
        "X-RapidAPI-Host": HOST,
      },
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      throw new Error("Promo Abuse Prevention API error: " + response.status);
    }
    return response.json();
  }
}

async function checkEmail(apiKey, email, options) {
  return new PromoAbusePrevention(apiKey).check(email, options);
}

module.exports = { PromoAbusePrevention, checkEmail };
