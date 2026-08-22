# SecureVault – Password Manager

A client-side password manager built with vanilla JavaScript (ES6+), HTML, and CSS. Generate strong passwords, check password strength, and store credentials locally in your browser.

## Features

- 🔑 **Password generator** — customizable length and character sets (uppercase, lowercase, numbers, symbols)
- 📊 **Password strength meter** — real-time strength feedback (Very Weak → Excellent)
- 👤 **User accounts** — local sign-up/login system
- 💾 **Local storage** — credentials saved in the browser via `localStorage`
- 🎨 **Clean, responsive UI** — no frameworks, pure HTML/CSS/JS

## Tech Stack

- Vanilla JavaScript (ES6+)
- HTML5 / CSS3
- Browser `localStorage` for persistence — no backend server

## Getting Started

1. Clone the repo:
```bash
   git clone https://github.com/Zoya-cxo/securevault.git
   cd securevault
```
2. Open `index.html` in your browser (no build step or server required).

## ⚠️ Security Notice

This project is a **learning/portfolio project**, not a production-grade security tool. Specifically:

- Passwords are hashed with a simple custom hash function, **not** a cryptographic algorithm like bcrypt or Argon2.
- Data is stored in browser `localStorage`, which is **not encrypted at rest** and is accessible to anyone with access to the browser/device.
- Do **not** use this to store real, sensitive passwords.

If you'd like to extend this into a production-ready vault, consider:
- Replacing `simpleHash` with a proper library (e.g. `bcrypt.js`)
- Adding client-side encryption (e.g. Web Crypto API) before storing data
- Moving storage to a secure backend with proper authentication

## License

MIT
