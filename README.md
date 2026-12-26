# 🔐 Regex Validation Form

An accessible, zero-dependency **vanilla HTML, CSS, and JavaScript** account registration form driven by strict, ReDoS-safe regular expressions, real-time field feedback, and comprehensive Node.js unit tests.

![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Vanilla JS](https://img.shields.io/badge/JavaScript-ES6%20Vanilla-F7DF1E?logo=javascript&logoColor=black)
![HTML5 & CSS3](https://img.shields.io/badge/UI-HTML5%20%2B%20CSS3-E34F26?logo=html5&logoColor=white)
![Node Test Runner](https://img.shields.io/badge/tests-node%3Atest%20(10%2F10%20passing)-339933?logo=node.js&logoColor=white)

---

## ✨ Key Features

- 🎯 **Strict Regex-Based Validation** — Enforces exact character-composition, length, and format constraints across Password, Username, and Gmail fields.
- 📊 **Live Password Progress Checklist** — Real-time counters for **Capitals (`0/5`)**, **Symbols (`0/6`)**, **Hyphens (`0/2`)**, and **Length (`0/13`)** with visual pending (`○`), met (`✓`), and exceeded (`!`) states.
- 🛡️ **ReDoS & Abuse Protection** — Linear-time disjoint lookaheads paired with a **254-character** pre-regex guard (`MAX_INPUT_LENGTH`) for immediate `O(1)` rejection on oversized pastes.
- 🔒 **Security-First DOM Updates** — Renders all banners and validation errors strictly via `textContent` (never `innerHTML`) and never logs, stores, or echoes raw passwords.
- ♿ **Accessibility (WCAG-Minded)** — Semantic landmarks, `aria-describedby` bindings, `aria-invalid` toggling, `role="alert"` error summaries, `role="status"` success banners, keyboard-accessible password visibility toggle (`aria-pressed`), and automatic focus on the first invalid field on submit.
- 📱 **Mobile-First Responsive UI** — Clean card layout designed from `320px` upwards with high-contrast semantic states and a double-submit guard (`400ms`).
- 🧪 **Dual-Environment Module & Test Suite** — `validators.js` runs directly in browsers via `window.RegexValidators` and in Node.js via CommonJS `module.exports`, backed by `node:test`.

---

## 📋 Validation Rules

All inputs longer than **254 characters** are rejected immediately before any regular expression runs.

### 1. 🔑 Password
- **Trimming:** **Not trimmed** (leading/trailing spaces are rejected).
- **Exact Length:** `13` characters (in any order).
- **Composition:**
  - `5` uppercase ASCII letters (`A–Z`)
  - `6` allowed symbols from `!@#$%^&*()_+=[]{};:,.<>?/~`
  - `2` hyphens (`-`)
- **Disallowed:** Lowercase letters, digits, spaces, and non-ASCII/Unicode characters.
- **Example Valid Passwords:** `ABCDE!@#$%^--`, `A!B@C#D$E%-^-`, `[]{};:A-B-CDE`

### 2. 👤 Username
- **Trimming:** Leading and trailing whitespace is trimmed before validation.
- **Length:** `3` to `20` characters.
- **Allowed Characters:** ASCII letters only (`A–Z`, `a–z`).
- **Disallowed:** Internal spaces, digits, symbols, and Unicode/accented characters or emoji.
- **Example Valid Usernames:** `Alice`, `  BobRoss  `

### 3. 📧 Gmail Address
- **Trimming:** Leading and trailing whitespace is trimmed before validation.
- **Local Part (before `@`):** `1` to `64` characters using `[A-Za-z0-9._+-]`; cannot start or end with `.` and cannot contain consecutive dots (`..`).
- **Domain:** Must be `@gmail.com` (case-insensitive, e.g., `@GMAIL.COM` is accepted; lookalike domains like `@gmail.co` or `@gmail.com.evil.com` are rejected).
- **Example Valid Addresses:** `user@gmail.com`, `User.Name+tag@GMAIL.COM`

---

## 🗂️ Project Structure

```text
Validation-form/
├── index.html               # Accessible semantic registration form markup
├── styles.css               # Mobile-first CSS styles & state tokens (320px+)
├── validators.js            # Pure regex validators, constants & UMD-style exports
├── app.js                   # DOM bindings, live checklist & UX state controller
├── tests/
│   └── validators.test.js   # Unit tests using Node's built-in node:test runner
└── README.md
```

---

## 🚀 Getting Started

### Option 1: Open Directly in a Browser
No build step or package installation is required—just open [`index.html`](index.html) in any modern browser, or serve the folder locally:

```bash
# Clone the repository
git clone https://github.com/pabitralenka07/Validation-form.git
cd Validation-form

# Optional: serve with Python or any static server
python3 -m http.server 8080
```

Then visit `http://localhost:8080` in your browser.

---

## 🧪 Running Tests

The unit test suite uses Node.js's built-in `node:test` and `node:assert/strict` modules—no `npm install` needed.

```bash
node tests/validators.test.js
```

**Test coverage includes (`10` tests):**
- ✅ Exact character-category counter helpers (`countMatches`, `countCapitals`, `countSymbols`, `countHyphens`)
- ✅ Password acceptance across varied character orderings and all 26 allowed symbols
- ✅ Password rejection for wrong counts, wrong length, disallowed characters, and untrimmed spaces
- ✅ Live checklist progress calculation (`getPasswordProgress`)
- ✅ Username validation with outer whitespace trimming and rejection of spaces, digits, symbols, and Unicode
- ✅ Gmail validation (case-insensitive `@gmail.com`, local-part edge/consecutive dot rules, domain spoofing protection)
- ✅ Immediate `< 50ms` rejection of `100,000`-character inputs via the `254`-character guard
- ✅ Aggregate `validateAll()` behavior

---

## 🧩 Validator API Reference

`validators.js` exposes `window.RegexValidators` in the browser and exports the same API in Node.js (`require('./validators.js')`):

```js
const {
  validatePassword,
  validateUsername,
  validateEmail,
  validateAll,
  getPasswordProgress,
} = require('./validators.js');

validateAll({
  password: 'ABCDE!@#$%^--',
  username: '  Alice  ',
  email: 'User.Name+tag@GMAIL.COM',
});
// -> {
//   valid: true,
//   fields: {
//     password: { valid: true, errors: [] },
//     username: { valid: true, errors: [] },
//     email:    { valid: true, errors: [] }
//   }
// }
```

Each validator returns `{ valid: boolean, errors: string[] }` and collects **every** failing rule rather than stopping at the first error so users can resolve all issues in one pass.

---

## ⚙️ UX & Architecture Highlights

- **Blur-First, Then Live Validation:** Fields validate on `blur` initially so users aren't interrupted mid-typing; once a field has a visible error (or after the first submit attempt), validation updates live on every `input` event.
- **Exhaustive Error Reporting:** Instead of showing a single generic regex failure, sub-rule checks explain every unmet constraint (e.g., exact character counts found vs. required).
- **Client vs. Server Note:** Client-side validation is strictly a UX layer—production deployments should always re-enforce these rules on the server before persisting data.

---

## 🤝 Contributing

Contributions, issues, and feature requests are welcome!

1. Fork the repository
2. Create your feature branch (`git checkout -b feat/your-feature`)
3. Run the test suite (`node tests/validators.test.js`)
4. Commit your changes (`git commit -m "Add your feature"`)
5. Push to the branch (`git push origin feat/your-feature`) and open a Pull Request
