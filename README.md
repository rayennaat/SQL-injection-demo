# SQL Injection Demo

A full-stack web app demonstrating SQL injection attacks and prevention via a TDS Proxy filter — based on the survey paper by Elshazly et al.

## Setup

```bash
npm install
npm start
```

Then open: **http://localhost:3000**

## Database

The app uses a real SQLite database file:

```text
data/securecorp.db
```

On first start, the server creates this file and seeds the `users` table. You can open it with any SQLite viewer, for example DB Browser for SQLite, to show the credentials table during a presentation.

The `DROP TABLE` payload really drops the `users` table inside this demo database file. To reseed it without restarting manually, call:

```bash
curl -X POST http://localhost:3000/api/reset-db
```

## Valid Users

| Username    | Password   | Role          |
|-------------|------------|---------------|
| admin       | admin123   | Administrator |
| john_doe    | pass456    | Employee      |
| jane_smith  | mypass789  | Manager       |
| bob_jones   | bobpass!   | Employee      |

## Attack Payloads to Try

| Attack            | Username field              | Password field |
|-------------------|-----------------------------|----------------|
| OR bypass         | `' OR '1'='1`               | `' OR '1'='1`  |
| Comment bypass    | `admin'--`                  | anything       |
| Tautology         | `' OR 1=1--`                | `x`            |
| DROP TABLE        | `'; DROP TABLE users--`     | `x`            |
| UNION dump        | `' UNION SELECT id,username,password,role,email,fullname,dept,joined FROM users--` | `x` |

Toggle the **TDS Proxy Filter** in the header to see attacks get blocked in real time.

## Tech Stack

- **Backend**: Node.js + Express
- **Database**: SQLite file via sql.js
- **Frontend**: Vanilla HTML/CSS/JS
