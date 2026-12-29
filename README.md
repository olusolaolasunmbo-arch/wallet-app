# Wallet App

A simple digital wallet, in the style of Opay or Kuda, built to learn backend and frontend development. It uses test money only. No real payments are processed.

## Features

- Sign up and log in (passwords hashed with bcrypt, login tokens with JWT)
- Wallet balance and test funding
- Send money to other users by email, with insufficient-balance checks
- Transaction history
- SQLite database, so data is saved between restarts
- Rate limiting on sign-up and login
- Simple web interface (HTML, CSS, JavaScript)
- Add money through Paystack checkout in test mode (payments verified on the server before the wallet is credited)

## Tech stack

Node.js, Express, SQLite (better-sqlite3), bcryptjs, jsonwebtoken, express-rate-limit, Paystack (test mode)

## Run it locally

1. `cd backend`
2. `npm install`
3. Create a file named `.env` in the `backend` folder with two lines: `JWT_SECRET=` followed by any long random string, and `PAYSTACK_SECRET_KEY=` followed by your Paystack test secret key
4. `node server.js`
5. Open http://localhost:3000

## Note

This is a learning project and does not handle real money.

Built by Olusola Fagbure.