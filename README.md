# PizzaHub Server

Express + MongoDB API for the PizzaHub pizza ordering platform. Handles
users, menu items, orders, dashboard stats and Stripe Premium payments
with role-based protection on every protected route.

**Client repository:** https://github.com/abusayamdev/pizzhub-client
**Server repository:** https://github.com/abusayamdev/pizzahub-server-main
**Live site:** _(add your deployed client URL here after deployment)_

## Tech stack

- **Runtime:** Node.js (ES modules), Express 5
- **Database:** MongoDB Atlas via the official driver — business
  collections `menuItems`, `orders`, `transactions` (auth collections
  `user`, `session`, `account` are managed by Better Auth on the client)
- **Payments:** Stripe Checkout + webhook verification (`stripe` package)
- **Packages:** `express`, `cors`, `dotenv`, `mongodb`, `stripe`

## API overview

Public:

- `GET /menu-items` — approved items with `search`, `category`, `location`,
  `sort` (price-asc / price-desc) query params
- `GET /menu-items/featured` — premium vendors' items first, topped up to 6
- `GET /menu-items/:id` — one approved item
- `GET /` and `GET /health` — service check

Protected (Bearer session token, then a role middleware):

- `PATCH /users/profile` — name / image / businessName only (role and
  subscription can never be set by the client)
- `GET /users`, `PATCH /users/:id/role`, `PATCH /users/:id/block`,
  `DELETE /users/:id` — admin user management
- `POST /menu-items`, `GET /menu-items/my-items`,
  `PATCH /menu-items/:id`, `PATCH /menu-items/:id/status`,
  `DELETE /menu-items/:id` — vendor menu management (free plan is capped
  at 3 published items server-side)
- `GET /admin/menu-items`, `PATCH /admin/menu-items/:id/status`,
  `DELETE /admin/menu-items/:id` — admin review of submissions
- `POST /orders`, `GET /orders`, `PATCH /orders/:id/status` — customers
  place/cancel, vendors accept/reject; server derives both ids and
  rejects duplicate active orders for the same item + date
- `GET /dashboard/customer-stats`, `/dashboard/vendor-stats`,
  `/dashboard/admin-stats` — overview counts per role
- `POST /payments/create-checkout-session` — vendor-only Stripe session
- `POST /stripe-webhook` — raw-body signature verified; on
  `checkout.session.completed` it saves the transaction and activates
  Premium for 30 days (idempotent by Stripe session id)
- `GET /transactions` — admin-only payment history

## Authentication flow

The client sends the Better Auth session token
(`Authorization: Bearer <token>`). `verifyToken` looks it up in the
`session` collection, loads the user onto `req.user` and rejects blocked
users. `verifyCustomer` / `verifyVendor` / `verifyAdmin` run right after
it. Ownership and status-transition checks happen inside each route, so
users can never touch another user's documents by guessing ids.

## Installation & running locally

Prerequisites: Node.js 20+, MongoDB Atlas (database `pizzahubdb`), Stripe
test-mode keys.

```bash
git clone https://github.com/abusayamdev/pizzahub-server-main.git
cd pizzahub-server-main
npm install
cp .env.example .env   # fill in your own values (never commit .env)
npm run dev            # http://localhost:5000, restarts on file changes
npm start              # production-style run
```

## Environment variables

Variable **names only** — never commit real values.

| Name | Purpose |
| --- | --- |
| `PORT` | Server port (default 5000) |
| `MONGODB_URI` | MongoDB connection string |
| `CLIENT_URL` | Deployed client origin (CORS + Stripe redirects) |
| `STRIPE_SECRET_KEY` | Stripe secret key (test mode while developing) |
| `STRIPE_PREMIUM_PRICE_ID` | One-time Premium price id (`price_...`) |
| `STRIPE_WEBHOOK_SECRET` | Webhook signing secret (`whsec_...`) |

## Stripe webhook setup

After deploying, open the Stripe dashboard (test mode while testing),
go to **Developers → Webhooks**, add an endpoint at
`https://<your-server-domain>/stripe-webhook` subscribed only to
`checkout.session.completed`, reveal its signing secret and put it in
`STRIPE_WEBHOOK_SECRET`. Test payments use card `4242 4242 4242 4242`.
