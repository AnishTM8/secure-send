# SecureSend

A zero-knowledge, one-time secret sharing web app built with Next.js (App Router, TypeScript, Tailwind CSS), the Web Crypto API (`AES-256-GCM`), and Upstash Redis.

## How it works

1. **Client-side encryption only:** The browser generates a fresh 256-bit `AES-GCM` key and 96-bit IV via `crypto.subtle` and encrypts the secret locally.
2. **Zero-knowledge storage:** Only `{ ciphertext, iv, ttl }` (`10m`, `1h`, or `24h`) is sent to `POST /api/secrets`. Plaintext and the decryption key never leave the browser.
3. **Key stays in the URL fragment:** Shareable links use `/s/[id]#<base64url-key>`. Browsers never transmit the `#fragment` to servers, logs, or proxies.
4. **Bot-safe reveal flow:** Opening `/s/[id]` does **not** fetch or delete the secret on load, so link preview bots (Slack, Discord, iMessage, etc.) cannot burn it. Clicking **Reveal Secret** triggers `POST /api/secrets/[id]/reveal`, which atomically retrieves and deletes the ciphertext (`GETDEL` in Redis), clears the `#key` from the address bar, and decrypts locally.

## Local development

If `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` are not set, the app automatically falls back to an in-memory `Map` so you can test locally right away.

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

> **Note:** The in-memory fallback is intended for local testing only. On serverless hosts like Vercel, always configure Upstash Redis so secrets persist across cold starts and function instances.

## Connecting Upstash Redis (free tier)

1. Go to [Upstash Console](https://console.upstash.com/) and create a free Redis database (pick a region close to your Vercel deployment region).
2. In your database details, copy **REST URL** and **REST Token**.
3. Copy `.env.example` to `.env.local` and fill in both values:

   ```bash
   cp .env.example .env.local
   ```

   ```env
   UPSTASH_REDIS_REST_URL=https://your-db.upstash.io
   UPSTASH_REDIS_REST_TOKEN=your-rest-token
   ```

4. Restart `npm run dev` — the app will now store secrets with native Redis TTL expiration (`SET ... EX`) and atomic burn-after-reading (`GETDEL`).

## Deploying to Vercel Hobby (free)

1. Push this repository to GitHub, GitLab, or Bitbucket.
2. Import the repository at [vercel.com/new](https://vercel.com/new).
3. Add environment variables under **Settings → Environment Variables**:
   - `UPSTASH_REDIS_REST_URL`
   - `UPSTASH_REDIS_REST_TOKEN`
   *(Alternatively, install the **Upstash Redis** integration directly from the Vercel Marketplace, which automatically provisions a database and populates those variables.)*
4. Click **Deploy**.

## Security notes

- API responses and `/s/[id]` pages send strict `no-store` / `no-cache` and `X-Robots-Tag: noindex, nofollow, noarchive` headers.
- Global responses set `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Permissions-Policy`, and a `Content-Security-Policy`.
- `GET /api/secrets/[id]/reveal` returns `405 Method Not Allowed` so accidental GET requests or crawlers cannot consume a secret.
- Maximum plaintext size is `64 KB`.
- `lib/crypto.ts` requires a secure context (`https://` or `http://localhost`).
