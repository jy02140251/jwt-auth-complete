# JWT Auth Complete

Production-ready JWT authentication system with refresh tokens, blacklist, and Express middleware.

## Features

- Access + Refresh token pattern
- Token blacklist (Redis-backed)
- Express middleware
- TypeScript support
- Password hashing (bcrypt)
- Role-based access control

## Installation

```bash
npm install jwt-auth-complete
```

## Quick Start

```typescript
import { JWTAuth, authMiddleware } from 'jwt-auth-complete';
import express from 'express';

const auth = new JWTAuth({
  accessSecret: process.env.JWT_ACCESS_SECRET!,
  refreshSecret: process.env.JWT_REFRESH_SECRET!,
  accessExpiresIn: '15m',
  refreshExpiresIn: '7d',
});

const app = express();

// Login
app.post('/login', async (req, res) => {
  const user = await validateUser(req.body);
  const tokens = await auth.generateTokens({ 
    userId: user.id, 
    role: user.role 
  });
  res.json(tokens);
});

// Refresh
app.post('/refresh', async (req, res) => {
  const tokens = await auth.refreshTokens(req.body.refreshToken);
  res.json(tokens);
});

// Protected route
app.get('/profile', authMiddleware(auth), (req, res) => {
  res.json({ user: req.user });
});

// Logout (blacklist token)
app.post('/logout', authMiddleware(auth), async (req, res) => {
  await auth.blacklistToken(req.token);
  res.json({ message: 'Logged out' });
});
```

## API Reference

### `new JWTAuth(options)`

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `accessSecret` | string | required | Secret for access tokens |
| `refreshSecret` | string | required | Secret for refresh tokens |
| `accessExpiresIn` | string | `'15m'` | Access token expiry |
| `refreshExpiresIn` | string | `'7d'` | Refresh token expiry |
| `redis` | Redis | null | Redis client for blacklist |

### Methods

- `generateTokens(payload)` - Generate access + refresh tokens
- `verifyAccessToken(token)` - Verify and decode access token
- `verifyRefreshToken(token)` - Verify and decode refresh token
- `refreshTokens(refreshToken)` - Generate new token pair
- `blacklistToken(token)` - Add token to blacklist
- `isBlacklisted(token)` - Check if token is blacklisted

## License

MIT