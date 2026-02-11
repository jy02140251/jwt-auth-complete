import jwt, { JwtPayload } from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { Request, Response, NextFunction } from 'express';

export interface TokenPayload {
  userId: string;
  role?: string;
  [key: string]: any;
}

export interface Tokens {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

export interface JWTAuthOptions {
  accessSecret: string;
  refreshSecret: string;
  accessExpiresIn?: string;
  refreshExpiresIn?: string;
  redis?: any;
}

export class JWTAuth {
  private accessSecret: string;
  private refreshSecret: string;
  private accessExpiresIn: string;
  private refreshExpiresIn: string;
  private redis?: any;
  private blacklist = new Set<string>();

  constructor(options: JWTAuthOptions) {
    this.accessSecret = options.accessSecret;
    this.refreshSecret = options.refreshSecret;
    this.accessExpiresIn = options.accessExpiresIn || '15m';
    this.refreshExpiresIn = options.refreshExpiresIn || '7d';
    this.redis = options.redis;
  }

  async generateTokens(payload: TokenPayload): Promise<Tokens> {
    const accessToken = jwt.sign(payload, this.accessSecret, {
      expiresIn: this.accessExpiresIn,
    });

    const refreshToken = jwt.sign(payload, this.refreshSecret, {
      expiresIn: this.refreshExpiresIn,
    });

    const decoded = jwt.decode(accessToken) as JwtPayload;
    const expiresIn = decoded.exp! - Math.floor(Date.now() / 1000);

    return { accessToken, refreshToken, expiresIn };
  }

  verifyAccessToken(token: string): TokenPayload {
    return jwt.verify(token, this.accessSecret) as TokenPayload;
  }

  verifyRefreshToken(token: string): TokenPayload {
    return jwt.verify(token, this.refreshSecret) as TokenPayload;
  }

  async refreshTokens(refreshToken: string): Promise<Tokens> {
    if (await this.isBlacklisted(refreshToken)) {
      throw new Error('Token has been revoked');
    }

    const payload = this.verifyRefreshToken(refreshToken);
    const { iat, exp, ...cleanPayload } = payload as any;

    await this.blacklistToken(refreshToken);
    return this.generateTokens(cleanPayload);
  }

  async blacklistToken(token: string): Promise<void> {
    if (this.redis) {
      const decoded = jwt.decode(token) as JwtPayload;
      const ttl = decoded.exp! - Math.floor(Date.now() / 1000);
      if (ttl > 0) {
        await this.redis.setex(`blacklist:${token}`, ttl, '1');
      }
    } else {
      this.blacklist.add(token);
    }
  }

  async isBlacklisted(token: string): Promise<boolean> {
    if (this.redis) {
      return (await this.redis.exists(`blacklist:${token}`)) === 1;
    }
    return this.blacklist.has(token);
  }

  static async hashPassword(password: string, rounds = 10): Promise<string> {
    return bcrypt.hash(password, rounds);
  }

  static async verifyPassword(password: string, hash: string): Promise<boolean> {
    return bcrypt.compare(password, hash);
  }
}

declare global {
  namespace Express {
    interface Request {
      user?: TokenPayload;
      token?: string;
    }
  }
}

export function authMiddleware(auth: JWTAuth, options: { roles?: string[] } = {}) {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const header = req.headers.authorization;
      if (!header?.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'No token provided' });
      }

      const token = header.slice(7);
      
      if (await auth.isBlacklisted(token)) {
        return res.status(401).json({ error: 'Token has been revoked' });
      }

      const payload = auth.verifyAccessToken(token);

      if (options.roles?.length && !options.roles.includes(payload.role || '')) {
        return res.status(403).json({ error: 'Insufficient permissions' });
      }

      req.user = payload;
      req.token = token;
      next();
    } catch (error) {
      return res.status(401).json({ error: 'Invalid token' });
    }
  };
}

export default JWTAuth;