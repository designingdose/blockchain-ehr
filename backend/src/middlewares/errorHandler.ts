import { Request, Response, NextFunction } from 'express';

export function errorHandler(err: any, req: Request, res: Response, _next: NextFunction): void {
  console.error('[API Error]:', err);
  const status = err.status || err.statusCode || 500;
  const isDev = process.env.NODE_ENV === 'development';
  res.status(status).json({
    // Hide internal error details from clients on unexpected 5xx errors outside development.
    error: status >= 500 && status !== 503 && !isDev && process.env.NODE_ENV !== 'test'
      ? 'Internal Server Error'
      : err.message || 'Internal Server Error',
    details: isDev ? err.stack : undefined
  });
}
