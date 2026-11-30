import express from 'express';
import cors from 'cors';
import { config } from './config/environment';
import routes from './routes';
import { errorHandler } from './middlewares/errorHandler';
import { EventListenerService } from './services/eventListener';
import { runMigrations } from './database/migrate';
import { assertLiveModeSafe } from './security/liveModeGuard';

export const app = express();

app.set('trust proxy', config.trustProxyHops);
app.disable('x-powered-by');

app.use(
  cors({
    origin: (origin, cb) => {
      // Same-origin / non-browser clients send no Origin header; browsers must be on the allow-list.
      if (!origin || config.corsOrigins.includes(origin)) return cb(null, true);
      cb(null, false);
    },
    allowedHeaders: ['Content-Type', 'Authorization', 'x-bootstrap-token'],
    methods: ['GET', 'POST', 'OPTIONS'],
    maxAge: 600
  })
);

// Responses contain medical metadata and session material: never cache, never sniff.
app.use((_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Root & Health Check
app.get('/', (req, res) => {
  res.status(200).json({
    service: 'Enterprise Fabric EHR Gateway Backend',
    version: '1.0.0',
    status: 'ACTIVE',
    frontendUrl: 'http://localhost:3000',
    endpoints: {
      health: '/health',
      auth: '/api/auth',
      records: '/api/records'
    },
    message: 'Backend API is running. To access the user dashboard, open http://localhost:3000 in your browser.'
  });
});

app.get('/health', (req, res) => {
  res.status(200).json({ status: 'UP', mocks: config.allowMocks, timestamp: new Date().toISOString() });
});

// Mount Routes
app.use('/api', routes);

// Error Middleware
app.use(errorHandler);

export async function start(): Promise<void> {
  assertLiveModeSafe();
  if (config.allowMocks) {
    console.warn(
      '\n!!! ALLOW_MOCKS is enabled: Postgres / IPFS / Fabric may be replaced by in-memory fakes. ' +
      'Data is NOT persisted and NOT on a ledger. Never run like this outside local development. !!!\n'
    );
  }

  try {
    const applied = await runMigrations();
    console.log(applied.length ? `Applied migrations: ${applied.join(', ')}` : 'Database schema is up to date.');
  } catch (err) {
    if (!config.allowMocks) {
      console.error('Database migration failed; refusing to start:', (err as Error).message);
      process.exit(1);
    }
    console.warn('Database unavailable; continuing with in-memory store (ALLOW_MOCKS):', (err as Error).message);
  }

  app.listen(config.port, async () => {
    console.log(`[Fabric EHR Gateway Backend] Server running on port ${config.port}`);
    await EventListenerService.start();
  });
}

if (process.env.NODE_ENV !== 'test') {
  start();
}
