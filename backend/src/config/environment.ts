import dotenv from 'dotenv';
dotenv.config();

const isProduction = process.env.NODE_ENV === 'production';

// Per-process random secret for development/test only (sessions do not survive a restart).
let ephemeralJwtSecret: string | null = null;

/** In production, secrets must come from the environment; never from code defaults. */
function secretOrDefault(name: string, devDefault: string): string {
  const value = process.env[name];
  if (value) return value;
  if (isProduction) {
    throw new Error(`Missing required environment variable ${name} (no defaults are allowed in production).`);
  }
  return devDefault;
}

export const config = {
  /**
   * In-memory stand-ins for Postgres / IPFS / Fabric.
   * Enabled only for tests, or explicitly with ALLOW_MOCKS=true for a local demo.
   * An explicit ALLOW_MOCKS value always wins. Never enable outside local development.
   */
  get allowMocks(): boolean {
    const explicit = process.env.ALLOW_MOCKS;
    if (explicit !== undefined) return explicit === 'true';
    return process.env.NODE_ENV === 'test';
  },
  port: parseInt(process.env.PORT || '4000', 10),
  /** Browsers allowed to call the API (comma-separated origins). */
  get corsOrigins(): string[] {
    return (process.env.CORS_ORIGINS || 'http://localhost:3000').split(',').map((o) => o.trim()).filter(Boolean);
  },
  /** Number of reverse-proxy hops to trust for client IPs (0 = none). */
  get trustProxyHops(): number {
    return parseInt(process.env.TRUST_PROXY_HOPS || '0', 10);
  },
  auth: {
    /** True only when AUTH_JWT_SECRET is explicitly set to a strong value. */
    get jwtSecretConfigured(): boolean {
      return (process.env.AUTH_JWT_SECRET || '').length >= 32;
    },
    /** HMAC secret for session tokens. Required in production; random per process otherwise. */
    get jwtSecret(): string {
      const explicit = process.env.AUTH_JWT_SECRET || '';
      if (explicit) {
        if (explicit.length < 32) throw new Error('AUTH_JWT_SECRET must be at least 32 characters.');
        return explicit;
      }
      if (isProduction) throw new Error('AUTH_JWT_SECRET is required in production.');
      if (!ephemeralJwtSecret) {
        ephemeralJwtSecret = require('crypto').randomBytes(48).toString('base64');
        if (process.env.NODE_ENV !== 'test') {
          console.warn('[auth] AUTH_JWT_SECRET not set: using an ephemeral secret; sessions are lost on restart.');
        }
      }
      return ephemeralJwtSecret as string;
    },
    /** Bound into every signed login message so a signature is only valid for this service. */
    get audience(): string {
      return process.env.AUTH_AUDIENCE || 'ehr-api';
    },
    issuer: 'ehr-backend',
    get sessionTtlSeconds(): number {
      return parseInt(process.env.AUTH_SESSION_TTL_SECONDS || '900', 10);
    },
    get challengeTtlSeconds(): number {
      return parseInt(process.env.AUTH_CHALLENGE_TTL_SECONDS || '60', 10);
    }
  },
  rateLimit: {
    /** Requests per minute per client IP on public auth endpoints. */
    get authPerMinute(): number {
      return parseInt(process.env.RATE_LIMIT_AUTH_PER_MINUTE || (process.env.NODE_ENV === 'test' ? '100000' : '30'), 10);
    }
  },
  nodeEnv: process.env.NODE_ENV || 'development',
  database: {
    connectionString: secretOrDefault('DATABASE_URL', 'postgresql://ehr_admin:ehr_secure_pass_2026@localhost:5432/ehr_database'),
    host: process.env.PGHOST || 'localhost',
    port: parseInt(process.env.PGPORT || '5432', 10),
    database: process.env.PGDATABASE || 'ehr_database',
    user: process.env.PGUSER || 'ehr_admin',
    password: process.env.PGPASSWORD || (isProduction ? '' : 'ehr_secure_pass_2026'),
  },
  ipfs: {
    url: process.env.IPFS_URL || 'http://localhost:5001',
    gateway: process.env.IPFS_GATEWAY || 'http://localhost:8080/ipfs',
    usePinata: process.env.IPFS_USE_PINATA === 'true',
    pinataApiKey: process.env.PINATA_API_KEY || '',
    pinataSecretKey: process.env.PINATA_SECRET_KEY || ''
  },
  fabric: {
    channelName: process.env.FABRIC_CHANNEL || 'ehr-channel',
    chaincodeName: process.env.FABRIC_CHAINCODE || 'ehr-cc',
    contractName: process.env.FABRIC_CONTRACT || 'EHRContract',
    connectionProfilePath: process.env.FABRIC_CONNECTION_PROFILE_PATH || '../network/organizations/connection-profile.json',
    asLocalhost: process.env.FABRIC_AS_LOCALHOST !== 'false',
    caHospitalUrl: process.env.CA_HOSPITAL_URL || 'https://localhost:7054',
    caHospitalName: process.env.CA_HOSPITAL_NAME || 'ca-hospital',
    caPatientUrl: process.env.CA_PATIENT_URL || 'https://localhost:8054',
    caPatientName: process.env.CA_PATIENT_NAME || 'ca-patient',
    /** Live Fabric mode (read each time so tests can toggle it). */
    get liveEnabled(): boolean {
      return process.env.FABRIC_LIVE_ENABLED === 'true';
    }
  },
  /** Gateway peer per organisation. Each user's transactions go through their own organisation's peer. */
  peers: {
    HospitalOrgMSP: {
      endpoint: process.env.PEER_HOSPITAL_ENDPOINT || 'localhost:7051',
      tlsCertPath: process.env.PEER_HOSPITAL_TLS_CERT || '../network/organizations/peerOrganizations/hospital.example.com/peers/peer0.hospital.example.com/tls/ca.crt',
      hostAlias: process.env.PEER_HOSPITAL_HOST_ALIAS || 'peer0.hospital.example.com'
    },
    PatientOrgMSP: {
      endpoint: process.env.PEER_PATIENT_ENDPOINT || 'localhost:9051',
      tlsCertPath: process.env.PEER_PATIENT_TLS_CERT || '../network/organizations/peerOrganizations/patient.example.com/peers/peer0.patient.example.com/tls/ca.crt',
      hostAlias: process.env.PEER_PATIENT_HOST_ALIAS || 'peer0.patient.example.com'
    }
  } as Record<string, { endpoint: string; tlsCertPath: string; hostAlias: string }>,
  /** Fabric CA registrar (bootstrap admin) credentials: the backend uses these to register users. */
  registrarFor(mspId: string): { id: string; secret: string; tlsCertPath: string } {
    const hospital = mspId === 'HospitalOrgMSP';
    const prefix = hospital ? 'CA_HOSPITAL' : 'CA_PATIENT';
    return {
      id: process.env[`${prefix}_ADMIN_ID`] || 'admin',
      secret: secretOrDefault(`${prefix}_ADMIN_SECRET`, 'adminpw'),
      tlsCertPath: process.env[`${prefix}_TLS_CERT`] ||
        `../network/organizations/fabric-ca/${hospital ? 'hospital' : 'patient'}/tls-cert.pem`
    };
  },
  identityVault: {
    /** `<id>:<base64 32-byte key>` (or bare base64). Required unless mocks are allowed. */
    get kek(): string {
      return process.env.IDENTITY_KEK || '';
    },
    /** Comma-separated previous keys (`<id>:<base64>`) still needed to decrypt before a rewrap. */
    get previousKeks(): string {
      return process.env.IDENTITY_KEK_PREVIOUS || '';
    }
  },
  /** Shared secret that gates creation of `admin` identities until real authentication exists. */
  get adminBootstrapToken(): string {
    return process.env.ADMIN_BOOTSTRAP_TOKEN || '';
  }
};
