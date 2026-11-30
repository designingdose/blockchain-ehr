import { Router } from 'express';
import { AuthController } from '../controllers/authController';
import { RecordController } from '../controllers/recordController';
import { AuditController } from '../controllers/auditController';
import { authenticate, requireRole, requireVerified } from '../middlewares/auth';
import { rateLimit } from '../middlewares/rateLimit';
import { config } from '../config/environment';

const router = Router();

// Public endpoints are rate limited per client IP.
const publicAuthLimiter = rateLimit({ windowMs: 60_000, max: () => config.rateLimit.authPerMinute });

// Public: self-registration and the two-step challenge-response login
router.post('/auth/enroll', publicAuthLimiter, AuthController.enroll);
router.post('/auth/challenge', publicAuthLimiter, AuthController.challenge);
router.post('/auth/login', publicAuthLimiter, AuthController.login);

// Everything below requires a valid session (Authorization: Bearer <token>)
router.post('/auth/logout', authenticate, AuthController.logout);
router.get('/auth/me', authenticate, AuthController.me);
router.post('/auth/verify-doctor', authenticate, requireRole('admin'), requireVerified, AuthController.verifyDoctor);
router.get('/auth/user/:enrollmentId', authenticate, AuthController.getUser);
router.get('/auth/doctors', authenticate, AuthController.listDoctors);

// Medical Records (per-record authorization is enforced in the controllers and, in live mode, by chaincode)
router.post('/records/upload', authenticate, RecordController.upload);
router.post('/records/:id/grant', authenticate, RecordController.grantAccess);
router.post('/records/:id/revoke', authenticate, RecordController.revokeAccess);
router.get('/records/:id', authenticate, RecordController.getForReading);
router.get('/records/patient/:patientId', authenticate, RecordController.listPatientRecords);

// Audit & Ledger History
router.get('/records/:id/audit', authenticate, AuditController.getRecordAudit);

export default router;
