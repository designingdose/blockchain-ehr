import crypto from 'crypto';
import fs from 'fs';
import * as grpc from '@grpc/grpc-js';
import type { Gateway, Contract } from '@hyperledger/fabric-gateway';
import { config } from '../config/environment';
import { ServiceUnavailableError } from '../errors';
import { assertLiveModeSafe } from '../security/liveModeGuard';
import { IdentityVault } from './identityVault';

interface Entry {
  gateway: Gateway;
  contract: Contract;
  expiresAt: number;
}

/**
 * Builds Fabric Gateway connections that sign as an individual user: the identity (certificate) and
 * signer (private key) are loaded from the encrypted vault, so the ledger sees the real caller and
 * chaincode ABAC (`role`, `verified`, enrollment ID) works per user.
 */
export class GatewayProvider {
  public static readonly TTL_MS = 10 * 60 * 1000;
  public static readonly MAX_ENTRIES = 200;

  private static grpcClients = new Map<string, grpc.Client>();
  private static cache = new Map<string, Entry>();
  private static pending = new Map<string, Promise<Contract>>();

  private static grpcClientFor(mspId: string): grpc.Client {
    let client = this.grpcClients.get(mspId);
    if (client) return client;

    const peer = config.peers[mspId];
    if (!peer) throw new ServiceUnavailableError(`No gateway peer is configured for ${mspId}.`);
    if (!fs.existsSync(peer.tlsCertPath)) {
      throw new ServiceUnavailableError(`Peer TLS certificate not found at ${peer.tlsCertPath}.`);
    }

    client = new grpc.Client(peer.endpoint, grpc.credentials.createSsl(fs.readFileSync(peer.tlsCertPath)), {
      'grpc.ssl_target_name_override': peer.hostAlias
    });
    this.grpcClients.set(mspId, client);
    return client;
  }

  public static async contractFor(enrollmentId: string): Promise<Contract> {
    assertLiveModeSafe();

    const hit = this.cache.get(enrollmentId);
    if (hit && hit.expiresAt > Date.now()) return hit.contract;
    if (hit) this.invalidate(enrollmentId);

    // Coalesce concurrent first requests for the same user into one connection.
    let inflight = this.pending.get(enrollmentId);
    if (!inflight) {
      inflight = this.open(enrollmentId).finally(() => this.pending.delete(enrollmentId));
      this.pending.set(enrollmentId, inflight);
    }
    return inflight;
  }

  private static async open(enrollmentId: string): Promise<Contract> {
    const identity = await IdentityVault.get(enrollmentId);
    // Loaded lazily: the library is ESM-only and is needed solely when a live connection is opened.
    const { connect, signers } = await import('@hyperledger/fabric-gateway');

    const gateway = connect({
      client: this.grpcClientFor(identity.mspId),
      identity: { mspId: identity.mspId, credentials: Buffer.from(identity.certificatePem) },
      signer: signers.newPrivateKeySigner(crypto.createPrivateKey(identity.privateKeyPem)),
      evaluateOptions: () => ({ deadline: Date.now() + 5_000 }),
      endorseOptions: () => ({ deadline: Date.now() + 15_000 }),
      submitOptions: () => ({ deadline: Date.now() + 5_000 }),
      commitStatusOptions: () => ({ deadline: Date.now() + 60_000 })
    });

    const contract = gateway.getNetwork(config.fabric.channelName).getContract(config.fabric.chaincodeName, config.fabric.contractName);

    while (this.cache.size >= this.MAX_ENTRIES) {
      const oldest = this.cache.keys().next().value as string;
      this.invalidate(oldest);
    }
    this.cache.set(enrollmentId, { gateway, contract, expiresAt: Date.now() + this.TTL_MS });
    return contract;
  }

  /** Drop a user's cached connection (e.g. after their certificate was re-issued). */
  public static invalidate(enrollmentId: string): void {
    const entry = this.cache.get(enrollmentId);
    this.cache.delete(enrollmentId);
    try {
      entry?.gateway.close();
    } catch {
      /* already closed */
    }
  }

  public static closeAll(): void {
    for (const id of Array.from(this.cache.keys())) this.invalidate(id);
    for (const client of this.grpcClients.values()) client.close();
    this.grpcClients.clear();
  }
}
