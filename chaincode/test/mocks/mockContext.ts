import { Context } from 'fabric-contract-api';
import { MockStub } from './mockStub';
import { MockClientIdentity } from './mockClientIdentity';

export class MockContext extends Context {
  // @ts-ignore
  public stub: MockStub;
  // @ts-ignore
  public clientIdentity: MockClientIdentity;

  constructor(clientIdentity: MockClientIdentity) {
    super();
    this.stub = new MockStub();
    this.clientIdentity = clientIdentity;
  }

  public setClientIdentity(clientIdentity: MockClientIdentity): void {
    this.clientIdentity = clientIdentity;
  }
}
