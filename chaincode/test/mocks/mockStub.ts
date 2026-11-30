export class MockStateIterator {
  private items: Array<{ value: Buffer }>;
  private index: number = 0;

  constructor(items: Array<{ value: Buffer }>) {
    this.items = items;
  }

  public async next(): Promise<{ value: any; done: boolean }> {
    if (this.index >= this.items.length) {
      return { value: null, done: true };
    }
    const item = this.items[this.index++];
    return { value: item, done: this.index >= this.items.length };
  }

  public async close(): Promise<void> {}
}

export class MockHistoryIterator {
  private history: Array<{ txId: string; timestamp: any; isDelete: boolean; value: Buffer }>;
  private index: number = 0;

  constructor(history: Array<{ txId: string; timestamp: any; isDelete: boolean; value: Buffer }>) {
    this.history = history;
  }

  public async next(): Promise<{ value: any; done: boolean }> {
    if (this.index >= this.history.length) {
      return { value: null, done: true };
    }
    const item = this.history[this.index++];
    return { value: item, done: this.index >= this.history.length };
  }

  public async close(): Promise<void> {}
}

export class MockStub {
  public state: Map<string, Buffer> = new Map();
  public privateData: Map<string, Map<string, Buffer>> = new Map();
  public history: Map<string, Array<{ txId: string; timestamp: any; isDelete: boolean; value: Buffer }>> = new Map();
  public events: Map<string, Buffer> = new Map();
  public txId: string = 'tx_mock_12345';
  public timestampSeconds: number = 1774400000;

  public async putState(key: string, value: Buffer): Promise<void> {
    this.state.set(key, value);

    if (!this.history.has(key)) {
      this.history.set(key, []);
    }
    this.history.get(key)!.push({
      txId: `${this.txId}_${Date.now()}`,
      timestamp: { seconds: { low: this.timestampSeconds } },
      isDelete: false,
      value
    });
  }

  public async getState(key: string): Promise<Buffer> {
    return this.state.get(key) || Buffer.alloc(0);
  }

  public async deleteState(key: string): Promise<void> {
    this.state.delete(key);
    if (!this.history.has(key)) {
      this.history.set(key, []);
    }
    this.history.get(key)!.push({
      txId: `${this.txId}_del_${Date.now()}`,
      timestamp: { seconds: { low: this.timestampSeconds } },
      isDelete: true,
      value: Buffer.alloc(0)
    });
  }

  public async putPrivateData(collection: string, key: string, value: Buffer): Promise<void> {
    if (!this.privateData.has(collection)) {
      this.privateData.set(collection, new Map());
    }
    this.privateData.get(collection)!.set(key, value);
  }

  public async getPrivateData(collection: string, key: string): Promise<Buffer> {
    if (!this.privateData.has(collection)) {
      return Buffer.alloc(0);
    }
    return this.privateData.get(collection)!.get(key) || Buffer.alloc(0);
  }

  public createCompositeKey(objectType: string, attributes: string[]): string {
    return `\u0000${objectType}\u0000${attributes.join('\u0000')}\u0000`;
  }

  public setEvent(name: string, payload: Buffer): void {
    this.events.set(name, payload);
  }

  public getTxTimestamp(): any {
    return { seconds: { low: this.timestampSeconds } };
  }

  public async getQueryResult(query: string): Promise<any> {
    const parsed = JSON.parse(query);
    const selector = parsed.selector || {};
    const matched: Array<{ value: Buffer }> = [];

    for (const [, val] of this.state.entries()) {
      try {
        const obj = JSON.parse(val.toString('utf8'));
        let match = true;
        for (const [k, v] of Object.entries(selector)) {
          if (obj[k] !== v) {
            match = false;
            break;
          }
        }
        if (match) {
          matched.push({ value: val });
        }
      } catch {
        // ignore
      }
    }

    return new MockStateIterator(matched);
  }

  public async getHistoryForKey(key: string): Promise<any> {
    const historyList = this.history.get(key) || [];
    return new MockHistoryIterator(historyList);
  }
}
