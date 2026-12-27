import { AuthError } from "./errors";
import type { Platform } from "./platform";
import type { Session, SessionStore } from "./types";

export class NativeStore implements SessionStore {
  private last: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly platform: Platform,
    private readonly key: string,
  ) {}

  async load(): Promise<Session | null> {
    const value = await this.attempt("load", () => this.platform.storeLoad(this.key));
    if (!value) return null;
    try {
      return JSON.parse(value) as Session;
    } catch {
      return null;
    }
  }

  async save(session: Session): Promise<void> {
    await this.attempt("save", () => this.platform.storeSave(this.key, JSON.stringify(session)));
  }

  async clear(): Promise<void> {
    await this.attempt("clear", () => this.platform.storeClear(this.key));
  }

  private attempt<T>(what: string, work: () => Promise<T>): Promise<T> {
    const done = this.last.then(work).catch((error: unknown) => {
      throw new AuthError("store_error", `the secure store could not ${what}: ${String(error)}`);
    });
    this.last = done.catch(() => {});
    return done;
  }
}

export class LazyStore implements SessionStore {
  private chosen: Promise<SessionStore> | null = null;

  constructor(private readonly choose: () => Promise<SessionStore>) {}

  async load(): Promise<Session | null> {
    return (await this.store()).load();
  }

  async save(session: Session): Promise<void> {
    await (await this.store()).save(session);
  }

  async clear(): Promise<void> {
    await (await this.store()).clear();
  }

  private store(): Promise<SessionStore> {
    return (this.chosen ??= this.choose());
  }
}

export class MemoryStore implements SessionStore {
  private stored: Session | null = null;

  async load(): Promise<Session | null> {
    return this.stored;
  }

  async save(session: Session): Promise<void> {
    this.stored = session;
  }

  async clear(): Promise<void> {
    this.stored = null;
  }
}
